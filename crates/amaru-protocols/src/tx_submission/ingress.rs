// Copyright 2026 PRAGMA
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Embedder hooks over transaction bodies received from remote peers.
//!
//! The tx-submission responder consults [`TxIngress`] (a stage resource, [`ResourceTxIngress`]) only when
//! [`ResponderParams::ingress_hooks`](crate::tx_submission::ResponderParams::ingress_hooks) is set. Without
//! the flag the responder behaves exactly as upstream and never touches this module.
//!
//! When a `ReplyTxs` arrives the responder screens the bodies ([`TxIngress::screen`]) before anything is
//! queued for validation, then queues them in the mempool stage's mailbox, and only after that batch has
//! been admitted to the mailbox hands the new bodies to the early observer ([`TxIngress::release`]). An embedder that reacts to an early body by submitting a local child of it
//! therefore always enqueues the child behind its parent: the mempool stage processes its mailbox in order,
//! one message at a time, so the child is validated against a mempool that already holds the parent.

use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};

use amaru_kernel::{Peer, Transaction, TransactionId, cbor::WithOriginalBytes};
use amaru_metrics::{
    MetricRecorder, MetricsEvent,
    protocol::{ProtocolMetrics, TxIngressMetrics},
};
use amaru_ouroboros::TxOrigin;
use amaru_pure_stage::{BoxFuture, DeserializerGuards, ExternalEffectAPI, Resources, SendData};
use bytes::Bytes;

use crate::metrics_effects::ResourceMeter;

/// A transaction body the moment this node first received it from a remote peer, before any validation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EarlyTx {
    pub tx_id: TransactionId,
    /// The transaction's CBOR exactly as the peer sent it.
    pub bytes: Bytes,
    /// The peer that delivered the body.
    pub peer: Peer,
    /// Wall-clock time at which the responder took the body off the wire.
    pub received_at: SystemTime,
}

/// An embedder's observer of [`EarlyTx`]: it returns `true` when it took the transaction and `false` when it
/// dropped it.
///
/// It runs on the tx-submission responder, so it must never block: the expected implementation is a
/// `try_send` into a bounded channel. A slow observer loses transactions (each is offered once per node and
/// never again), and every `false` is counted in the `amaru_metrics_txEarlyPeekNum_int{outcome="dropped"}`
/// metric.
pub type EarlyTxObserver = Arc<dyn Fn(EarlyTx) -> bool + Send + Sync>;

pub type ResourceTxIngress = Arc<TxIngress>;

/// How many ids of already-observed transactions are kept so that re-offers from other peers do not reach
/// the observer again.
pub const OBSERVED_TX_IDS_CAPACITY: usize = 16_384;

/// The node-wide state behind the embedder's ingress hooks, shared by every tx-submission responder.
pub struct TxIngress {
    observer: Option<EarlyTxObserver>,
    observed: Mutex<RecentTxIds>,
}

/// The outcome of [`TxIngress::screen`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Screened {
    /// Bodies to queue for validation, in the order received.
    pub admitted: Vec<WithOriginalBytes<Transaction>>,
    /// Bodies to hand to the observer once `admitted` is queued.
    pub early: Vec<EarlyTx>,
}

impl TxIngress {
    pub fn new(observer: Option<EarlyTxObserver>) -> Self {
        Self { observer, observed: Mutex::new(RecentTxIds::new(OBSERVED_TX_IDS_CAPACITY)) }
    }

    /// Claim the observer's single notification for each transaction not observed before.
    ///
    /// Bodies from [`TxOrigin::Local`] are admitted as they are and never observed.
    pub fn screen(
        &self,
        txs: Vec<WithOriginalBytes<Transaction>>,
        origin: &TxOrigin,
        received_at: SystemTime,
    ) -> Screened {
        let TxOrigin::Remote(peer) = origin else {
            return Screened { admitted: txs, early: Vec::new() };
        };
        let mut early = Vec::new();
        if self.observer.is_some() {
            let mut observed = lock(&self.observed);
            for tx in &txs {
                let tx_id = tx.tx_id();
                if observed.claim(tx_id) {
                    early.push(EarlyTx {
                        tx_id,
                        bytes: Bytes::copy_from_slice(tx.as_bytes()),
                        peer: *peer,
                        received_at,
                    });
                }
            }
        }
        Screened { admitted: txs, early }
    }

    /// Hand each transaction to the observer. Returns how many it took and how many it dropped.
    pub fn release(&self, early: Vec<EarlyTx>) -> (u64, u64) {
        let Some(observer) = &self.observer else {
            return (0, 0);
        };
        let mut delivered = 0;
        let mut dropped = 0;
        for tx in early {
            if observer(tx) {
                delivered += 1;
            } else {
                dropped += 1;
            }
        }
        (delivered, dropped)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A bounded set of transaction ids, forgetting the oldest first.
struct RecentTxIds {
    capacity: usize,
    ids: BTreeSet<TransactionId>,
    order: VecDeque<TransactionId>,
}

impl RecentTxIds {
    fn new(capacity: usize) -> Self {
        Self { capacity, ids: BTreeSet::new(), order: VecDeque::new() }
    }

    /// Record `tx_id`; `true` when it was not already present.
    fn claim(&mut self, tx_id: TransactionId) -> bool {
        if !self.ids.insert(tx_id) {
            return false;
        }
        self.order.push_back(tx_id);
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
        true
    }
}

pub fn register_deserializers() -> DeserializerGuards {
    vec![
        amaru_pure_stage::register_data_deserializer::<ScreenTxsEffect>().boxed(),
        amaru_pure_stage::register_data_deserializer::<Screened>().boxed(),
        amaru_pure_stage::register_data_deserializer::<ReleaseEarlyTxsEffect>().boxed(),
    ]
}

fn record_ingress_metrics(resources: &Resources, metrics: TxIngressMetrics) {
    if let Ok(meter) = resources.get::<ResourceMeter>() {
        MetricsEvent::ProtocolMetrics(ProtocolMetrics::TxIngress(metrics)).record_to_meter(&meter);
    }
}

// EXTERNAL EFFECTS DEFINITIONS

/// [`TxIngress::screen`] on the bodies of one `ReplyTxs`. Without a [`ResourceTxIngress`] every body is
/// admitted and none is observed.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScreenTxsEffect {
    txs: Vec<WithOriginalBytes<Transaction>>,
    origin: TxOrigin,
}

impl ScreenTxsEffect {
    pub fn new(txs: Vec<WithOriginalBytes<Transaction>>, origin: TxOrigin) -> Self {
        Self { txs, origin }
    }
}

impl ExternalEffectAPI for ScreenTxsEffect {
    type Response = Screened;

    fn run(self: Box<Self>, resources: Resources) -> BoxFuture<'static, Box<dyn SendData>> {
        let ingress = resources.get::<ResourceTxIngress>().ok().map(|ingress| ingress.clone());
        let Self { txs, origin } = *self;
        let screened = match ingress {
            Some(ingress) => ingress.screen(txs, &origin, SystemTime::now()),
            None => Screened { admitted: txs, early: Vec::new() },
        };
        Box::pin(std::future::ready(Box::new(screened) as Box<dyn SendData>))
    }
}

/// [`TxIngress::release`]: hand early transactions to the observer and count the drops.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReleaseEarlyTxsEffect {
    early: Vec<EarlyTx>,
}

impl ReleaseEarlyTxsEffect {
    pub fn new(early: Vec<EarlyTx>) -> Self {
        Self { early }
    }
}

impl ExternalEffectAPI for ReleaseEarlyTxsEffect {
    type Response = ();

    fn run(self: Box<Self>, resources: Resources) -> BoxFuture<'static, Box<dyn SendData>> {
        if let Ok(ingress) = resources.get::<ResourceTxIngress>() {
            let (early_delivered, early_dropped) = ingress.release(self.early);
            record_ingress_metrics(&resources, TxIngressMetrics { early_delivered, early_dropped });
        }
        Box::pin(std::future::ready(Box::new(()) as Box<dyn SendData>))
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Mutex, time::Duration};

    use super::*;
    use crate::tx_submission::tests::create_transactions;

    fn remote() -> TxOrigin {
        TxOrigin::Remote(Peer::for_test(3005))
    }

    fn recording_observer(accept: bool) -> (EarlyTxObserver, Arc<Mutex<Vec<EarlyTx>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let observer: EarlyTxObserver = Arc::new(move |tx: EarlyTx| {
            sink.lock().unwrap().push(tx);
            accept
        });
        (observer, seen)
    }

    #[test]
    fn a_remote_body_is_observed_once_with_its_original_bytes_and_peer() {
        let txs = create_transactions(2);
        let (observer, seen) = recording_observer(true);
        let ingress = TxIngress::new(Some(observer));
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(7);

        let first = ingress.screen(txs.clone(), &remote(), at);
        let again = ingress.screen(txs.clone(), &TxOrigin::Remote(Peer::for_test(3006)), at);

        assert_eq!(first.admitted, txs);
        assert_eq!(first.early.len(), 2);
        assert_eq!(again.admitted, txs);
        assert!(again.early.is_empty(), "a re-offer from another peer must not be observed again");
        assert_eq!(ingress.release(first.early), (2, 0));
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].tx_id, txs[0].tx_id());
        assert_eq!(seen[0].bytes.as_ref(), txs[0].as_bytes());
        assert_eq!(seen[0].peer, Peer::for_test(3005));
        assert_eq!(seen[0].received_at, at);
    }

    #[test]
    fn a_slow_observer_drops_and_the_drop_is_counted() {
        let txs = create_transactions(3);
        let (observer, _) = recording_observer(false);
        let ingress = TxIngress::new(Some(observer));
        let screened = ingress.screen(txs, &remote(), SystemTime::now());
        assert_eq!(ingress.release(screened.early), (0, 3));
    }

    #[test]
    fn local_bodies_are_never_observed() {
        let txs = create_transactions(2);
        let (observer, _) = recording_observer(true);
        let ingress = TxIngress::new(Some(observer));
        let screened = ingress.screen(txs.clone(), &TxOrigin::Local, SystemTime::now());
        assert_eq!(screened, Screened { admitted: txs, early: Vec::new() });
    }

    #[test]
    fn observed_ids_are_bounded_oldest_first() {
        let mut recent = RecentTxIds::new(2);
        let ids: Vec<_> = create_transactions(3).iter().map(|tx| tx.tx_id()).collect();
        assert!(recent.claim(ids[0]));
        assert!(recent.claim(ids[1]));
        assert!(!recent.claim(ids[1]));
        assert!(recent.claim(ids[2]));
        assert!(recent.claim(ids[0]), "the oldest id was forgotten");
    }

    #[test]
    fn without_an_observer_nothing_is_observed() {
        let txs = create_transactions(2);
        let ingress = TxIngress::new(None);
        let screened = ingress.screen(txs.clone(), &remote(), SystemTime::now());
        assert_eq!(screened, Screened { admitted: txs, early: Vec::new() });
        assert_eq!(ingress.release(Vec::new()), (0, 0));
    }
}
