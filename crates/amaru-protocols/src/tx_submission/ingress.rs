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
//! queued for validation: the embedder's filter drops the bodies it refuses, which are never validated and
//! whose ids are remembered for a while so that later offers are not even fetched
//! ([`TxIngress::refused_among`]). The responder then queues the admitted bodies in the mempool stage's
//! mailbox, and only after that batch has been admitted to the mailbox hands the new bodies to the early
//! observer ([`TxIngress::release`]). An embedder that reacts to an early body by submitting a local child of it
//! therefore always enqueues the child behind its parent: the mempool stage processes its mailbox in order,
//! one message at a time, so the child is validated against a mempool that already holds the parent.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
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
///
/// Observation is keyed by transaction id, which covers the body but not the witnesses: copies that differ
/// only in their witnesses share one notification. The copy observed is the first one handed over, which may
/// be one whose witnesses were stripped or altered and that then fails validation, while a valid copy
/// delivered later by another peer is not observed again.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EarlyTx {
    pub tx_id: TransactionId,
    /// The transaction's CBOR exactly as the peer sent it.
    pub bytes: Bytes,
    /// The peer that delivered the body.
    pub peer: Peer,
    /// Wall-clock time at which the responder took the body off the wire.
    pub received_at: SystemTime,
    /// `false` when the embedder's filter refused the transaction. A refused transaction is never validated
    /// nor stored, so a local child spending its outputs is rejected for unknown inputs, and the mempool keeps
    /// that rejection of the child's exact bytes until the next tip. Chain only on admitted transactions.
    pub admitted: bool,
}

/// An embedder's observer of [`EarlyTx`]: it returns `true` when it took the transaction and `false` when it
/// dropped it.
///
/// It runs on the tx-submission responder, so it must never block: the expected implementation is a
/// `try_send` into a bounded channel. A slow observer loses transactions (each is offered once per node and
/// never again), and every `false` is counted in the `amaru_metrics_txEarlyPeekNum_int{outcome="dropped"}`
/// metric. A panic counts as a drop and is counted in `amaru_metrics_txIngressHookPanicNum_int{hook}`.
pub type EarlyTxObserver = Arc<dyn Fn(EarlyTx) -> bool + Send + Sync>;

/// An embedder's predicate over a transaction received from a remote peer: `true` admits it. It runs before
/// validation, on the tx-submission responder, so it must be pure and fast (no I/O, no blocking). A panic
/// admits the transaction and is counted in `amaru_metrics_txIngressHookPanicNum_int{hook="filter"}`.
///
/// A refusal is remembered by transaction id, which does not cover the witnesses: every copy of the body,
/// whatever its witnesses, is then refused for [`REFUSED_TX_IDS_TTL`]. Keep the predicate a function of the
/// body (and of what witnesses cannot change) so that this is the intended outcome.
pub type IngressFilter = Arc<dyn Fn(&WithOriginalBytes<Transaction>) -> bool + Send + Sync>;

pub type ResourceTxIngress = Arc<TxIngress>;

/// How many ids of already-observed transactions are kept so that re-offers from other peers do not reach
/// the observer again.
pub const OBSERVED_TX_IDS_CAPACITY: usize = 16_384;

/// How many ids of filter-refused transactions are kept, so that later offers are not fetched at all.
pub const REFUSED_TX_IDS_CAPACITY: usize = 4_096;

/// How long a filter-refused transaction id stays remembered.
pub const REFUSED_TX_IDS_TTL: Duration = Duration::from_secs(600);

/// The node-wide state behind the embedder's ingress hooks, shared by every tx-submission responder.
pub struct TxIngress {
    filter: Option<IngressFilter>,
    observer: Option<EarlyTxObserver>,
    observed: Mutex<RecentTxIds>,
    refused: Mutex<RefusedTxIds>,
    filter_panics: AtomicU64,
    observer_panics: AtomicU64,
}

/// The outcome of [`TxIngress::screen`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Screened {
    /// Bodies to queue for validation, in the order received.
    pub admitted: Vec<WithOriginalBytes<Transaction>>,
    /// Ids the filter refused; they are now remembered as refused.
    pub refused: Vec<TransactionId>,
    /// Bodies to hand to [`TxIngress::release`] once `admitted` is queued (refused ones too, flagged).
    pub early: Vec<EarlyTx>,
}

impl TxIngress {
    pub fn new(filter: Option<IngressFilter>, observer: Option<EarlyTxObserver>) -> Self {
        Self {
            filter,
            observer,
            observed: Mutex::new(RecentTxIds::new(OBSERVED_TX_IDS_CAPACITY)),
            refused: Mutex::new(RefusedTxIds::new(REFUSED_TX_IDS_CAPACITY, REFUSED_TX_IDS_TTL)),
            filter_panics: AtomicU64::new(0),
            observer_panics: AtomicU64::new(0),
        }
    }

    /// Split bodies received from `origin` into those to validate and those the filter refuses, and prepare an
    /// [`EarlyTx`] of each for the observer. Refused bodies are observed too (with `admitted: false`): the
    /// observer sees what peers send, the filter decides what this node validates and relays. Nothing is
    /// claimed here: [`release`](Self::release) takes the single notification per id, so a body whose batch
    /// never reaches the mempool stage leaves the id free for another peer's copy.
    ///
    /// Bodies from [`TxOrigin::Local`] are admitted as they are and never observed.
    pub fn screen(
        &self,
        txs: Vec<WithOriginalBytes<Transaction>>,
        origin: &TxOrigin,
        received_at: SystemTime,
        now: Instant,
    ) -> Screened {
        let TxOrigin::Remote(peer) = origin else {
            return Screened { admitted: txs, refused: Vec::new(), early: Vec::new() };
        };
        let (admitted, refused): (Vec<_>, Vec<_>) = match &self.filter {
            Some(filter) => txs.into_iter().partition(|tx| self.admits(filter, tx)),
            None => (txs, Vec::new()),
        };
        let early = if self.observer.is_some() {
            let as_early = |tx: &WithOriginalBytes<Transaction>, admitted: bool| EarlyTx {
                tx_id: tx.tx_id(),
                bytes: Bytes::copy_from_slice(tx.as_bytes()),
                peer: *peer,
                received_at,
                admitted,
            };
            admitted.iter().map(|tx| as_early(tx, true)).chain(refused.iter().map(|tx| as_early(tx, false))).collect()
        } else {
            Vec::new()
        };
        let refused: Vec<TransactionId> = refused.iter().map(|tx| tx.tx_id()).collect();
        if !refused.is_empty() {
            let mut cache = lock(&self.refused);
            for tx_id in &refused {
                cache.remember(*tx_id, now);
            }
        }
        Screened { admitted, refused, early }
    }

    /// A filter panic admits the transaction.
    fn admits(&self, filter: &IngressFilter, tx: &WithOriginalBytes<Transaction>) -> bool {
        catch_unwind(AssertUnwindSafe(|| filter(tx))).unwrap_or_else(|_| {
            self.filter_panics.fetch_add(1, Ordering::Relaxed);
            true
        })
    }

    /// Hand each transaction not observed before to the observer, claiming its single notification. Returns
    /// how many the observer took and how many it dropped (a panic is a drop).
    pub fn release(&self, early: Vec<EarlyTx>) -> (u64, u64) {
        let Some(observer) = &self.observer else {
            return (0, 0);
        };
        let fresh: Vec<EarlyTx> = {
            let mut observed = lock(&self.observed);
            early.into_iter().filter(|tx| observed.claim(tx.tx_id)).collect()
        };
        let mut delivered = 0;
        let mut dropped = 0;
        for tx in fresh {
            match catch_unwind(AssertUnwindSafe(|| observer(tx))) {
                Ok(true) => delivered += 1,
                Ok(false) => dropped += 1,
                Err(_) => {
                    self.observer_panics.fetch_add(1, Ordering::Relaxed);
                    dropped += 1;
                }
            }
        }
        (delivered, dropped)
    }

    /// Panics of the filter and of the observer since the last call.
    pub fn take_panics(&self) -> (u64, u64) {
        (self.filter_panics.swap(0, Ordering::Relaxed), self.observer_panics.swap(0, Ordering::Relaxed))
    }

    /// The ids among `tx_ids` that the filter refused recently: they need not be fetched again.
    pub fn refused_among(&self, tx_ids: &[TransactionId], now: Instant) -> BTreeSet<TransactionId> {
        if self.filter.is_none() {
            return BTreeSet::new();
        }
        let mut cache = lock(&self.refused);
        tx_ids.iter().copied().filter(|tx_id| cache.contains(tx_id, now)).collect()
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

/// A bounded set of transaction ids whose entries expire after `ttl`, forgetting the oldest first.
struct RefusedTxIds {
    capacity: usize,
    ttl: Duration,
    since: BTreeMap<TransactionId, Instant>,
    order: VecDeque<(TransactionId, Instant)>,
}

impl RefusedTxIds {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self { capacity, ttl, since: BTreeMap::new(), order: VecDeque::new() }
    }

    fn remember(&mut self, tx_id: TransactionId, now: Instant) {
        self.expire(now);
        self.since.insert(tx_id, now);
        self.order.push_back((tx_id, now));
        while self.since.len() > self.capacity {
            self.pop_oldest();
        }
    }

    fn contains(&mut self, tx_id: &TransactionId, now: Instant) -> bool {
        self.expire(now);
        self.since.contains_key(tx_id)
    }

    fn expire(&mut self, now: Instant) {
        while let Some((_, at)) = self.order.front()
            && now.saturating_duration_since(*at) >= self.ttl
        {
            self.pop_oldest();
        }
    }

    /// Drop the oldest entry. An id remembered twice keeps its latest time: the stale queue entry is skipped.
    fn pop_oldest(&mut self) {
        if let Some((tx_id, at)) = self.order.pop_front()
            && self.since.get(&tx_id) == Some(&at)
        {
            self.since.remove(&tx_id);
        }
    }
}

pub fn register_deserializers() -> DeserializerGuards {
    vec![
        amaru_pure_stage::register_data_deserializer::<ScreenTxsEffect>().boxed(),
        amaru_pure_stage::register_data_deserializer::<Screened>().boxed(),
        amaru_pure_stage::register_data_deserializer::<ReleaseEarlyTxsEffect>().boxed(),
        amaru_pure_stage::register_data_deserializer::<RefusedAmongEffect>().boxed(),
        amaru_pure_stage::register_data_deserializer::<BTreeSet<TransactionId>>().boxed(),
    ]
}

fn record_ingress_metrics(resources: &Resources, metrics: TxIngressMetrics) {
    if let Ok(meter) = resources.get::<ResourceMeter>() {
        MetricsEvent::ProtocolMetrics(ProtocolMetrics::TxIngress(metrics)).record_to_meter(&meter);
    }
}

fn record_panics(resources: &Resources, ingress: &TxIngress) {
    let (filter_panics, observer_panics) = ingress.take_panics();
    if filter_panics > 0 || observer_panics > 0 {
        record_ingress_metrics(resources, TxIngressMetrics { filter_panics, observer_panics, ..Default::default() });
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
            Some(ingress) => {
                let screened = ingress.screen(txs, &origin, SystemTime::now(), Instant::now());
                record_panics(&resources, &ingress);
                screened
            }
            None => Screened { admitted: txs, refused: Vec::new(), early: Vec::new() },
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
        // Clone the handle out: the observer must not run under the resource registry's lock.
        let ingress = resources.get::<ResourceTxIngress>().ok().map(|ingress| ingress.clone());
        if let Some(ingress) = ingress {
            let (early_delivered, early_dropped) = ingress.release(self.early);
            record_ingress_metrics(
                &resources,
                TxIngressMetrics { early_delivered, early_dropped, ..Default::default() },
            );
            record_panics(&resources, &ingress);
        }
        Box::pin(std::future::ready(Box::new(()) as Box<dyn SendData>))
    }
}

/// [`TxIngress::refused_among`] on the ids of one `ReplyTxIds`, counting the offers that will not be fetched.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RefusedAmongEffect {
    tx_ids: Vec<TransactionId>,
}

impl RefusedAmongEffect {
    pub fn new(tx_ids: Vec<TransactionId>) -> Self {
        Self { tx_ids }
    }
}

impl ExternalEffectAPI for RefusedAmongEffect {
    type Response = BTreeSet<TransactionId>;

    fn run(self: Box<Self>, resources: Resources) -> BoxFuture<'static, Box<dyn SendData>> {
        let refused = match resources.get::<ResourceTxIngress>() {
            Ok(ingress) => ingress.refused_among(&self.tx_ids, Instant::now()),
            Err(_) => BTreeSet::new(),
        };
        if !refused.is_empty() {
            record_ingress_metrics(
                &resources,
                TxIngressMetrics { refused_offers_skipped: refused.len() as u64, ..Default::default() },
            );
        }
        self.wrap_sync(refused)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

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

    fn refusing(tx_id: TransactionId) -> IngressFilter {
        Arc::new(move |tx: &WithOriginalBytes<Transaction>| tx.tx_id() != tx_id)
    }

    #[test]
    fn a_remote_body_is_observed_once_with_its_original_bytes_and_peer() {
        let txs = create_transactions(2);
        let (observer, seen) = recording_observer(true);
        let ingress = TxIngress::new(None, Some(observer));
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(7);

        let first = ingress.screen(txs.clone(), &remote(), at, Instant::now());
        let again = ingress.screen(txs.clone(), &TxOrigin::Remote(Peer::for_test(3006)), at, Instant::now());

        assert_eq!(first.admitted, txs);
        assert!(first.refused.is_empty());
        assert_eq!(first.early.len(), 2);
        assert_eq!(again.admitted, txs);
        assert_eq!(ingress.release(first.early), (2, 0));
        assert_eq!(ingress.release(again.early), (0, 0), "a re-offer from another peer must not be observed again");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].tx_id, txs[0].tx_id());
        assert_eq!(seen[0].bytes.as_ref(), txs[0].as_bytes());
        assert_eq!(seen[0].peer, Peer::for_test(3005));
        assert_eq!(seen[0].received_at, at);
        assert!(seen[0].admitted);
    }

    #[test]
    fn a_slow_observer_drops_and_the_drop_is_counted() {
        let txs = create_transactions(3);
        let (observer, _) = recording_observer(false);
        let ingress = TxIngress::new(None, Some(observer));
        let screened = ingress.screen(txs, &remote(), SystemTime::now(), Instant::now());
        assert_eq!(ingress.release(screened.early), (0, 3));
    }

    #[test]
    fn local_bodies_are_neither_observed_nor_filtered() {
        let txs = create_transactions(2);
        let (observer, _) = recording_observer(true);
        let ingress = TxIngress::new(Some(Arc::new(|_: &WithOriginalBytes<Transaction>| false)), Some(observer));
        let screened = ingress.screen(txs.clone(), &TxOrigin::Local, SystemTime::now(), Instant::now());
        assert_eq!(screened, Screened { admitted: txs, refused: Vec::new(), early: Vec::new() });
    }

    #[test]
    fn refused_bodies_are_observed_but_not_admitted() {
        let txs = create_transactions(2);
        let (observer, _) = recording_observer(true);
        let ingress = TxIngress::new(Some(refusing(txs[1].tx_id())), Some(observer));
        let screened = ingress.screen(txs.clone(), &remote(), SystemTime::now(), Instant::now());
        assert_eq!(screened.admitted, vec![txs[0].clone()]);
        assert_eq!(screened.refused, vec![txs[1].tx_id()]);
        let flagged: Vec<_> = screened.early.iter().map(|tx| (tx.tx_id, tx.admitted)).collect();
        assert_eq!(flagged, vec![(txs[0].tx_id(), true), (txs[1].tx_id(), false)]);
    }

    #[test]
    fn an_unreleased_body_leaves_its_id_free_for_another_peer() {
        let txs = create_transactions(1);
        let (observer, seen) = recording_observer(true);
        let ingress = TxIngress::new(None, Some(observer));
        // The first responder screened the body but never released it (e.g. it was aborted while queueing).
        let _abandoned = ingress.screen(txs.clone(), &remote(), SystemTime::now(), Instant::now());
        let other = ingress.screen(txs, &TxOrigin::Remote(Peer::for_test(3006)), SystemTime::now(), Instant::now());
        assert_eq!(ingress.release(other.early), (1, 0));
        assert_eq!(seen.lock().unwrap()[0].peer, Peer::for_test(3006));
    }

    #[test]
    fn a_panicking_filter_admits_and_a_panicking_observer_drops_and_both_are_counted() {
        let txs = create_transactions(2);
        let ingress = TxIngress::new(
            Some(Arc::new(|_: &WithOriginalBytes<Transaction>| panic!("filter bug"))),
            Some(Arc::new(|_: EarlyTx| panic!("observer bug"))),
        );
        let screened = ingress.screen(txs.clone(), &remote(), SystemTime::now(), Instant::now());
        assert_eq!(screened.admitted, txs);
        assert!(screened.refused.is_empty());
        assert_eq!(ingress.release(screened.early), (0, 2));
        assert_eq!(ingress.take_panics(), (2, 2));
        assert_eq!(ingress.take_panics(), (0, 0));
    }

    #[test]
    fn refused_bodies_are_remembered_until_the_ttl_expires() {
        let txs = create_transactions(3);
        let refused_id = txs[1].tx_id();
        let ingress = TxIngress::new(Some(refusing(refused_id)), None);
        let now = Instant::now();

        let screened = ingress.screen(txs.clone(), &remote(), SystemTime::now(), now);

        assert_eq!(screened.admitted, vec![txs[0].clone(), txs[2].clone()]);
        assert_eq!(screened.refused, vec![refused_id]);
        assert!(screened.early.is_empty(), "no observer, nothing to observe");
        let ids: Vec<_> = txs.iter().map(|tx| tx.tx_id()).collect();
        assert_eq!(ingress.refused_among(&ids, now + Duration::from_secs(1)), BTreeSet::from([refused_id]));
        assert!(ingress.refused_among(&ids, now + REFUSED_TX_IDS_TTL).is_empty());
    }

    #[test]
    fn refused_ids_are_bounded_oldest_first() {
        let mut cache = RefusedTxIds::new(2, Duration::from_secs(60));
        let ids: Vec<_> = create_transactions(3).iter().map(|tx| tx.tx_id()).collect();
        let now = Instant::now();
        for id in &ids {
            cache.remember(*id, now);
        }
        assert!(!cache.contains(&ids[0], now));
        assert!(cache.contains(&ids[1], now));
        assert!(cache.contains(&ids[2], now));
    }

    #[test]
    fn a_re_remembered_id_keeps_its_latest_time() {
        let mut cache = RefusedTxIds::new(8, Duration::from_secs(60));
        let id = create_transactions(1)[0].tx_id();
        let now = Instant::now();
        cache.remember(id, now);
        cache.remember(id, now + Duration::from_secs(30));
        assert!(cache.contains(&id, now + Duration::from_secs(70)));
        assert!(!cache.contains(&id, now + Duration::from_secs(90)));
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
    fn without_hooks_nothing_is_refused_or_observed() {
        let txs = create_transactions(2);
        let ingress = TxIngress::new(None, None);
        let screened = ingress.screen(txs.clone(), &remote(), SystemTime::now(), Instant::now());
        assert_eq!(screened, Screened { admitted: txs.clone(), refused: Vec::new(), early: Vec::new() });
        assert_eq!(ingress.release(Vec::new()), (0, 0));
        let ids: Vec<_> = txs.iter().map(|tx| tx.tx_id()).collect();
        assert!(ingress.refused_among(&ids, Instant::now()).is_empty());
    }
}
