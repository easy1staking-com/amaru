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

//! Optional hooks for embedders observing ledger progress.
//!
//! Observers are **outside** the consensus stage graph: the node never stops
//! itself based on these callbacks. The outer application decides lifecycle.
//!
//! # Semantics
//!
//! - Callbacks receive **short-lived references** and run on the ledger path.
//!   Long work or panics delay or abort ledger progress; clone needed pieces and
//!   hand them to another task if processing is non-trivial.
//! - UTxO deltas are a borrowed [`UtxoDiff`] of [`Arc`]'d outputs
//!   so observers can [`Arc::clone`] only when they need ownership (no forced deep
//!   copy or refcount bump on the hot path).
//! - [`LedgerObservers::on_block`] (and the adopt/undo convenience setters) fire
//!   only after a successful commit of the corresponding tip change:
//!   - **Adopt**: after a roll-forward commit path (volatile push, stable apply
//!     if any, epoch transition flush).
//!   - **Undo**: after a successful [`crate::state::State::switch_to_fork`], for
//!     each discarded volatile block, **tip-first**, before the corresponding
//!     adopt events of the new branch. Failed fork switches emit nothing.
//! - [`LedgerObservers::on_ledger_snapshot`] is opt-in and only runs when installed.
//!   [`StakeSummary`] / [`crate::summary::stake_distribution::StakeDistribution`]
//!   do not implement [`Clone`]; their fields (`accounts`, `pools`, `dreps`,
//!   scalars) and piece types ([`crate::summary::AccountState`],
//!   [`crate::summary::PoolState`], [`crate::summary::governance::DRepState`])
//!   do — clone only what you need.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use amaru_kernel::{Block, Credential, Epoch, IsHeader, Lovelace, Point, ProtocolParameters, TransactionRef};

/// UTxO delta carried by a tip block event (produced + consumed).
pub use crate::state::volatile::UtxoDiff;
use crate::{state::volatile::AnchoredVolatileFragment, summary::stake_distribution::StakeSummary};

/// A block that was successfully applied to the ledger tip.
///
/// The source [`Block`] and UTxO [`UtxoDiff`] are borrowed for the duration of the
/// observer callback. Clone individual fields (or [`Arc::clone`] outputs) only if
/// you need them after the callback returns.
#[derive(Debug, Clone, Copy)]
pub struct AdoptedBlock<'a> {
    pub point: Point,
    pub epoch: Epoch,
    pub block_height: u64,
    /// Source block; transaction bodies / witnesses / aux data live here.
    pub block: &'a Block,
    /// UTxO produced/consumed by this block.
    pub utxo: &'a UtxoDiff,
    /// The protocol parameters in force for this block's epoch, as the volatile ledger state holds them after the
    /// block (and any epoch transition it triggered) was applied: an embedder reads the new epoch's parameters from
    /// its first block, without waiting for the stable store to cross the boundary. `None` when the ledger cannot
    /// name them for certain (a fork switch's re-adopted block whose epoch the volatile state no longer reaches, or
    /// whose epoch's parameters the switch overwrote by flushing the transition out of it): no guess is exported.
    pub protocol_parameters: Option<&'a ProtocolParameters>,
    /// amaru-bot fork: the withdrawable reward balance after this block of every account the embedder watches
    /// ([`LedgerObservers::watch_reward_accounts`]), resolved exactly as the next block's validation resolves it
    /// (the stable store's balance with the volatile withdrawals and the pending epoch-boundary credit folded in), so
    /// a withdrawal built on it claims exactly the balance. A watched credential with no registered account is
    /// absent. `None` when nothing is watched, or when the ledger cannot name the balances for certain (the read
    /// failed, or a fork switch's re-adopted block below the new tip): no guess is exported.
    pub reward_balances: Option<&'a BTreeMap<Credential, Lovelace>>,
}

impl<'a> AdoptedBlock<'a> {
    pub fn from_block(
        epoch: Epoch,
        block: &'a Block,
        utxo: &'a UtxoDiff,
        protocol_parameters: Option<&'a ProtocolParameters>,
        reward_balances: Option<&'a BTreeMap<Credential, Lovelace>>,
    ) -> Self {
        let block_height = block.header.block_height().into_u64();
        let point = block.point();
        Self { point, epoch, block_height, block, utxo, protocol_parameters, reward_balances }
    }

    /// Transactions in block order (bodies, witnesses, validity, aux data) — all borrowed.
    pub fn transactions(&self) -> impl Iterator<Item = TransactionRef<'a>> + '_ {
        let invalid = &self.block.invalid_transactions;
        self.block.transaction_bodies.iter().zip(self.block.transaction_witnesses.iter()).enumerate().map(
            move |(ix, (body, witnesses))| TransactionRef {
                body,
                witnesses: witnesses.as_ref(),
                is_expected_valid: !invalid.contains(&(ix as u16)),
                auxiliary_data: self.block.auxiliary_data.get(&(ix as u16)),
            },
        )
    }
}

/// A previously adopted volatile block that was discarded (fork switch / rollback).
///
/// Transaction bodies are not retained on the volatile fragment, so undos expose the
/// UTxO delta only. Embedders that index by address should remove `utxo.produced` and
/// re-admit `utxo.consumed` keys (the pre-spend outputs must already be known from prior
/// adopt events or a bootstrap index).
#[derive(Debug, Clone, Copy)]
pub struct UndoneBlock<'a> {
    pub point: Point,
    pub epoch: Epoch,
    pub block_height: u64,
    /// UTxO produced/consumed by the undone block.
    pub utxo: &'a UtxoDiff,
}

impl<'a> UndoneBlock<'a> {
    pub fn from_anchored(fragment: &'a AnchoredVolatileFragment, epoch: Epoch) -> Self {
        let tip: Point = fragment.tip();
        let point = tip;
        let block_height = u64::from(tip.block_height());
        Self { point, epoch, block_height, utxo: &fragment.fragment.utxo }
    }
}

/// Point-relative block lifecycle delivered to [`LedgerObservers::on_block`].
///
/// Borrowed so the ledger does not force an extra clone of payload data.
#[derive(Debug, Clone, Copy)]
pub enum LedgerBlockEvent<'a> {
    /// A block was successfully applied to the tip.
    Adopted(AdoptedBlock<'a>),
    /// A previously applied volatile block was discarded (tip-first on fork switch).
    Undone(UndoneBlock<'a>),
}

/// Full stake summary that the node would otherwise discard after deriving the slim
/// in-memory [`crate::summary::stake_distribution::StakeDistribution`].
///
/// Opt-in only. Callbacks receive a short-lived reference while the ledger still
/// holds the value. The type is not [`Clone`]; clone individual fields / map
/// entries (`AccountState`, `PoolState`, `DRepState`, …) when ownership is needed.
pub type LedgerStateSnapshot = StakeSummary;

/// Callbacks installed on ledger [`crate::state::State`].
///
/// Handlers take references so the ledger does not force a clone. Callers that
/// need to process data off the ledger thread should clone only the fields they
/// need and hand them to another task.
#[derive(Clone, Default)]
pub struct LedgerObservers {
    block_observer: BlockObserver,
    snapshot_observer: SnapshotObserver,
}

#[derive(Clone, Default)]
pub struct BlockObserver {
    /// Unified tip block lifecycle (adopt + undo). Prefer this for reorg-safe indexes.
    on_block: Option<Arc<dyn Fn(LedgerBlockEvent<'_>) + Send + Sync>>,
    /// amaru-bot fork: the accounts whose reward balance every adopted block reports
    /// ([`AdoptedBlock::reward_balances`]).
    reward_accounts: Arc<BTreeSet<Credential>>,
}

impl BlockObserver {
    pub(crate) fn take(&mut self) -> Option<Arc<dyn Fn(LedgerBlockEvent<'_>) + Send + Sync>> {
        self.on_block.take()
    }

    pub(crate) fn put(&mut self, callback: Option<Arc<dyn Fn(LedgerBlockEvent<'_>) + Send + Sync>>) {
        self.on_block = callback;
    }

    pub(crate) fn notify_adopted(&self, adopted: AdoptedBlock<'_>) {
        if let Some(cb) = &self.on_block {
            cb(LedgerBlockEvent::Adopted(adopted));
        }
    }

    pub(crate) fn notify_undone(&self, undone: UndoneBlock<'_>) {
        if let Some(cb) = &self.on_block {
            cb(LedgerBlockEvent::Undone(undone));
        }
    }

    pub(crate) fn wants_events(&self) -> bool {
        self.on_block.is_some()
    }

    /// amaru-bot fork: the accounts watched with [`LedgerObservers::watch_reward_accounts`].
    pub(crate) fn reward_accounts(&self) -> &BTreeSet<Credential> {
        &self.reward_accounts
    }
}

#[derive(Clone, Default)]
pub struct SnapshotObserver {
    /// Invoked when a full stake summary is computed, before only the slim distribution is kept.
    on_ledger_snapshot: Option<Arc<dyn Fn(&LedgerStateSnapshot) + Send + Sync>>,
}

impl SnapshotObserver {
    pub(crate) fn notify(&self, summary: &StakeSummary) {
        if let Some(cb) = &self.on_ledger_snapshot {
            cb(summary);
        }
    }
}

impl LedgerObservers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn block_observer(&self) -> BlockObserver {
        self.block_observer.clone()
    }

    pub fn snapshot_observer(&self) -> SnapshotObserver {
        self.snapshot_observer.clone()
    }

    /// Install a unified block lifecycle handler (adopt and undo).
    pub fn on_block(mut self, handler: impl Fn(LedgerBlockEvent<'_>) + Send + Sync + 'static) -> Self {
        self.block_observer.on_block = Some(Arc::new(handler));
        self
    }

    /// Convenience: handle only successful adopts (ignores undos).
    ///
    /// Prefer [`Self::on_block`] when maintaining external UTxO indexes across fork switches.
    pub fn on_adopted_block(self, handler: impl Fn(AdoptedBlock<'_>) + Send + Sync + 'static) -> Self {
        self.on_block(move |event| {
            if let LedgerBlockEvent::Adopted(block) = event {
                handler(block);
            }
        })
    }

    /// amaru-bot fork: report the reward balance of these accounts with every adopted block
    /// ([`AdoptedBlock::reward_balances`]). A handful of account reads per block.
    pub fn watch_reward_accounts(mut self, accounts: impl IntoIterator<Item = Credential>) -> Self {
        self.block_observer.reward_accounts = Arc::new(accounts.into_iter().collect());
        self
    }

    pub fn on_ledger_snapshot(mut self, handler: impl Fn(&LedgerStateSnapshot) + Send + Sync + 'static) -> Self {
        self.snapshot_observer = SnapshotObserver { on_ledger_snapshot: Some(Arc::new(handler)) };
        self
    }
}

#[cfg(test)]
mod tests {
    use amaru_kernel::Hash;

    use super::*;

    /// amaru-bot fork: the watched reward accounts survive installing the block handler, before or after it.
    #[test]
    fn watched_reward_accounts_survive_the_block_handler_in_either_order() {
        let account = Credential::ScriptHash(Hash::new([7u8; 28]));
        let watched_first = LedgerObservers::new().watch_reward_accounts([account]).on_block(|_| {});
        let handler_first = LedgerObservers::new().on_block(|_| {}).watch_reward_accounts([account]);
        for observers in [watched_first, handler_first] {
            let block_observer = observers.block_observer();
            assert!(block_observer.wants_events());
            assert_eq!(block_observer.reward_accounts(), &BTreeSet::from([account]));
        }
    }
}
