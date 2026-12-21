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

//! amaru-bot fork: a watched account's exported reward balance ([`AdoptedBlock::reward_balances`]) is the live
//! ledger's at the block, the volatile state over the stable store: a recent withdrawal zeroes it, the boundary
//! block's reward credit is in it, and after a fork switch only the new tip carries it. The stable store's row
//! (7 ADA here) never moves in these tests, so a balance read from it alone fails every one of them.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use amaru_kernel::{Credential, Hash, Lovelace, Point, PoolId};
use amaru_ledger::{
    observers::{LedgerBlockEvent, LedgerObservers},
    state::{State, volatile::VolatileFragment},
    store::{Store, columns::accounts},
};
use amaru_ouroboros_traits::ForkSwitchOutcome;
use amaru_stores::rocksdb::RocksDBHistoricalStores;
use amaru_uplc::arena_pool::ArenaPool;

use crate::{MockStore, empty_block_at, epoch_of, forward_to, point, roll_forward};

/// amaru-bot fork tests: a ledger state over `store` whose stable tip is `tip_slot`, with the snapshots of
/// `snapshot_epochs`. With the most recent snapshot the epoch before the tip's, the ledger is in the tip's epoch.
pub fn fork_state_in_epoch(
    store: &MockStore,
    tip_slot: u64,
    snapshot_epochs: &[amaru_kernel::Epoch],
) -> State<MockStore, RocksDBHistoricalStores> {
    let state = store.make_state_with_tip_and_snapshots(tip_slot, snapshot_epochs);
    assert_eq!(state.epoch(), epoch_of(tip_slot), "the ledger is in the epoch of its tip");
    state
}

const STABLE: Lovelace = 7_000_000;
const CREDIT: Lovelace = 3_000_000;

fn watched() -> Credential {
    Credential::ScriptHash(Hash::new([7u8; 28]))
}

type Seen = Arc<Mutex<Vec<(Point, Option<BTreeMap<Credential, Lovelace>>)>>>;

/// A state in epoch 163 whose stable store holds the watched account at [`STABLE`], with every adopted block's
/// exported balances recorded, and the first slot of epoch 164.
#[expect(clippy::expect_used)]
fn watched_state(credits: BTreeMap<Credential, Lovelace>) -> (State<MockStore, RocksDBHistoricalStores>, Seen, u64) {
    let first_slot = 69_200_000; // inside epoch 163
    let epoch = epoch_of(first_slot);
    let mut boundary_slot = first_slot + 1;
    while epoch_of(boundary_slot) == epoch {
        boundary_slot += 1;
    }
    let store = MockStore::new();
    store
        .db
        .save_bootstrap_accounts(std::iter::once((
            watched(),
            accounts::Row { pool: None, deposit: 2_000_000, drep: None, rewards: STABLE },
        )))
        .expect("seeding the account succeeds");
    let mut state = fork_state_in_epoch(&store, first_slot - 1, &[epoch - 3, epoch - 2, epoch - 1]);
    state.credit_rewards(credits);
    let seen: Seen = Arc::default();
    let sink = seen.clone();
    state.set_observers(
        LedgerObservers::new()
            .on_block(move |event| {
                if let LedgerBlockEvent::Adopted(b) = event {
                    sink.lock().expect("lock").push((b.point, b.reward_balances.cloned()));
                }
            })
            .watch_reward_accounts([watched()]),
    );
    (state, seen, boundary_slot)
}

/// A volatile block withdrawing the watched account's rewards (the ledger's effect of a withdrawal: the balance is
/// reset), pushed without notifying the observers.
#[expect(clippy::expect_used)]
fn withdraw_at(state: &mut State<MockStore, RocksDBHistoricalStores>, slot: u64) {
    let mut fragment = VolatileFragment::default();
    fragment.withdrawals.insert(watched());
    state.forward_fragment(fragment.anchor(point(slot), PoolId::new([0u8; 28]))).expect("forward");
}

fn balance(amount: Lovelace) -> Option<BTreeMap<Credential, Lovelace>> {
    Some(BTreeMap::from([(watched(), amount)]))
}

#[expect(clippy::expect_used)]
fn balances(seen: &Seen) -> Vec<Option<BTreeMap<Credential, Lovelace>>> {
    seen.lock().expect("lock").iter().map(|(_, b)| b.clone()).collect()
}

#[test]
fn a_withdrawal_in_a_recent_volatile_block_resets_the_balance() {
    let (mut state, seen, boundary_slot) = watched_state(BTreeMap::new());
    let slot = boundary_slot - 1_000;
    forward_to(&mut state, point(slot));
    roll_forward(&mut state, &empty_block_at(slot + 1));
    withdraw_at(&mut state, slot + 2);
    roll_forward(&mut state, &empty_block_at(slot + 3));
    assert_eq!(balances(&seen), vec![balance(STABLE), balance(0)], "the stable row, then nothing after the withdrawal");
}

#[test]
fn the_boundary_block_credits_the_epochs_rewards_and_a_later_withdrawal_takes_them() {
    let (mut state, seen, boundary_slot) = watched_state(BTreeMap::from([(watched(), CREDIT)]));
    forward_to(&mut state, point(boundary_slot - 3));
    roll_forward(&mut state, &empty_block_at(boundary_slot - 2));
    roll_forward(&mut state, &empty_block_at(boundary_slot));
    withdraw_at(&mut state, boundary_slot + 1);
    roll_forward(&mut state, &empty_block_at(boundary_slot + 2));
    assert_eq!(
        balances(&seen),
        vec![balance(STABLE), balance(STABLE + CREDIT), balance(0)],
        "before the boundary; with its credit; withdrawn after the credit"
    );
}

#[test]
fn a_withdrawal_before_the_boundary_leaves_only_the_boundary_credit() {
    let (mut state, seen, boundary_slot) = watched_state(BTreeMap::from([(watched(), CREDIT)]));
    forward_to(&mut state, point(boundary_slot - 4));
    withdraw_at(&mut state, boundary_slot - 3);
    roll_forward(&mut state, &empty_block_at(boundary_slot - 2));
    roll_forward(&mut state, &empty_block_at(boundary_slot));
    assert_eq!(balances(&seen), vec![balance(0), balance(CREDIT)], "withdrawn in the old epoch, then credited");
}

#[test]
fn after_a_fork_switch_only_the_new_tip_carries_the_new_chains_balance() {
    let (mut state, seen, boundary_slot) = watched_state(BTreeMap::from([(watched(), CREDIT)]));
    forward_to(&mut state, point(boundary_slot - 3));
    let block1 = empty_block_at(boundary_slot - 2);
    roll_forward(&mut state, &block1);
    roll_forward(&mut state, &empty_block_at(boundary_slot));
    // The replaced chain withdraws after the credit; the fork does not.
    withdraw_at(&mut state, boundary_slot + 1);
    seen.lock().expect("lock").clear();

    let block3 = empty_block_at(boundary_slot + 2);
    let block4 = empty_block_at(boundary_slot + 3);
    let (p3, p4) = (block3.point(), block4.point());
    match state.switch_to_fork(&block1.point(), vec![block3, block4], &ArenaPool::new(1024, 0)) {
        Ok(ForkSwitchOutcome::Completed { .. }) => {}
        other => panic!("expected a completed switch, got: {other:?}"),
    }
    let seen = seen.lock().expect("lock").clone();
    assert_eq!(
        seen,
        vec![(p3, None), (p4, balance(STABLE + CREDIT))],
        "the re-adopted block below the tip carries nothing; the tip carries the fork's balance (credited, not withdrawn)"
    );
}
