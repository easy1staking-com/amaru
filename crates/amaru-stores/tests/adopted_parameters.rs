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

//! amaru-bot fork: an adopted block exports the protocol parameters of its own epoch, the boundary block included
//! (the volatile state's, after the epoch transition it triggered).

use std::sync::{Arc, Mutex};

use amaru_kernel::{Epoch, PREPROD_GLOBAL_PARAMETERS, ProtocolParameters};
use amaru_ledger::observers::{LedgerBlockEvent, LedgerObservers};
use amaru_ouroboros_traits::ForkSwitchOutcome;
use amaru_uplc::arena_pool::ArenaPool;

use crate::{
    MockStore, StateAcrossEpochBoundary, empty_block_at, epoch_of, forward_to, make_state_across_epoch_boundary, point,
    reward_balances::fork_state_in_epoch, roll_forward,
};

#[test]
fn the_boundary_block_exports_the_new_epochs_parameters() {
    let first_slot = 69_200_000; // inside epoch 163
    let epoch = epoch_of(first_slot);
    let mut boundary_slot = first_slot + 1;
    while epoch_of(boundary_slot) == epoch {
        boundary_slot += 1;
    }
    let mut state = fork_state_in_epoch(&MockStore::new(), first_slot - 1, &[epoch - 3, epoch - 2, epoch - 1]);
    let seen: Arc<Mutex<Vec<(Epoch, Option<ProtocolParameters>)>>> = Arc::default();
    let sink = seen.clone();
    state.set_observers(LedgerObservers::new().on_block(move |event| {
        if let LedgerBlockEvent::Adopted(b) = event {
            sink.lock().unwrap().push((b.epoch, b.protocol_parameters.cloned()));
        }
    }));

    forward_to(&mut state, point(boundary_slot - 3));
    roll_forward(&mut state, &empty_block_at(boundary_slot - 2));
    roll_forward(&mut state, &empty_block_at(boundary_slot));

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "two adopted blocks");
    assert_eq!(seen[0].0, epoch);
    assert_eq!(seen[1].0, epoch + 1, "the boundary block is the new epoch's");
    assert_eq!(seen[0].1.as_ref(), state.protocol_parameters_for(epoch), "epoch e's parameters before the boundary");
    let after = seen[1].1.as_ref().expect("the boundary block exports parameters");
    assert_eq!(Some(after), state.protocol_parameters_for(epoch + 1), "the new epoch's, from the boundary block");
}

/// On a fork switch that re-crosses the boundary, each re-adopted block exports its own epoch's parameters. The two
/// epochs' parameters are equal in value here (nothing is enacted), so they are told apart by address: the old epoch's
/// are the volatile state's own, the new epoch's are those of the pending transition.
#[test]
fn a_fork_switch_across_the_boundary_exports_each_epochs_own_parameters() {
    let StateAcrossEpochBoundary { mut state, boundary_slot, block_before, .. } = make_state_across_epoch_boundary();
    let epoch = epoch_of(boundary_slot - 1);
    let seen: Arc<Mutex<Vec<(Epoch, Option<usize>)>>> = Arc::default();
    let sink = seen.clone();
    let address = |parameters: &ProtocolParameters| std::ptr::from_ref(parameters).addr();
    state.set_observers(LedgerObservers::new().on_block(move |event| {
        if let LedgerBlockEvent::Adopted(b) = event {
            sink.lock().unwrap().push((b.epoch, b.protocol_parameters.map(address)));
        }
    }));

    let fork = vec![empty_block_at(boundary_slot - 1), empty_block_at(boundary_slot + 1)];
    match state.switch_to_fork(&block_before.point(), fork, &ArenaPool::new(1024, 0)) {
        Ok(ForkSwitchOutcome::Completed { .. }) => {}
        other => panic!("expected a completed switch, got: {other:?}"),
    }

    let old = state.protocol_parameters_for(epoch).map(address);
    let new = state.protocol_parameters_for(epoch + 1).map(address);
    assert!(old.is_some() && new.is_some() && old != new, "the transition is still pending");
    assert_eq!(*seen.lock().unwrap(), vec![(epoch, old), (epoch + 1, new)]);
}

/// When the fork's tip is late enough in the new epoch for the switch to flush the transition, the old epoch's
/// parameters are gone by the time its blocks are exported: they carry none, never the new epoch's.
#[test]
fn a_fork_switch_that_flushes_the_transition_exports_no_parameters_for_the_old_epoch() {
    let StateAcrossEpochBoundary { mut state, boundary_slot, block_before, .. } = make_state_across_epoch_boundary();
    let epoch = epoch_of(boundary_slot - 1);
    let seen: Arc<Mutex<Vec<(Epoch, Option<usize>)>>> = Arc::default();
    let sink = seen.clone();
    let address = |parameters: &ProtocolParameters| std::ptr::from_ref(parameters).addr();
    state.set_observers(LedgerObservers::new().on_block(move |event| {
        if let LedgerBlockEvent::Adopted(b) = event {
            sink.lock().unwrap().push((b.epoch, b.protocol_parameters.map(address)));
        }
    }));

    // The last stability window of the new epoch, where a pending transition is flushed.
    let late = boundary_slot + PREPROD_GLOBAL_PARAMETERS.epoch_length()
        - u64::from(PREPROD_GLOBAL_PARAMETERS.stability_window());
    let fork = vec![empty_block_at(boundary_slot - 1), empty_block_at(late)];
    match state.switch_to_fork(&block_before.point(), fork, &ArenaPool::new(1024, 0)) {
        Ok(ForkSwitchOutcome::Completed { .. }) => {}
        other => panic!("expected a completed switch, got: {other:?}"),
    }

    let new = state.protocol_parameters_for(epoch + 1).map(address);
    assert!(new.is_some());
    assert_eq!(*seen.lock().unwrap(), vec![(epoch, None), (epoch + 1, new)]);
}

/// amaru-bot fork: every adopted block reports the watched accounts' reward balances as the next block's validation
/// resolves them; an unregistered watched credential is absent, and nothing is reported when nothing is watched.
#[test]
fn adopted_blocks_report_the_watched_reward_balances() {
    use amaru_kernel::{Credential, Hash, Lovelace};
    use amaru_ledger::store::{Store, columns::accounts};
    use std::collections::BTreeMap;

    let first_slot = 69_200_000; // inside epoch 163
    let epoch = epoch_of(first_slot);
    let registered = Credential::ScriptHash(Hash::new([7u8; 28]));
    let unregistered = Credential::ScriptHash(Hash::new([8u8; 28]));
    let store = MockStore::new();
    store
        .db
        .save_bootstrap_accounts(std::iter::once((
            registered,
            accounts::Row { pool: None, deposit: 2_000_000, drep: None, rewards: 7_000_000 },
        )))
        .expect("seeding the account succeeds");
    let mut state = fork_state_in_epoch(&store, first_slot - 1, &[epoch - 3, epoch - 2, epoch - 1]);
    let seen: Arc<Mutex<Vec<Option<BTreeMap<Credential, Lovelace>>>>> = Arc::default();
    let sink = seen.clone();
    state.set_observers(
        LedgerObservers::new()
            .on_block(move |event| {
                if let LedgerBlockEvent::Adopted(b) = event {
                    sink.lock().unwrap().push(b.reward_balances.cloned());
                }
            })
            .watch_reward_accounts([registered, unregistered]),
    );
    forward_to(&mut state, point(first_slot));
    roll_forward(&mut state, &empty_block_at(first_slot + 1));
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen, vec![Some(BTreeMap::from([(registered, 7_000_000)]))], "the registered one, at its balance");

    // Nothing watched: nothing reported.
    let mut state = fork_state_in_epoch(&MockStore::new(), first_slot - 1, &[epoch - 3, epoch - 2, epoch - 1]);
    let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
    let sink = seen.clone();
    state.set_observers(LedgerObservers::new().on_block(move |event| {
        if let LedgerBlockEvent::Adopted(b) = event {
            sink.lock().unwrap().push(b.reward_balances.is_some());
        }
    }));
    forward_to(&mut state, point(first_slot));
    roll_forward(&mut state, &empty_block_at(first_slot + 1));
    assert_eq!(*seen.lock().unwrap(), vec![false]);
}
