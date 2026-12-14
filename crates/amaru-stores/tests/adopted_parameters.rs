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

use amaru_kernel::{Epoch, ProtocolParameters};
use amaru_ledger::observers::{LedgerBlockEvent, LedgerObservers};

use crate::{empty_block_at, epoch_of, forward_to, make_state_in_epoch_with_snapshots, point, roll_forward};

#[test]
fn the_boundary_block_exports_the_new_epochs_parameters() {
    let first_slot = 69_200_000; // inside epoch 163
    let epoch = epoch_of(first_slot);
    let mut boundary_slot = first_slot + 1;
    while epoch_of(boundary_slot) == epoch {
        boundary_slot += 1;
    }
    let (mut state, _) = make_state_in_epoch_with_snapshots(epoch, &[epoch - 3, epoch - 2, epoch - 1]);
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
