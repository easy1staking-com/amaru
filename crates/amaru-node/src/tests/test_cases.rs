// Copyright 2024 PRAGMA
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

use std::sync::Arc;

use amaru_kernel::{
    BlockHeight, Hash, NetworkPoint, Slot, TransactionRef, any_headers_chain_with_root, utils::tests::run_strategy,
};
use amaru_ledger::state::volatile::VolatileFragment;
use amaru_mempool::InMemoryMempool;
use amaru_ouroboros::ResourceMempool;
use amaru_protocols::tx_submission::ingress::FilterVerdict;
use amaru_pure_stage::simulation::RandStdRng;

use crate::tests::{
    assertions::check_state,
    configuration::{INITIATOR_TXS_NB, NodeTestConfig},
    setup::{create_nodes, setup_logging},
    test_data::create_transactions,
};

/// The purpose of this test is to create two nodes in memory.
/// It uses a connection provider implemented with in-memory data structures to connect the two nodes.
#[test]
fn test_connect_nodes_in_memory() -> anyhow::Result<()> {
    setup_logging(true);

    // Use a slot in the Conway era (era tag 7) for Preprod which starts at slot 68774400
    // This ensures blocks created with era tag 7 are valid according to the era history
    let conway_start_slot = Slot::from(68774400);
    let root_point = NetworkPoint::Specific(conway_start_slot, Hash::new([0u8; 32]));
    let headers = run_strategy(any_headers_chain_with_root(5, root_point.with_height(BlockHeight::from(0))));
    let mut rng = RandStdRng::from_seed(42);
    let rt = tokio::runtime::Runtime::new()?;
    let mut nodes = create_nodes(
        &mut rng,
        vec![
            NodeTestConfig::initiator().with_chain_length(5).with_validated_blocks(vec![headers[0].clone()]),
            NodeTestConfig::responder().with_chain_length(5).with_validated_blocks(headers),
        ],
        rt.handle(),
    )?;
    nodes.run(&mut rng);

    // check that the initiator and responder resources contain eventually the same data.
    let resources = nodes.resources();
    check_state(&resources[0], &resources[1])?;
    Ok(())
}

/// A transaction refused by the embedder's [`Config::mempool_filter`](crate::Config::mempool_filter) never enters the
/// node's mempool, while the others offered by the same peer do. The node is assembled by `build_node`, so the filter is
/// the one installed with its production resources.
#[test]
fn the_embedder_mempool_filter_refuses_a_remote_transaction() -> anyhow::Result<()> {
    let root_point = NetworkPoint::Specific(Slot::from(68774400), Hash::new([0u8; 32]));
    let headers = run_strategy(any_headers_chain_with_root(5, root_point.with_height(BlockHeight::from(0))));
    let txs = create_transactions(INITIATOR_TXS_NB);
    let refused = txs[3].tx_id();
    let filter = Arc::new(move |tx: TransactionRef<'_>| FilterVerdict::from(tx.tx_id() != refused));

    let mut rng = RandStdRng::from_seed(42);
    let rt = tokio::runtime::Runtime::new()?;
    let mut nodes = create_nodes(
        &mut rng,
        vec![
            NodeTestConfig::initiator().with_chain_length(5).with_validated_blocks(vec![headers[0].clone()]),
            NodeTestConfig::responder()
                .with_chain_length(5)
                .with_validated_blocks(headers)
                .with_mempool(Arc::new(InMemoryMempool::new(Default::default())))
                .with_mempool_filter(filter),
        ],
        rt.handle(),
    )?;
    nodes.run(&mut rng);

    let mempool = nodes.resources()[1].get::<ResourceMempool<VolatileFragment>>()?.clone();
    let missing: Vec<_> = txs.iter().map(|tx| tx.tx_id()).filter(|id| !mempool.contains(id)).collect();
    assert_eq!(missing, vec![refused], "only the refused transaction is kept out of the mempool");
    Ok(())
}
