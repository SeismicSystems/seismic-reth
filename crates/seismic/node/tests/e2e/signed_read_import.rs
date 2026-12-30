//! End-to-end verification for the signed-read block-import policy (audit claim).
//!
//! A signed-read seismic transaction is an RPC `eth_call` construct that must never
//! execute as a state transition. The txpool/RPC gate rejects it on admission, but a
//! block imported via `engine_newPayload` bypasses the txpool. This test drives the
//! real engine `newPayload` handler with a block carrying a signed-read transaction —
//! the shape a Byzantine proposer could craft — and asserts the node rejects it.
//!
//! The gate lives in the consensus-type decoder (`SeismicTransactionSigned::typed_decode`),
//! which the payload→block conversion in `SeismicEngineValidator::ensure_well_formed_payload`
//! runs on every payload transaction, so a signed-read tx fails to decode at import.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test file - panics are
                                                                   // acceptable

use crate::common::e2e::{ensure_mock_purpose_keys, setup};
use alloy_consensus::proofs::calculate_transaction_root;
use alloy_primitives::{aliases::U96, Address, Bytes, TxKind, B256, U256};
use eyre::Result;
use reth_payload_primitives::PayloadTypes;
use reth_primitives_traits::SealedBlock;
use reth_seismic_node::engine::SeismicEngineTypes;
use reth_seismic_primitives::{SeismicBlock, SeismicTransactionSigned};
use reth_seismic_test_utils::get_signing_private_key;
use seismic_alloy_consensus::{
    SeismicSignature, SeismicTypedTransaction, TxSeismic, TxSeismicElements,
};
use std::time::Duration;

/// A `signed_read = true` seismic transaction. The signature is of the right length but does
/// not verify: the consensus decoder gates on `signed_read` before any signature verification,
/// so a dummy signature exercises exactly the path we care about.
fn signed_read_tx(chain_id: u64) -> SeismicTransactionSigned {
    let tx = TxSeismic {
        chain_id,
        nonce: 0,
        gas_price: 1,
        gas_limit: 21_000,
        gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        to: TxKind::Call(Address::with_last_byte(1)),
        value: U256::ZERO,
        input: Bytes::new(),
        seismic_elements: TxSeismicElements {
            encapsulated_key: TxSeismicElements::default().encapsulated_key,
            encryption_nonce: U96::ZERO,
            message_version: 2,
            recent_block_hash: B256::ZERO,
            expires_at_block: 1,
            signed_read: true,
        },
        authorization_list: vec![],
    };
    let signature = SeismicSignature::ml_dsa65_sign(&get_signing_private_key(), &B256::ZERO)
        .expect("test key or signature");
    SeismicTransactionSigned::new_unhashed(SeismicTypedTransaction::Seismic(tx), signature)
}

/// A block containing a signed-read seismic transaction must be rejected by
/// `engine_newPayload`, mirroring the txpool's signed-read admission policy.
#[tokio::test(flavor = "multi_thread")]
async fn test_new_payload_rejects_signed_read_tx() -> Result<()> {
    reth_tracing::init_test_tracing();
    ensure_mock_purpose_keys();

    let (mut nodes, _tasks, wallet) = setup(1).await?;
    let mut node = nodes.pop().unwrap();

    // Build — but do NOT submit — an empty payload on top of genesis to obtain a valid
    // block skeleton, then splice in the signed-read transaction and re-seal so the
    // transactions root and block hash stay internally consistent.
    let empty = node.new_payload().await?;
    let mut block: SeismicBlock = empty.block().clone().into_block();
    block.body.transactions.push(signed_read_tx(wallet.chain_id));
    block.header.transactions_root = calculate_transaction_root(&block.body.transactions);
    let sealed = SealedBlock::seal_slow(block);

    // Submit through the engine's newPayload handler. The signed-read tx must fail the
    // consensus-decode gate, so the payload is rejected rather than executed.
    //
    // This is Seismic-owned test code, not an upstream helper edit. The invalid payload should
    // return quickly; until our fork absorbs upstream reth#23837's e2e payload-helper fix, keep
    // intentional waits in this regression bounded so CI reports the stuck rejection path instead
    // of timing out the entire integration-test job.
    let result = tokio::time::timeout(
        Duration::from_secs(15),
        node.inner
            .add_ons_handle
            .beacon_engine_handle
            .new_payload(SeismicEngineTypes::block_to_payload(sealed)),
    )
    .await
    .expect("engine_newPayload timed out rejecting signed-read transaction");

    match result {
        Ok(status) => {
            assert!(
                status.is_invalid(),
                "engine_newPayload must reject a block with a signed-read transaction, got: {status:?}"
            );
            assert!(
                format!("{status:?}").to_lowercase().contains("signed-read"),
                "expected a signed-read rejection, got: {status:?}"
            );
        }
        Err(e) => {
            assert!(
                format!("{e:?}").to_lowercase().contains("signed-read"),
                "expected a signed-read rejection, got err: {e:?}"
            );
        }
    }

    Ok(())
}
