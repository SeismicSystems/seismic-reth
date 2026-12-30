#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::SeismicRpcTxConverter;
use alloy_consensus::{TxEip1559, TxEip2930};
use alloy_primitives::{hex, Address, Signature, TxKind, B256, U256};
use alloy_rpc_types_eth::TransactionInfo;
use reth_primitives_traits::SignedTransaction;
use reth_rpc_convert::transaction::RpcTxConverter;
use reth_seismic_primitives::SeismicTransactionSigned;
use reth_seismic_test_utils::{get_seismic_tx, get_signing_address, get_signing_private_key};
use seismic_alloy_consensus::{SeismicSignature, SeismicTypedTransaction, ML_DSA_65_SCHEME_NAME};

/// The post-quantum signature keys, and the names they had before the `pq` prefix.
const PQ_KEYS: [&str; 3] = ["signatureScheme", "pqPublicKey", "pqSignature"];
const RETIRED_KEYS: [&str; 2] = ["publicKey", "signature"];

fn eip1559() -> TxEip1559 {
    TxEip1559 {
        chain_id: 5124,
        nonce: 7,
        gas_limit: 120_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(Address::repeat_byte(0x42)),
        value: U256::from(1234u64),
        ..Default::default()
    }
}

/// One ML-DSA-65 transaction of each type that can carry a post-quantum signature.
fn ml_dsa_transactions() -> Vec<SeismicTransactionSigned> {
    let sender = get_signing_address();
    [
        SeismicTypedTransaction::Eip2930(TxEip2930 {
            chain_id: 5124,
            nonce: 6,
            gas_price: 2_000_000_000,
            gas_limit: 120_000,
            to: TxKind::Call(Address::repeat_byte(0x42)),
            ..Default::default()
        }),
        SeismicTypedTransaction::Eip1559(eip1559()),
        SeismicTypedTransaction::Seismic(get_seismic_tx(sender, B256::ZERO)),
    ]
    .into_iter()
    .map(|tx| {
        let signature =
            SeismicSignature::ml_dsa65_sign(&get_signing_private_key(), &tx.signature_hash())
                .expect("test key or signature");
        SeismicTransactionSigned::new_unhashed(tx, signature)
    })
    .collect()
}

fn ecdsa_transaction() -> (SeismicTransactionSigned, Signature) {
    let signature = Signature::new(U256::from(0x1234u64), U256::from(0x5678u64), true);
    let tx = SeismicTransactionSigned::new_unhashed(
        SeismicTypedTransaction::Eip1559(eip1559()),
        SeismicSignature::Ecdsa(signature),
    );
    (tx, signature)
}

/// A pending transaction and a mined one.
fn tx_infos(hash: B256) -> [TransactionInfo; 2] {
    [
        TransactionInfo::default(),
        TransactionInfo {
            hash: Some(hash),
            index: Some(3),
            block_hash: Some(B256::repeat_byte(0xaa)),
            block_number: Some(10),
            base_fee: Some(1_000_000_000),
        },
    ]
}

fn default_json(
    tx: &SeismicTransactionSigned,
    signer: Address,
    info: TransactionInfo,
) -> serde_json::Value {
    let tx = SeismicRpcTxConverter::new().convert_rpc_tx(tx.clone(), signer, info).unwrap();
    serde_json::to_value(tx).unwrap()
}

fn opt_in_json(
    tx: &SeismicTransactionSigned,
    signer: Address,
    info: TransactionInfo,
) -> serde_json::Value {
    let tx =
        SeismicRpcTxConverter::convert_rpc_tx_with_pq_signatures(tx.clone(), signer, info).unwrap();
    serde_json::to_value(tx).unwrap()
}

fn assert_zero_sentinels(json: &serde_json::Value) {
    for key in ["r", "s", "v", "yParity"] {
        assert_eq!(json[key], "0x0", "{key}");
    }
}

#[test]
fn default_conversion_redacts_ml_dsa_signatures_and_keeps_hash_and_sender() {
    let sender = get_signing_address();
    for tx in ml_dsa_transactions() {
        for info in tx_infos(*tx.tx_hash()) {
            let json = default_json(&tx, sender, info);
            assert_zero_sentinels(&json);
            for key in PQ_KEYS.iter().chain(&RETIRED_KEYS) {
                assert!(json.get(key).is_none(), "default JSON must omit {key}");
            }
            assert_eq!(json["hash"], serde_json::json!(tx.tx_hash()));
            assert_eq!(json["from"], serde_json::json!(sender));
        }
    }
}

#[test]
fn opt_in_conversion_adds_only_the_post_quantum_signature_fields() {
    let sender = get_signing_address();
    for tx in ml_dsa_transactions() {
        let pq = tx.signature().as_ml_dsa65().unwrap().clone();
        for info in tx_infos(*tx.tx_hash()) {
            let mut json = opt_in_json(&tx, sender, info);
            assert_zero_sentinels(&json);
            assert_eq!(json["signatureScheme"], ML_DSA_65_SCHEME_NAME);
            assert_eq!(json["pqPublicKey"], format!("0x{}", hex::encode(pq.public_key())));
            assert_eq!(json["pqSignature"], format!("0x{}", hex::encode(pq.signature())));
            for key in RETIRED_KEYS {
                assert!(json.get(key).is_none(), "opt-in JSON must not use {key}");
            }

            // Apart from those three fields the two forms are the same object.
            let object = json.as_object_mut().unwrap();
            for key in PQ_KEYS {
                object.remove(key).unwrap();
            }
            assert_eq!(json, default_json(&tx, sender, info));
        }
    }
}

/// `eth_simulateV1` builds the transaction of an ML-DSA-65 signed request with a placeholder
/// signature. It converts, to the same redacted object on both paths, with its own hash.
#[test]
fn simulated_placeholder_signatures_convert_to_the_redacted_form() {
    let sender = get_signing_address();
    for signed in ml_dsa_transactions() {
        let tx = SeismicTransactionSigned::new_unhashed(
            signed.into_parts().0,
            SeismicSignature::dummy_ml_dsa65(),
        );
        for info in tx_infos(*tx.tx_hash()) {
            let json = default_json(&tx, sender, info);
            assert_zero_sentinels(&json);
            for key in PQ_KEYS.iter().chain(&RETIRED_KEYS) {
                assert!(json.get(key).is_none(), "placeholder JSON must omit {key}");
            }
            assert_eq!(json["hash"], serde_json::json!(tx.tx_hash()));
            assert_eq!(json["from"], serde_json::json!(sender));
            assert_eq!(json, opt_in_json(&tx, sender, info));
        }
    }
}

#[test]
fn simulated_pq_placeholder_still_requires_a_valid_kem_width() {
    let mut tx = get_seismic_tx(get_signing_address(), B256::ZERO);
    tx.seismic_elements.encapsulated_key = Default::default();
    let simulated = SeismicTransactionSigned::new_unhashed(
        SeismicTypedTransaction::Seismic(tx),
        SeismicSignature::dummy_ml_dsa65(),
    );
    assert!(super::envelope(simulated).is_err());
}

#[test]
fn ecdsa_transactions_are_emitted_unchanged_on_both_paths() {
    let sender = Address::repeat_byte(0x11);
    let (tx, signature) = ecdsa_transaction();
    for info in tx_infos(*tx.tx_hash()) {
        let json = default_json(&tx, sender, info);
        assert_eq!(json["r"], format!("{:#x}", signature.r()));
        assert_eq!(json["s"], format!("{:#x}", signature.s()));
        assert_eq!(json["v"], "0x1");
        assert_eq!(json["yParity"], "0x1");
        assert_eq!(json["hash"], serde_json::json!(tx.tx_hash()));
        assert_eq!(json["from"], serde_json::json!(sender));
        for key in PQ_KEYS.iter().chain(&RETIRED_KEYS) {
            assert!(json.get(key).is_none(), "ECDSA JSON must not carry {key}");
        }
        assert_eq!(json, opt_in_json(&tx, sender, info));
    }
}
