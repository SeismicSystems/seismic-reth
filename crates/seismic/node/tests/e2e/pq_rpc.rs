//! ML-DSA-65 transactions are emitted in the Ethereum-compatible redacted shape on every RPC
//! surface that returns transaction objects. Only the five endpoints that accept
//! `includePqSignatures` return the post-quantum signature fields, and only when asked.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use super::integration::setup_test_node;
use crate::common::rpc::get_nonce;
use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{address, hex, Address, Bytes, Signature, TxKind, B256, U256};
use jsonrpsee::{
    core::{client::ClientT, params::ArrayParams, ClientError},
    http_client::HttpClient,
    rpc_params,
};
use reth_primitives_traits::{crypto::secp256k1::sign_message, SignedTransaction};
use reth_seismic_primitives::SeismicTransactionSigned;
use reth_seismic_test_utils::SIGNING_KEY_SEED;
use seismic_alloy_consensus::{
    SeismicSignature, SeismicTypedTransaction, ML_DSA_65_SCHEME_NAME, ML_DSA_65_SIGNATURE_GAS,
};
use serde_json::Value;

/// The post-quantum signature keys, and the names they had before the `pq` prefix.
const PQ_KEYS: [&str; 3] = ["signatureScheme", "pqPublicKey", "pqSignature"];
const RETIRED_KEYS: [&str; 2] = ["publicKey", "signature"];

/// The ECDSA dev account, funded by the dev genesis: the address of the first Anvil key, whose
/// bytes are also the seed of the post-quantum test wallet.
pub(super) const ECDSA_DEV_ACCOUNT: Address =
    address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");

/// Signs `hash` as [`ECDSA_DEV_ACCOUNT`].
pub(super) fn ecdsa_sign(hash: B256) -> Signature {
    sign_message(B256::from(SIGNING_KEY_SEED), hash).unwrap()
}

fn transfer(chain_id: u64, nonce: u64, signature_gas: u64) -> TxEip1559 {
    TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000 + signature_gas,
        max_fee_per_gas: 20e9 as u128,
        max_priority_fee_per_gas: 1e9 as u128,
        to: TxKind::Call(Address::repeat_byte(0x42)),
        value: U256::from(1),
        ..Default::default()
    }
}

pub(super) fn raw<T: Into<SeismicTypedTransaction>>(
    tx: T,
    signature: SeismicSignature,
) -> (Bytes, B256) {
    let signed = SeismicTransactionSigned::new_unhashed(tx.into(), signature);
    (signed.encoded_2718().into(), *signed.tx_hash())
}

pub(super) async fn send(client: &HttpClient, raw: &Bytes) -> Result<B256, ClientError> {
    client.request("eth_sendRawTransaction", rpc_params![raw]).await
}

pub(super) async fn get(client: &HttpClient, method: &str, params: ArrayParams) -> Value {
    client.request(method, params).await.unwrap_or_else(|error| panic!("{method}: {error}"))
}

fn assert_redacted(json: &Value, hash: B256, from: Address, surface: &str) {
    assert_eq!(json["hash"], serde_json::json!(hash), "{surface}");
    assert_eq!(json["from"], serde_json::json!(from), "{surface}");
    for key in ["r", "s", "v", "yParity"] {
        assert_eq!(json[key], "0x0", "{surface}: {key}");
    }
    for key in PQ_KEYS.iter().chain(&RETIRED_KEYS) {
        assert!(json.get(key).is_none(), "{surface} must omit {key}");
    }
}

fn assert_ecdsa(json: &Value, hash: B256, from: Address, signature: &Value, surface: &str) {
    assert_eq!(json["hash"], serde_json::json!(hash), "{surface}");
    assert_eq!(json["from"], serde_json::json!(from), "{surface}");
    for key in ["r", "s", "v", "yParity"] {
        assert_eq!(json[key], signature[key], "{surface}: {key}");
    }
    for key in PQ_KEYS.iter().chain(&RETIRED_KEYS) {
        assert!(json.get(key).is_none(), "{surface} must not carry {key}");
    }
}

/// The transaction objects of one sender in a `txpool_content`-shaped map.
fn pooled(content: &Value, sender: Address) -> Vec<Value> {
    content
        .as_object()
        .unwrap()
        .iter()
        .filter(|(address, _)| address.parse::<Address>().unwrap() == sender)
        .flat_map(|(_, by_nonce)| by_nonce.as_object().unwrap().values().cloned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn ml_dsa_transactions_are_redacted_on_every_rpc_surface() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;
    let pq_signer = &wallet.inner;
    let pq_from = pq_signer.address();
    let ecdsa_from = ECDSA_DEV_ACCOUNT;

    // A full pending-transaction filter, installed before anything is submitted.
    let filter: Value = get(&client, "eth_newPendingTransactionFilter", rpc_params![true]).await;

    let pq_nonce = get_nonce(&client, pq_from).await;
    let pq_tx = transfer(chain_id, pq_nonce, ML_DSA_65_SIGNATURE_GAS);
    let pq_signature = pq_signer
        .sign_hash(&<TxEip1559 as SignableTransaction<SeismicSignature>>::signature_hash(&pq_tx))
        .expect("test signature");
    let (pq_raw, pq_hash) = raw(pq_tx, SeismicSignature::MlDsa65(pq_signature.clone()));

    let ecdsa_nonce = get_nonce(&client, ecdsa_from).await;
    let ecdsa_tx = transfer(chain_id, ecdsa_nonce, 0);
    let ecdsa_signature =
        ecdsa_sign(<TxEip1559 as SignableTransaction<SeismicSignature>>::signature_hash(&ecdsa_tx));
    let ecdsa_json = serde_json::to_value(ecdsa_signature)?;
    assert_ne!(ecdsa_json["r"], "0x0");
    let (ecdsa_raw, ecdsa_hash) = raw(ecdsa_tx, SeismicSignature::Ecdsa(ecdsa_signature));

    assert_eq!(send(&client, &pq_raw).await?, pq_hash);
    assert_eq!(send(&client, &ecdsa_raw).await?, ecdsa_hash);

    let check = |json: &Value, hash: B256, surface: &str| {
        if hash == pq_hash {
            assert_redacted(json, pq_hash, pq_from, surface);
        } else {
            assert_ecdsa(json, ecdsa_hash, ecdsa_from, &ecdsa_json, surface);
        }
    };
    let hash_of = |json: &Value| -> B256 { serde_json::from_value(json["hash"].clone()).unwrap() };
    // With `includePqSignatures = true`: the post-quantum fields, and otherwise the same object.
    let check_opt_in = |full: &Value, default: &Value, surface: &str| {
        if hash_of(full) != pq_hash {
            assert_eq!(full, default, "{surface}: ECDSA output must not change");
            return
        }
        assert_eq!(full["signatureScheme"], ML_DSA_65_SCHEME_NAME, "{surface}");
        assert_eq!(
            full["pqPublicKey"],
            format!("0x{}", hex::encode(pq_signature.public_key())),
            "{surface}"
        );
        assert_eq!(
            full["pqSignature"],
            format!("0x{}", hex::encode(pq_signature.signature())),
            "{surface}"
        );
        let mut stripped = full.clone();
        for key in PQ_KEYS {
            stripped.as_object_mut().unwrap().remove(key).unwrap();
        }
        assert_eq!(&stripped, default, "{surface}");
    };

    // While pending: the pool, the pending filter and the lookups that read the pool.
    let pending: Value = get(&client, "eth_getFilterChanges", rpc_params![filter]).await;
    let pending = pending.as_array().unwrap();
    assert_eq!(pending.len(), 2, "the full pending filter reports both transactions");
    for json in pending {
        check(json, hash_of(json), "pending-transaction filter");
    }
    let content: Value = get(&client, "txpool_content", rpc_params![]).await;
    for (sender, hash) in [(pq_from, pq_hash), (ecdsa_from, ecdsa_hash)] {
        let transactions = pooled(&content["pending"], sender);
        assert_eq!(transactions.len(), 1, "txpool_content lists the pending transaction");
        check(&transactions[0], hash, "txpool_content");

        let content_from: Value = get(&client, "txpool_contentFrom", rpc_params![sender]).await;
        let transactions: Vec<_> =
            content_from["pending"].as_object().unwrap().values().cloned().collect();
        assert_eq!(transactions.len(), 1);
        check(&transactions[0], hash, "txpool_contentFrom");
    }
    for (sender, nonce, hash) in
        [(pq_from, pq_nonce, pq_hash), (ecdsa_from, ecdsa_nonce, ecdsa_hash)]
    {
        let by_sender: Value = get(
            &client,
            "eth_getTransactionBySenderAndNonce",
            rpc_params![sender, U256::from(nonce)],
        )
        .await;
        check(&by_sender, hash, "pending eth_getTransactionBySenderAndNonce");

        let default: Value = get(&client, "eth_getTransactionByHash", rpc_params![hash]).await;
        check(&default, hash, "pending eth_getTransactionByHash");
        let full: Value = get(&client, "eth_getTransactionByHash", rpc_params![hash, true]).await;
        check_opt_in(&full, &default, "pending eth_getTransactionByHash");
    }

    node.advance_block().await?;

    let receipt: Value = get(&client, "eth_getTransactionReceipt", rpc_params![pq_hash]).await;
    assert_eq!(receipt["status"], "0x1");
    let block_hash = receipt["blockHash"].clone();
    let block_number = receipt["blockNumber"].clone();

    // Mined, on a surface without the flag.
    for (sender, nonce, hash) in
        [(pq_from, pq_nonce, pq_hash), (ecdsa_from, ecdsa_nonce, ecdsa_hash)]
    {
        let by_sender: Value = get(
            &client,
            "eth_getTransactionBySenderAndNonce",
            rpc_params![sender, U256::from(nonce)],
        )
        .await;
        check(&by_sender, hash, "mined eth_getTransactionBySenderAndNonce");
    }

    // The five endpoints that accept `includePqSignatures`: redacted when it is omitted or
    // false, the post-quantum fields when it is true.
    for hash in [pq_hash, ecdsa_hash] {
        let default: Value = get(&client, "eth_getTransactionByHash", rpc_params![hash]).await;
        check(&default, hash, "eth_getTransactionByHash");
        let index = default["transactionIndex"].clone();
        let lookups = [
            ("eth_getTransactionByHash", vec![serde_json::json!(hash)]),
            ("eth_getTransactionByBlockHashAndIndex", vec![block_hash.clone(), index.clone()]),
            ("eth_getTransactionByBlockNumberAndIndex", vec![block_number.clone(), index.clone()]),
        ];
        for (method, params) in lookups {
            let request = |flag: Option<bool>| {
                let mut array = rpc_params![];
                for param in &params {
                    array.insert(param).unwrap();
                }
                if let Some(flag) = flag {
                    array.insert(flag).unwrap();
                }
                array
            };
            for flag in [None, Some(false)] {
                let json = get(&client, method, request(flag)).await;
                check(&json, hash, method);
                assert_eq!(json, default, "{method}: one redacted object on every lookup");
            }
            check_opt_in(&get(&client, method, request(Some(true))).await, &default, method);
        }
    }
    for (method, id) in
        [("eth_getBlockByHash", block_hash.clone()), ("eth_getBlockByNumber", block_number)]
    {
        let default: Value = get(&client, method, rpc_params![id.clone(), true]).await;
        let transactions = default["transactions"].as_array().unwrap();
        assert_eq!(transactions.len(), 2);
        for json in transactions {
            check(json, hash_of(json), method);
        }
        assert_eq!(get(&client, method, rpc_params![id.clone(), true, false]).await, default);

        let full: Value = get(&client, method, rpc_params![id.clone(), true, true]).await;
        for (full, default) in full["transactions"].as_array().unwrap().iter().zip(transactions) {
            check_opt_in(full, default, method);
        }
        let mut header_only = full.clone();
        header_only.as_object_mut().unwrap().remove("transactions");
        let mut default_header_only = default.clone();
        default_header_only.as_object_mut().unwrap().remove("transactions");
        assert_eq!(header_only, default_header_only, "{method}: the flag only changes signatures");

        // A block of hashes has no signatures to show, whatever the flag says.
        let hashes: Value = get(&client, method, rpc_params![id.clone(), false]).await;
        assert_eq!(get(&client, method, rpc_params![id, false, true]).await, hashes);
        assert_eq!(hashes["transactions"].as_array().unwrap().len(), 2);
    }

    // Raw-transaction endpoints return the authentic bytes.
    let raw_pq: Bytes = client.request("eth_getRawTransactionByHash", rpc_params![pq_hash]).await?;
    assert_eq!(raw_pq, pq_raw);
    Ok(())
}
