use super::*;
use crate::utils::typed_data_tx_to_raw;
use reth_rpc_eth_types::{error::RpcPoolError, EthApiError};
use reth_transaction_pool::validate::DEFAULT_MAX_TX_INPUT_BYTES;
use seismic_alloy_consensus::Decodable712;

#[test]
fn typed_read_limit_counts_signature_and_kem_fields() {
    let cap = reth_node_core::args::seismic_rpc_args().max_signed_read_input_bytes;

    // ML-DSA-65 typed read: calldata alone fits, but full envelope exceeds cap before verify.
    let SeismicCallRequest::TypedData(mut pq_typed) = signed_seismic_request(true, true) else {
        unreachable!()
    };
    pq_typed.data.message["input"] = format!("0x{}", "00".repeat(cap)).into();
    let err = resolve_seismic_call(SeismicCallRequest::TypedData(pq_typed)).unwrap_err();
    assert!(err.to_string().contains("signed-read payload exceeds"), "{err}");

    // ECDSA typed read: same envelope bound enforced before ECDSA recovery.
    let mut ecdsa_typed = {
        let SeismicCallRequest::TypedData(t) = signed_seismic_request(true, true) else {
            unreachable!()
        };
        t
    };
    ecdsa_typed.signature = seismic_alloy_consensus::SeismicSignature::dummy_ecdsa();
    ecdsa_typed.data.message["input"] = format!("0x{}", "00".repeat(cap)).into();
    let err = resolve_seismic_call(SeismicCallRequest::TypedData(ecdsa_typed)).unwrap_err();
    assert!(err.to_string().contains("signed-read payload exceeds"), "{err}");
}

#[test]
fn typed_write_is_bounded_by_the_pool_size_limit() {
    let SeismicCallRequest::TypedData(typed) = signed_seismic_request(false, true) else {
        unreachable!()
    };
    let oversized = |result: Result<Bytes, EthApiError>| {
        matches!(result, Err(EthApiError::PoolError(RpcPoolError::OversizedData)))
    };

    // A well-formed submission converts to the bytes a raw submission would carry.
    let envelope = SeismicTxEnvelope::decode_712(&typed).unwrap();
    assert_eq!(typed_data_tx_to_raw(&typed).unwrap(), Bytes::from(envelope.encoded_2718()));

    // Calldata over the limit is refused on its hex length alone. The digits are not hex, so
    // reaching the decoder would have produced a decode error instead.
    let mut oversized_input = typed.clone();
    oversized_input.data.message["input"] =
        format!("0x{}", "zz".repeat(DEFAULT_MAX_TX_INPUT_BYTES + 1)).into();
    assert!(oversized(typed_data_tx_to_raw(&oversized_input)));

    // Calldata exactly at the limit passes the first check and is refused once the KEM
    // ciphertext and the signature are counted, before the envelope is encoded.
    let mut oversized_envelope = typed;
    oversized_envelope.data.message["input"] =
        format!("0x{}", "00".repeat(DEFAULT_MAX_TX_INPUT_BYTES)).into();
    assert!(oversized(typed_data_tx_to_raw(&oversized_envelope)));
}

#[test]
fn typed_data_invalid_signature_returns_invalid_transaction_signature() {
    let mut tx = get_seismic_tx(get_signing_address(), B256::ZERO);
    tx.seismic_elements.message_version = 2;
    tx.seismic_elements.signed_read = true;

    // Tampered ML-DSA-65 signature
    let sig = sign_seismic_tx(&tx, &get_signing_private_key());
    let pq = sig.as_ml_dsa65().unwrap();
    let mut tampered_sig = pq.signature().to_vec();
    tampered_sig[0] ^= 0x01;
    let bad_pq_sig = seismic_alloy_consensus::SeismicSignature::MlDsa65(
        seismic_alloy_consensus::PqSignature::new(
            pq.public_key().clone(),
            Bytes::from(tampered_sig),
        ),
    );
    let err = resolve_seismic_call(SeismicCallRequest::TypedData(TypedDataRequest {
        data: tx.eip712_to_type_data(),
        signature: bad_pq_sig,
    }))
    .unwrap_err();
    assert!(
        matches!(err, reth_rpc_eth_types::EthApiError::InvalidTransactionSignature),
        "expected InvalidTransactionSignature for bad PQ sig, got {err:?}"
    );

    // Invalid zero ECDSA signature (fails secp256k1 recovery)
    let bad_ecdsa_sig = seismic_alloy_consensus::SeismicSignature::dummy_ecdsa();
    let err = resolve_seismic_call(SeismicCallRequest::TypedData(TypedDataRequest {
        data: tx.eip712_to_type_data(),
        signature: bad_ecdsa_sig,
    }))
    .unwrap_err();
    assert!(
        matches!(err, reth_rpc_eth_types::EthApiError::InvalidTransactionSignature),
        "expected InvalidTransactionSignature for bad ECDSA sig, got {err:?}"
    );
}

#[test]
fn typed_calldata_counts_byte_arrays_like_hex_before_decoding() {
    let SeismicCallRequest::TypedData(mut typed) = signed_seismic_request(false, true) else {
        unreachable!()
    };
    typed.data.message["input"] = serde_json::json!("0x00ff");
    let raw = typed_data_tx_to_raw(&typed).unwrap();
    typed.data.message["input"] = serde_json::json!([0, 255]);
    assert_eq!(typed_data_tx_to_raw(&typed).unwrap(), raw);

    // The same early limit applies even when decoding would fail on an invalid byte.
    typed.data.message["input"] =
        serde_json::Value::Array(vec![serde_json::Value::Null; DEFAULT_MAX_TX_INPUT_BYTES + 1]);
    assert!(matches!(
        typed_data_tx_to_raw(&typed),
        Err(EthApiError::PoolError(RpcPoolError::OversizedData))
    ));
}
