//! Utils for testing the seismic rpc api

use core::fmt;

use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, Bytes, B256};
use reth_primitives::Recovered;
use reth_primitives_traits::SignedTransaction;
use reth_rpc_eth_types::{error::RpcPoolError, EthApiError, EthResult};
use reth_seismic_primitives::{
    transaction::error::SeismicTxError, SEISMIC_TX_RECENT_BLOCK_LOOKBACK,
};
use reth_storage_api::BlockNumReader;
use reth_transaction_pool::validate::DEFAULT_MAX_TX_INPUT_BYTES;
use seismic_alloy_consensus::{
    Decodable712, GasPayment, SeismicTxEnvelope, TxSeismicElements, TypedDataRequest,
    SEISMIC_TX_TYPE_ID,
};
use seismic_alloy_rpc_types::{SeismicCallRequest, SeismicTransactionRequest};

use crate::ext::ext_decryption_error;
use seismic_alloy_consensus::InputDecryptionElements;
use seismic_crypto::pq::TxDecapsulationKey;

/// Override the request for seismic calls
pub fn seismic_override_call_request(request: &mut SeismicTransactionRequest) {
    // If user calls with the standard (unsigned) eth_call,
    // then disregard whatever they put in the from field
    // They will still be able to read public contract functions,
    // but they will not be able to spoof msg.sender in these calls
    request.inner.from = None;
    request.inner.gas_price = None; // preventing InsufficientFunds error
    request.inner.max_fee_per_gas = None; // preventing InsufficientFunds error
    request.inner.max_priority_fee_per_gas = None; // preventing InsufficientFunds error
    request.inner.max_fee_per_blob_gas = None; // preventing InsufficientFunds error
    request.inner.value = None; // preventing InsufficientFunds error
    request.inner.transaction_type = None; // don't let a plain call spoof the Seismic tx type
    request.seismic_elements = None; // zero out seismic elements
}

/// Recovers a [`SignedTransaction`] from a typed data request.
///
/// This is a helper function that returns the appropriate RPC-specific error if the input data is
/// malformed.
///
/// See [`alloy_eips::eip2718::Decodable2718::decode_2718`]
pub fn recover_typed_data_request<T: SignedTransaction + Decodable712>(
    data: &TypedDataRequest,
) -> EthResult<Recovered<T>> {
    let transaction =
        T::decode_712(data).map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;

    SignedTransaction::try_into_recovered(transaction)
        .or(Err(EthApiError::InvalidTransactionSignature))
}

/// A resolved Seismic call, classified by its authenticated execution semantics.
#[derive(Clone)]
pub enum SeismicCall {
    /// An unsigned object-form request. Sender-sensitive fields have been sanitized.
    Transparent(SeismicTransactionRequest),
    /// A signed, call-only request whose `signed_read` intent is covered by its signature,
    /// paired with the signature scheme's intrinsic gas (`0` for ECDSA, `ML_DSA_65_SIGNATURE_GAS`
    /// for ML-DSA-65).
    SignedRead {
        /// Decoded and authenticated request.
        request: SeismicTransactionRequest,
        /// Per-scheme signature verification gas.
        signature_gas: u64,
    },
}

impl SeismicCall {
    /// Returns the additional intrinsic signature gas for this call (`0` for transparent or
    /// ECDSA-signed calls, `ML_DSA_65_SIGNATURE_GAS` for ML-DSA-65-signed calls).
    pub const fn signature_gas(&self) -> u64 {
        match self {
            Self::Transparent(_) => 0,
            Self::SignedRead { signature_gas, .. } => *signature_gas,
        }
    }

    /// Returns the input of a signed request as it was signed: the ciphertext that block
    /// execution and the transaction pool meter for intrinsic gas, the EIP-7623 floor and the
    /// EIP-3860 initcode limit. Simulation and estimation meter the same bytes, while executing
    /// the decrypted calldata. `None` for transparent calls, which are metered on the calldata
    /// they execute.
    pub fn wire_input(&self) -> Option<Bytes> {
        match self {
            Self::Transparent(_) => None,
            Self::SignedRead { request, .. } => request.inner.input.input().cloned(),
        }
    }
}

// Resolved signed reads contain plaintext calldata, so `Debug` only identifies the call kind.
impl fmt::Debug for SeismicCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Transparent(_) => "transparent",
            Self::SignedRead { .. } => "signed_read",
        };
        f.debug_struct("SeismicCall").field("kind", &kind).field("request", &"<redacted>").finish()
    }
}

/// Resolve a wire-format [`SeismicCallRequest`] into a [`SeismicCall`].
///
/// Unsigned object-form requests are sanitized. Signed typed-data and raw-byte requests must carry
/// an authenticated `signed_read = true` intent so mempool-admissible write transactions cannot be
/// replayed through simulation RPCs.
pub fn resolve_seismic_call(request: SeismicCallRequest) -> Result<SeismicCall, EthApiError> {
    match request {
        SeismicCallRequest::TransactionRequest(mut tx_request) => {
            if tx_request.gas_payment != GasPayment::Auto {
                return Err(EthApiError::InvalidParams(
                    "explicit gas payment requires an authenticated Seismic signed read".to_owned(),
                ));
            }
            seismic_override_call_request(&mut tx_request); // null fields that may reveal sensitive
                                                            // information
            Ok(SeismicCall::Transparent(tx_request))
        }

        SeismicCallRequest::TypedData(typed_request) => {
            // TODO(samlaf): this arm exists because `SeismicCallRequest::TypedData` is redundant
            // with the `Bytes` variant below — clients could submit the same
            // EIP-712-signed payload as RLP bytes (with `message_version = 2`).
            // Once we have updated our clients and are sure no one is submitting via this path,
            // we can delete this arm and the `TypedData` variant entirely.
            check_signed_read_input_size(typed_data_input_len(&typed_request))?;
            let signed = typed_request
                .decode_tx()
                .map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;
            let envelope: SeismicTxEnvelope = signed.into();
            check_signed_read_input_size(envelope.encode_2718_len())?;
            let signature_gas = envelope.signature().intrinsic_gas();
            let recovered = SignedTransaction::try_into_recovered(envelope)
                .or(Err(EthApiError::InvalidTransactionSignature))?;
            let req: SeismicTransactionRequest = recovered.into();
            ensure_signed_read_request(&req)?;
            Ok(SeismicCall::SignedRead { request: req, signature_gas })
        }

        SeismicCallRequest::Bytes(bytes) => {
            let tx = recover_raw_seismic_call_tx(&bytes)?;
            let signature_gas = tx.inner().signature().intrinsic_gas();
            let req: SeismicTransactionRequest = tx.into();
            ensure_signed_read_request(&req)?;
            Ok(SeismicCall::SignedRead { request: req, signature_gas })
        }
    }
}

/// Ensure a signed simulation request is authenticated and explicitly call-only.
fn ensure_signed_read_request(request: &SeismicTransactionRequest) -> Result<(), EthApiError> {
    parse_request_sender(request)?;
    request
        .validate_seismic_consistency()
        .map_err(|message| EthApiError::InvalidParams(message.to_owned()))?;

    let elements = request.seismic_elements.as_ref().ok_or_else(|| {
        EthApiError::InvalidParams("signed read missing seismic_elements".to_string())
    })?;
    if !elements.signed_read {
        return Err(EthApiError::InvalidParams(
            "signed simulation request must set signedRead=true".to_string(),
        ));
    }

    Ok(())
}

/// Enforce the configured signed-read byte limit before signature verification and decryption.
/// The raw path counts the received bytes. The typed path first bounds hex calldata and then
/// checks the reconstructed envelope, including the KEM ciphertext and signature (ECDSA or
/// ML-DSA-65).
fn check_signed_read_input_size(len: usize) -> Result<(), EthApiError> {
    let max = reth_node_core::args::seismic_rpc_args().max_signed_read_input_bytes;
    if len > max {
        return Err(EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
            -32602,
            format!("signed-read payload exceeds {max} bytes (got {len})"),
            None::<String>,
        ))));
    }
    Ok(())
}

/// Decoded byte length of a typed-data request's hex `input`, the one field a client can grow
/// without bound. Zero when the field is missing or not a string, which decoding rejects.
fn typed_data_input_len(typed_data: &TypedDataRequest) -> usize {
    typed_data
        .data
        .message
        .get("input")
        .and_then(|v| v.as_str())
        .map_or(0, |input| input.strip_prefix("0x").unwrap_or(input).len().div_ceil(2))
}

/// Re-encode an EIP-712 typed-data transaction submission as EIP-2718 bytes.
///
/// The pool refuses any transaction whose encoding exceeds its size limit, and the Seismic pool
/// keeps the validator default, [`DEFAULT_MAX_TX_INPUT_BYTES`]. That limit is enforced here, first
/// on the hex calldata and then on the rebuilt envelope (KEM ciphertext and signature included),
/// so an oversized submission is refused before it is re-encoded, decoded again, hashed and its
/// signature verified. The JSON-RPC request limit alone allows bodies a hundred times larger.
pub(crate) fn typed_data_tx_to_raw(typed_data: &TypedDataRequest) -> Result<Bytes, EthApiError> {
    check_pool_tx_size(typed_data_input_len(typed_data))?;
    let envelope = SeismicTxEnvelope::decode_712(typed_data)
        .map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;
    check_pool_tx_size(envelope.encode_2718_len())?;
    Ok(envelope.encoded_2718().into())
}

/// The error the pool itself returns for a transaction over its size limit.
const fn check_pool_tx_size(len: usize) -> Result<(), EthApiError> {
    if len > DEFAULT_MAX_TX_INPUT_BYTES {
        return Err(EthApiError::PoolError(RpcPoolError::OversizedData));
    }
    Ok(())
}

/// Decode a raw EIP-2718 transaction submitted via the `eth_call` bytes path
/// and recover its signer.
///
/// This is the `eth_call` counterpart of
/// [`reth_rpc_eth_types::utils::recover_raw_transaction`]. It uses
/// [`SeismicTxEnvelope::decode_2718_permit_seismic_calls`] so that signed
/// seismic read requests (`signed_read = true`) are accepted. Those payloads
/// are rejected on block / mempool / p2p / `eth_sendRawTransaction` paths to
/// prevent replay as state-changing transactions.
fn recover_raw_seismic_call_tx(data: &[u8]) -> EthResult<Recovered<SeismicTxEnvelope>> {
    if data.is_empty() {
        return Err(EthApiError::EmptyRawTransactionData);
    }
    // Bound the raw tx size before any decode/recover/decrypt crypto runs.
    check_signed_read_input_size(data.len())?;
    let mut buf: &[u8] = data;
    let transaction = SeismicTxEnvelope::decode_2718_permit_seismic_calls(&mut buf)
        .map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;
    if !buf.is_empty() {
        return Err(EthApiError::FailedToDecodeSignedTransaction);
    }
    SignedTransaction::try_into_recovered(transaction)
        .or(Err(EthApiError::InvalidTransactionSignature))
}

/// Get the sender address from a seismic transaction request.
/// Returns an error if the sender is missing.
pub fn parse_request_sender(request: &SeismicTransactionRequest) -> Result<Address, EthApiError> {
    request.inner.from.ok_or_else(|| {
        EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
            -32602,
            "Missing 'from' field for seismic transaction",
            None::<String>,
        )))
    })
}

/// Convert a resolved Seismic call into the plaintext transaction request executed by the EVM.
///
/// Transparent calls are already plaintext. Signed reads have their freshness fields validated
/// before their calldata is decrypted with the node's secret key.
pub fn seismic_call_to_plaintext_tx<P>(
    call: &SeismicCall,
    secret_key: &TxDecapsulationKey,
    provider: &P,
) -> Result<SeismicTransactionRequest, EthApiError>
where
    P: BlockNumReader,
{
    match call {
        SeismicCall::Transparent(request) => Ok(request.clone()),
        SeismicCall::SignedRead { request, .. } => {
            ensure_signed_read_request(request)?;
            // Keep this defensive check even though `resolve_seismic_call` establishes the enum's
            // invariant, so direct construction cannot silently skip freshness validation.
            let elements = request.seismic_elements.as_ref().ok_or_else(|| {
                EthApiError::InvalidParams("signed read missing seismic_elements".to_string())
            })?;
            // Reject stale or expired signed reads before doing any ECDH work.
            validate_seismic_freshness(elements, provider)?;

            let sender = parse_request_sender(request)?;
            let mut plaintext = request
                .plaintext_copy(secret_key, sender)
                .map_err(|e| ext_decryption_error(e.to_string()))?;
            plaintext.inner.transaction_type = Some(SEISMIC_TX_TYPE_ID);
            Ok(plaintext)
        }
    }
}

/// Validate the freshness fields of a signed seismic read against the live chain tip.
///
/// Enforces two invariants:
/// 1. `expires_at_block` is not in the past relative to the canonical chain tip.
/// 2. `recent_block_hash` is one of the last `SEISMIC_TX_RECENT_BLOCK_LOOKBACK` canonical block
///    hashes.
pub fn validate_seismic_freshness<P>(
    elements: &TxSeismicElements,
    provider: &P,
) -> Result<(), EthApiError>
where
    P: BlockNumReader,
{
    let current = provider.best_block_number().map_err(EthApiError::from)?;

    if current > elements.expires_at_block {
        return Err(seismic_expired_error(current, elements.expires_at_block));
    }

    let block_num = provider
        .block_number(elements.recent_block_hash)
        .map_err(EthApiError::from)?
        .ok_or_else(|| seismic_recent_block_hash_error(elements.recent_block_hash))?;

    // Verify the hash sits on the canonical chain at that height (guards against forked-out
    // hashes that the node may still have in storage).
    let canonical = provider.block_hash(block_num).map_err(EthApiError::from)?;
    if canonical != Some(elements.recent_block_hash) {
        return Err(seismic_recent_block_hash_error(elements.recent_block_hash));
    }

    // Reject anchors above the sampled tip instead of treating them as zero blocks old.
    let Some(age) = current.checked_sub(block_num) else {
        return Err(seismic_recent_block_hash_error(elements.recent_block_hash));
    };
    if age > SEISMIC_TX_RECENT_BLOCK_LOOKBACK {
        return Err(seismic_recent_block_hash_error(elements.recent_block_hash));
    }

    Ok(())
}

/// Build a JSON-RPC error for a signed read whose `expires_at_block` has passed.
fn seismic_expired_error(current_block: u64, expires_at_block: u64) -> EthApiError {
    let err = SeismicTxError::TransactionExpired { current_block, expires_at_block };
    EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
        -32000,
        err.to_string(),
        None::<String>,
    )))
}

/// Build a JSON-RPC error for a signed read whose `recent_block_hash` is missing from the
/// last `SEISMIC_TX_RECENT_BLOCK_LOOKBACK` canonical blocks.
fn seismic_recent_block_hash_error(hash: B256) -> EthApiError {
    let err = SeismicTxError::RecentBlockHashNotFound {
        hash,
        lookback: SEISMIC_TX_RECENT_BLOCK_LOOKBACK,
    };
    EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
        -32000,
        err.to_string(),
        None::<String>,
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::unreachable)]
mod test {
    use crate::utils::{
        recover_typed_data_request, resolve_seismic_call, seismic_override_call_request,
        typed_data_tx_to_raw, SeismicCall,
    };
    use alloy_consensus::SignableTransaction;
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{
        aliases::U96,
        hex::{self, FromHex},
        Address, Bytes, FixedBytes, B256, U256,
    };
    use alloy_rpc_types::{TransactionInput, TransactionRequest};
    use reth_primitives_traits::SignedTransaction;
    use reth_rpc_eth_types::{error::RpcPoolError, EthApiError};
    use reth_seismic_primitives::SeismicTransactionSigned;
    use reth_seismic_test_utils::{
        get_seismic_tx, get_signing_address, get_signing_private_key, sign_seismic_tx,
    };
    use reth_transaction_pool::validate::DEFAULT_MAX_TX_INPUT_BYTES;
    use seismic_alloy_consensus::{
        Decodable712, GasPayment, InputDecryptionElements, SeismicTxEnvelope, TxSeismic,
        TxSeismicElements, TypedDataRequest, SEISMIC_TX_TYPE_ID,
    };
    use seismic_alloy_rpc_types::{SeismicCallRequest, SeismicTransactionRequest};
    use std::str::FromStr;

    fn dummy_seismic_elements() -> TxSeismicElements {
        TxSeismicElements {
            encapsulated_key: TxSeismicElements::default().encapsulated_key,
            encryption_nonce: U96::from_str("0x7da3a99bf0f90d56551d99ea").unwrap(),
            message_version: 2,
            recent_block_hash: B256::ZERO,
            expires_at_block: 1,
            signed_read: false,
        }
    }

    fn spoofed_request(seismic_elements: Option<TxSeismicElements>) -> SeismicTransactionRequest {
        let victim = Address::from([0xaa; 20]);
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(victim),
                nonce: Some(7),
                gas_price: Some(100),
                max_fee_per_gas: Some(200),
                max_priority_fee_per_gas: Some(50),
                max_fee_per_blob_gas: Some(10),
                value: Some(U256::from(1_000u64)),
                transaction_type: Some(SEISMIC_TX_TYPE_ID),
                ..Default::default()
            },
            seismic_elements,
            gas_payment: GasPayment::Auto,
        }
    }

    fn assert_sanitized(req: &SeismicTransactionRequest) {
        assert_eq!(req.inner.from, None, "from must be cleared");
        assert_eq!(req.inner.gas_price, None);
        assert_eq!(req.inner.max_fee_per_gas, None);
        assert_eq!(req.inner.max_priority_fee_per_gas, None);
        assert_eq!(req.inner.max_fee_per_blob_gas, None);
        assert_eq!(req.inner.value, None);
        assert_eq!(req.inner.transaction_type, None, "tx type must be cleared to block spoofing");
        assert!(req.seismic_elements.is_none());
        assert_eq!(req.gas_payment, GasPayment::Auto);
    }

    #[test]
    fn seismic_call_debug_redacts_request() {
        const PRIVATE_INPUT: &[u8] = b"private-resolved-call-input";

        let request = SeismicTransactionRequest {
            inner: TransactionRequest {
                input: TransactionInput {
                    input: Some(Bytes::from_static(PRIVATE_INPUT)),
                    data: None,
                },
                ..Default::default()
            },
            seismic_elements: Some(dummy_seismic_elements()),
            gas_payment: GasPayment::Auto,
        };
        let debug = format!("{:?}", SeismicCall::SignedRead { request, signature_gas: 0 });
        let marker = hex::encode(PRIVATE_INPUT);

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&marker), "resolved call input leaked: {debug}");
    }

    fn signed_seismic_request(signed_read: bool, typed_data: bool) -> SeismicCallRequest {
        signed_seismic_request_with_payment(signed_read, typed_data, GasPayment::Auto)
    }

    fn signed_seismic_request_with_payment(
        signed_read: bool,
        typed_data: bool,
        payment: GasPayment,
    ) -> SeismicCallRequest {
        let signing_key = get_signing_private_key();
        let sender = get_signing_address();
        let mut tx = get_seismic_tx(sender, B256::ZERO);
        tx.seismic_elements.signed_read = signed_read;
        if typed_data {
            tx.seismic_elements.message_version = 2;
        }
        tx.gas_payment = payment;
        tx.input = reth_seismic_test_utils::get_ciphertext(&tx.metadata(sender).unwrap());
        let signature = sign_seismic_tx(&tx, &signing_key);

        if typed_data {
            SeismicCallRequest::TypedData(TypedDataRequest {
                data: tx.eip712_to_type_data(),
                signature,
            })
        } else {
            let envelope = SeismicTxEnvelope::Seismic(SignableTransaction::<
                seismic_alloy_consensus::SeismicSignature,
            >::into_signed(tx, signature));
            SeismicCallRequest::Bytes(envelope.encoded_2718().into())
        }
    }

    #[test]
    fn rejects_unsigned_explicit_selection_before_sanitization() {
        for elements in [None, Some(dummy_seismic_elements())] {
            for payment in [GasPayment::Native, GasPayment::Token(Address::repeat_byte(0x44))] {
                let mut request = spoofed_request(elements.clone());
                request.gas_payment = payment;
                let error = resolve_seismic_call(SeismicCallRequest::TransactionRequest(request))
                    .unwrap_err();
                assert!(matches!(error, reth_rpc_eth_types::EthApiError::InvalidParams(_)));
                assert!(error.to_string().contains("authenticated"));
            }
        }
    }

    #[test]
    fn all_signed_selectors_survive_raw_and_typed_data_resolution() {
        for typed_data in [false, true] {
            for payment in [
                GasPayment::Auto,
                GasPayment::Native,
                GasPayment::Token(Address::repeat_byte(0x44)),
            ] {
                let resolved = resolve_seismic_call(signed_seismic_request_with_payment(
                    true, typed_data, payment,
                ))
                .unwrap();
                let SeismicCall::SignedRead { request, signature_gas } = resolved else {
                    unreachable!()
                };
                assert_eq!(signature_gas, seismic_alloy_consensus::ML_DSA_65_SIGNATURE_GAS);
                assert_eq!(request.gas_payment, payment);
                assert!(request.seismic_elements.unwrap().signed_read);
                assert!(resolve_seismic_call(signed_seismic_request_with_payment(
                    false, typed_data, payment
                ))
                .is_err());
            }
        }
    }

    #[test]
    fn raw_signed_read_rejects_trailing_bytes() {
        let SeismicCallRequest::Bytes(raw) = signed_seismic_request(true, false) else {
            unreachable!()
        };
        let mut raw = raw.to_vec();
        raw.push(0);
        assert!(resolve_seismic_call(SeismicCallRequest::Bytes(raw.into())).is_err());
    }

    #[test]
    fn seismic_override_clears_from_with_seismic_elements() {
        let mut req = spoofed_request(Some(dummy_seismic_elements()));
        seismic_override_call_request(&mut req);
        assert_sanitized(&req);
    }

    /// Regression test: a previous change gated sanitization on
    /// `seismic_elements.is_some()`. That would have let an unsigned, plain
    /// (non-seismic) `eth_call` spoof `from` and have the contract execute
    /// `CLOAD` against a slot gated on `msg.sender == victim`. The sanitizer
    /// must clear `from` unconditionally for every unsigned `TransactionRequest`.
    #[test]
    fn seismic_override_clears_from_without_seismic_elements() {
        let mut req = spoofed_request(None);
        seismic_override_call_request(&mut req);
        assert_sanitized(&req);
    }

    #[test]
    fn resolves_object_request_as_sanitized_transparent_call() {
        let mut elements = dummy_seismic_elements();
        elements.signed_read = true;
        let request = SeismicCallRequest::TransactionRequest(spoofed_request(Some(elements)));

        let call = resolve_seismic_call(request).unwrap();
        assert!(matches!(call, SeismicCall::Transparent(_)));
        if let SeismicCall::Transparent(request) = call {
            assert_sanitized(&request);
        }
    }

    #[test]
    fn resolves_signed_read_bytes() {
        let call = resolve_seismic_call(signed_seismic_request(true, false)).unwrap();
        assert!(matches!(call, SeismicCall::SignedRead { .. }));
    }

    #[test]
    fn rejects_write_intent_bytes() {
        let err = resolve_seismic_call(signed_seismic_request(false, false)).unwrap_err();
        assert!(err.to_string().contains("must set signedRead=true"), "{err}");
    }

    #[test]
    fn resolves_signed_read_typed_data() {
        let call = resolve_seismic_call(signed_seismic_request(true, true)).unwrap();
        assert!(matches!(call, SeismicCall::SignedRead { .. }));
        assert_eq!(call.signature_gas(), seismic_alloy_consensus::ML_DSA_65_SIGNATURE_GAS);
    }

    #[test]
    fn ecdsa_signed_read_resolves_with_zero_signature_gas_for_raw_and_typed_data() {
        use alloy_signer_local::PrivateKeySigner;
        use reth_primitives_traits::crypto::secp256k1::sign_message;
        use seismic_alloy_consensus::SeismicSignature;

        let secret =
            B256::from_str("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap();
        let signer = PrivateKeySigner::from_bytes(&secret).unwrap();
        let sender = signer.address();

        for typed_data in [false, true] {
            let mut tx = get_seismic_tx(sender, B256::ZERO);
            tx.seismic_elements.signed_read = true;
            if typed_data {
                tx.seismic_elements.message_version = 2;
            }
            tx.input = reth_seismic_test_utils::get_ciphertext(&tx.metadata(sender).unwrap());
            let sighash = <TxSeismic as SignableTransaction<SeismicSignature>>::signature_hash(&tx);
            let ecdsa_sig = sign_message(secret, sighash).unwrap();
            let sig = SeismicSignature::Ecdsa(ecdsa_sig);

            let req = if typed_data {
                SeismicCallRequest::TypedData(TypedDataRequest {
                    data: tx.eip712_to_type_data(),
                    signature: sig,
                })
            } else {
                let envelope = SeismicTxEnvelope::Seismic(
                    SignableTransaction::<SeismicSignature>::into_signed(tx, sig),
                );
                SeismicCallRequest::Bytes(envelope.encoded_2718().into())
            };

            let call = resolve_seismic_call(req).unwrap();
            assert_eq!(call.signature_gas(), 0);
            let SeismicCall::SignedRead { request, .. } = call else { unreachable!() };
            assert_eq!(request.inner.from, Some(sender));
        }
    }

    #[test]
    fn rejects_write_intent_typed_data() {
        let err = resolve_seismic_call(signed_seismic_request(false, true)).unwrap_err();
        assert!(err.to_string().contains("must set signedRead=true"), "{err}");
    }

    #[test]
    fn test_typed_data_tx_hash() {
        let tx = TxSeismic {
            chain_id: 5124,
            nonce: 48,
            gas_price: 360000,
            gas_limit: 169477,
            gas_payment: GasPayment::Auto,
            to: alloy_primitives::TxKind::Call(Address::from_str("0x3aB946eEC2553114040dE82D2e18798a51cf1e14").unwrap()),
            value: U256::from_str("1000000000000000").unwrap(),
            input: Bytes::from_str("0x4e69e56c3bb999b8c98772ebb32aebcbd43b33e9e65a46333dfe6636f37f3009e93bad334235aec73bd54d11410e64eb2cab4da8").unwrap(),
            seismic_elements: TxSeismicElements {
                encapsulated_key: TxSeismicElements::default().encapsulated_key,
                encryption_nonce: U96::from_str("0x7da3a99bf0f90d56551d99ea").unwrap(),
                message_version: 2,
                recent_block_hash: alloy_primitives::B256::from_slice(&hex::decode("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef").unwrap()),
                expires_at_block: 1000000,
                signed_read: false,
            },
            authorization_list: vec![],
        };
        let signature = sign_seismic_tx(&tx, &get_signing_private_key());

        let signed = SeismicTransactionSigned::new_unhashed(
            seismic_alloy_consensus::SeismicTypedTransaction::Seismic(tx.clone()),
            signature.clone(),
        );
        let signed_hash = signed.recalculate_hash();
        let signed_sighash = signed.signature_hash();

        let td = tx.eip712_to_type_data();
        let req = TypedDataRequest { signature, data: td };

        let recovered = recover_typed_data_request::<SeismicTxEnvelope>(&req).unwrap();
        let recovered_hash = recovered.tx_hash();
        let recovered_sighash = recovered.signature_hash();

        // Signing is randomized, so the transaction hash is not a fixed value.
        let expected_tx_hash = alloy_primitives::keccak256(signed.encoded_2718());
        assert_eq!(signed_hash, expected_tx_hash);
        assert_eq!(recovered_hash, expected_tx_hash);

        let expected_sighash = FixedBytes::<32>::from_hex(
            "0e4469e8c75fb46ab2db4fde955588b581de54e4153f04b34d7b7b1c749a4ff8",
        )
        .unwrap();
        assert_eq!(signed_sighash, expected_sighash);
        assert_eq!(recovered_sighash, expected_sighash);
    }

    #[test]
    fn rejects_oversized_signed_read_payload() {
        // One byte over the cap is rejected by the size guard, before any decode/recovery crypto.
        let cap = reth_node_core::args::seismic_rpc_args().max_signed_read_input_bytes;
        let data = vec![0u8; cap + 1];
        let err = super::recover_raw_seismic_call_tx(&data).unwrap_err().to_string().to_lowercase();
        assert!(err.contains("signed-read payload exceeds"), "{err}");
    }

    #[test]
    fn at_limit_payload_passes_size_guard() {
        // Exactly at the cap clears the guard; this junk then fails to *decode*, proving the size
        // check let it through rather than rejecting on size.
        let cap = reth_node_core::args::seismic_rpc_args().max_signed_read_input_bytes;
        let data = vec![0u8; cap];
        let err = super::recover_raw_seismic_call_tx(&data).unwrap_err().to_string().to_lowercase();
        assert!(!err.contains("signed-read payload exceeds"), "{err}");
    }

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
    fn input_size_gate_rejects_over_and_passes_at_limit() {
        // The shared gate used by both submission paths (bytes via `recover_raw_seismic_call_tx`,
        // typed-data via the `convert_*` arm): at the cap is allowed, one byte over is rejected.
        let cap = reth_node_core::args::seismic_rpc_args().max_signed_read_input_bytes;
        assert!(super::check_signed_read_input_size(cap).is_ok());
        let err = super::check_signed_read_input_size(cap + 1).unwrap_err().to_string();
        assert!(err.to_lowercase().contains("signed-read payload exceeds"), "{err}");
    }

    mod freshness {
        use crate::utils::validate_seismic_freshness;
        use alloy_primitives::B256;
        use reth_seismic_primitives::SEISMIC_TX_RECENT_BLOCK_LOOKBACK;
        use reth_storage_api::{BlockHashReader, BlockNumReader};
        use reth_storage_errors::provider::{ProviderError, ProviderResult};
        use seismic_alloy_consensus::TxSeismicElements;
        use std::{collections::HashMap, sync::Mutex};

        /// Minimal in-memory provider that implements just the chain-tip / hash-lookup surface
        /// `validate_seismic_freshness` exercises.
        ///
        /// `canonical` maps `block_number` -> the canonical hash at that height.
        /// `headers` maps `block_hash` -> `block_number`, including hashes for forked-out blocks
        /// (which are intentionally absent from `canonical`).
        #[derive(Default)]
        struct MockProvider {
            canonical: Mutex<HashMap<u64, B256>>,
            headers: Mutex<HashMap<B256, u64>>,
            best: Mutex<Option<u64>>,
            /// Import a block immediately after sampling the tip, before the next lookup.
            advance_after_tip_read: Mutex<Option<(u64, B256)>>,
        }

        impl MockProvider {
            fn add_canonical(&self, num: u64, hash: B256) {
                self.canonical.lock().unwrap().insert(num, hash);
                self.headers.lock().unwrap().insert(hash, num);
                let mut best = self.best.lock().unwrap();
                *best = Some(best.map_or(num, |b| b.max(num)));
            }

            /// Add a known-but-non-canonical (forked-out) block hash at the given height.
            /// `block_number(hash)` returns `Some(num)` but `block_hash(num)` returns the
            /// canonical hash, not this one.
            fn add_orphan(&self, num: u64, hash: B256) {
                self.headers.lock().unwrap().insert(hash, num);
            }

            fn set_best(&self, num: u64) {
                *self.best.lock().unwrap() = Some(num);
            }
        }

        impl BlockHashReader for MockProvider {
            fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
                Ok(self.canonical.lock().unwrap().get(&number).copied())
            }

            fn canonical_hashes_range(&self, _: u64, _: u64) -> ProviderResult<Vec<B256>> {
                unimplemented!("not exercised by validate_seismic_freshness")
            }
        }

        impl BlockNumReader for MockProvider {
            fn chain_info(&self) -> ProviderResult<reth_chainspec::ChainInfo> {
                unimplemented!("not exercised by validate_seismic_freshness")
            }

            fn best_block_number(&self) -> ProviderResult<u64> {
                let sampled = self.best.lock().unwrap().ok_or(ProviderError::BestBlockNotFound)?;
                if let Some((number, hash)) = self.advance_after_tip_read.lock().unwrap().take() {
                    self.add_canonical(number, hash);
                }
                Ok(sampled)
            }

            fn last_block_number(&self) -> ProviderResult<u64> {
                self.best_block_number()
            }

            fn block_number(&self, hash: B256) -> ProviderResult<Option<u64>> {
                Ok(self.headers.lock().unwrap().get(&hash).copied())
            }
        }

        fn elements(hash: B256, expires_at: u64) -> TxSeismicElements {
            TxSeismicElements {
                recent_block_hash: hash,
                expires_at_block: expires_at,
                ..Default::default()
            }
        }

        fn hash(byte: u8) -> B256 {
            B256::from([byte; 32])
        }

        #[test]
        fn signed_selector_survives_authenticated_decryption_and_network_conversion() {
            use crate::{
                eth::SignableSeismicTransactionRequest, utils::seismic_call_to_plaintext_tx,
            };
            use reth_rpc_convert::transaction::TryIntoTxEnv;
            let tx_io = seismic_crypto::pq::TxIoKeypair::well_known();
            let provider = MockProvider::default();
            provider.add_canonical(0, B256::ZERO);
            for typed_data in [false, true] {
                for selector in [
                    seismic_alloy_consensus::GasPayment::Auto,
                    seismic_alloy_consensus::GasPayment::Native,
                    seismic_alloy_consensus::GasPayment::Token(
                        alloy_primitives::Address::repeat_byte(0x44),
                    ),
                ] {
                    let call = super::resolve_seismic_call(
                        super::signed_seismic_request_with_payment(true, typed_data, selector),
                    )
                    .unwrap();
                    let plaintext =
                        seismic_call_to_plaintext_tx(&call, tx_io.secret_key(), &provider).unwrap();
                    assert_eq!(plaintext.gas_payment, selector);
                    assert_eq!(
                        plaintext.inner.input.input.as_ref(),
                        Some(&reth_seismic_test_utils::get_plaintext())
                    );
                    let env = SignableSeismicTransactionRequest::from(plaintext)
                        .try_into_tx_env(
                            &revm::context::CfgEnv::<seismic_revm::SeismicSpecId>::default(),
                            &revm::context::BlockEnv::default(),
                        )
                        .unwrap();
                    assert_eq!(env.gas_payment, reth_evm::tx::gas_payment_to_env(selector));
                    assert!(env.signed_read);
                    assert_eq!(env.base.tx_type, seismic_alloy_consensus::SEISMIC_TX_TYPE_ID);
                }
            }
        }

        #[test]
        fn passes_when_hash_is_recent_and_not_expired() {
            let provider = MockProvider::default();
            let h = hash(1);
            provider.add_canonical(50, h);
            provider.set_best(100);

            assert!(validate_seismic_freshness(&elements(h, 1_000_000), &provider).is_ok());
        }

        #[test]
        fn rejects_when_expires_at_block_is_past() {
            let provider = MockProvider::default();
            let h = hash(1);
            provider.add_canonical(100, h);

            let err =
                validate_seismic_freshness(&elements(h, 50), &provider).unwrap_err().to_string();
            assert!(err.contains("transaction expired"), "{err}");
        }

        #[test]
        fn passes_when_expires_at_block_equals_current() {
            // Check is `current > expires_at_block`; equality must pass.
            let provider = MockProvider::default();
            let h = hash(1);
            provider.add_canonical(100, h);

            assert!(validate_seismic_freshness(&elements(h, 100), &provider).is_ok());
        }

        #[test]
        fn rejects_freshness_valid_only_across_mixed_chain_views() {
            let provider = MockProvider::default();
            provider.add_canonical(100, hash(1));
            let anchor = hash(2);
            let request = elements(anchor, 100);

            // At tip 100 the anchor is unknown, so the request is invalid.
            assert!(validate_seismic_freshness(&request, &provider).is_err());

            // Deterministically import block 101 after the validator samples tip 100.
            // Its later anchor lookups now see block 101, without sleeps or threads.
            *provider.advance_after_tip_read.lock().unwrap() = Some((101, anchor));
            let result = validate_seismic_freshness(&request, &provider);

            // At tip 101 the anchor is canonical, but the request has expired.
            assert_eq!(provider.block_hash(101).unwrap(), Some(anchor));
            assert!(validate_seismic_freshness(&request, &provider).is_err());

            // No coherent chain view accepts this request. Mixing the old expiry check
            // with the new anchor lookup must not turn two failures into a success.
            assert!(result.is_err(), "mixed chain views accepted an invalid request: {result:?}");
        }

        #[test]
        fn rejects_when_expires_one_block_before_current() {
            let provider = MockProvider::default();
            let h = hash(1);
            provider.add_canonical(100, h);

            let err =
                validate_seismic_freshness(&elements(h, 99), &provider).unwrap_err().to_string();
            assert!(err.contains("transaction expired"), "{err}");
        }

        #[test]
        fn rejects_when_recent_block_hash_unknown() {
            let provider = MockProvider::default();
            provider.add_canonical(100, hash(1));

            let err = validate_seismic_freshness(&elements(hash(2), 1_000_000), &provider)
                .unwrap_err()
                .to_string();
            assert!(err.contains("recent_block_hash"), "{err}");
        }

        #[test]
        fn passes_at_lookback_boundary() {
            // Hash at exactly `best - SEISMIC_TX_RECENT_BLOCK_LOOKBACK` is still in window.
            let best = 1_000;
            let in_window = best - SEISMIC_TX_RECENT_BLOCK_LOOKBACK;
            let h = hash(1);

            let provider = MockProvider::default();
            provider.add_canonical(in_window, h);
            provider.set_best(best);

            assert!(validate_seismic_freshness(&elements(h, 1_000_000), &provider).is_ok());
        }

        #[test]
        fn rejects_one_block_past_lookback_boundary() {
            let best = 1_000;
            let too_old = best - SEISMIC_TX_RECENT_BLOCK_LOOKBACK - 1;
            let h = hash(1);

            let provider = MockProvider::default();
            provider.add_canonical(too_old, h);
            provider.set_best(best);

            let err = validate_seismic_freshness(&elements(h, 1_000_000), &provider)
                .unwrap_err()
                .to_string();
            assert!(err.contains("recent_block_hash"), "{err}");
        }

        #[test]
        fn rejects_forked_out_hash() {
            // The hash is known to the provider (block_number returns Some), but the canonical
            // hash at that height is different — i.e., this hash was reorged out.
            let provider = MockProvider::default();
            let canonical_hash = hash(1);
            let forked_hash = hash(2);
            provider.add_canonical(50, canonical_hash);
            provider.add_orphan(50, forked_hash);
            provider.set_best(100);

            let err = validate_seismic_freshness(&elements(forked_hash, 1_000_000), &provider)
                .unwrap_err()
                .to_string();
            assert!(err.contains("recent_block_hash"), "{err}");
        }

        #[test]
        fn signed_read_without_seismic_elements_is_rejected() {
            // A signed read carries its freshness fields + decryption metadata in
            // `seismic_elements`; if it's absent the request must be rejected outright rather than
            // silently skipping freshness validation and proceeding to decrypt.
            use crate::utils::{seismic_call_to_plaintext_tx, SeismicCall};

            let tx_io = seismic_crypto::pq::TxIoKeypair::from_seed(&[1u8; 64]);
            // Provider is never touched: the missing-elements check fires before any lookup.
            let provider = MockProvider::default();
            let request = super::spoofed_request(None);

            let err = seismic_call_to_plaintext_tx(
                &SeismicCall::SignedRead { request, signature_gas: 0 },
                tx_io.secret_key(),
                &provider,
            )
            .unwrap_err();
            assert!(err.to_string().contains("signed read missing seismic_elements"), "{err}");
        }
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
}
