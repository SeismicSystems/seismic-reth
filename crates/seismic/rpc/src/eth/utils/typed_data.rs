//! Typed reads use the signed-read limit. Writes use the pool limit.
//! Check calldata before decoding and the complete envelope before recovery.

use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::Bytes;
use reth_rpc_eth_types::{error::RpcPoolError, EthApiError};
use reth_transaction_pool::validate::DEFAULT_MAX_TX_INPUT_BYTES;
use seismic_alloy_consensus::{Decodable712, SeismicTxEnvelope, TypedDataRequest};

/// Apply the caller's byte limit to both stages of EIP-712 decoding.
pub(super) fn decode_bounded(
    typed_data: &TypedDataRequest,
    check_size: impl Fn(usize) -> Result<(), EthApiError>,
) -> Result<SeismicTxEnvelope, EthApiError> {
    check_size(typed_data_input_len(typed_data))?;
    let envelope = SeismicTxEnvelope::decode_712(typed_data)
        .map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;
    check_size(envelope.encode_2718_len())?;
    Ok(envelope)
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

/// Re-encode a typed write for the same pool path as a raw submission.
pub(crate) fn typed_data_tx_to_raw(typed_data: &TypedDataRequest) -> Result<Bytes, EthApiError> {
    let envelope = decode_bounded(typed_data, check_pool_tx_size)?;
    Ok(envelope.encoded_2718().into())
}

/// The error the pool itself returns for a transaction over its size limit.
const fn check_pool_tx_size(len: usize) -> Result<(), EthApiError> {
    if len > DEFAULT_MAX_TX_INPUT_BYTES {
        return Err(EthApiError::PoolError(RpcPoolError::OversizedData));
    }
    Ok(())
}
