//! Loads and formats Seismic transaction RPC response.

use crate::{eth::SignableSeismicTransactionRequest, SeismicEthApi, SeismicEthApiError};
use alloy_consensus::{transaction::Recovered, Signed, Transaction as _};
use alloy_primitives::{Address, Bytes, B256};
use alloy_rpc_types_eth::{Transaction, TransactionInfo};
use alloy_sol_types::SolCall;
use futures::StreamExt;
use reth_node_api::BlockBody;
use reth_primitives_traits::SignedTransaction;
use reth_provider::{BlockHashReader, BlockNumReader, CanonStateSubscriptions};
use reth_rpc_convert::transaction::{RpcTxConverter, SimTxConverter};
use reth_rpc_eth_api::{
    helpers::{spec::SignersForRpc, EthTransactions, LoadReceipt, LoadTransaction},
    FromEthApiError, RpcConvert, RpcNodeCore, RpcReceipt,
};
use reth_rpc_eth_types::{
    utils::recover_raw_transaction, EthApiError, EthApiError::TransactionConfirmationTimeout,
};
use reth_rpc_layer::{
    OpsWhitelistTxAuth, Whitelist, OPS_AUTH_CONTRACT, OPS_AUTH_SLOT, WHITELIST_TX_SENTINEL,
};
use reth_seismic_primitives::SeismicTransactionSigned;
use reth_storage_api::StateProviderFactory;
use reth_transaction_pool::{
    AddedTransactionOutcome, PoolTransaction, TransactionOrigin, TransactionPool,
};
use seismic_alloy_consensus::{SeismicSignature, SeismicTxEnvelope, SeismicTypedTransaction};
use seismic_alloy_rpc_types::SeismicTransactionRequest;

/// Maximum span (in blocks) between `recent_block_hash` and `expires_at_block`.
/// Bounds both how stale the reference may be and how far ahead the replay
/// window may extend. Matches the EVM `BLOCKHASH` opcode lookback.
const MAX_SENTINEL_BLOCK_RANGE: u64 = 256;

struct SentinelEnvelope {
    action: SentinelAction,
    recent_block_hash: B256,
    expires_at_block: u64,
    validator_id: B256,
    nonce: u64,
}

enum SentinelAction {
    Whitelist { target: Address, key_expires_at_block: u64 },
    Revoke { target: Address },
}

impl<N, Rpc> SeismicEthApi<N, Rpc>
where
    N: RpcNodeCore,
    Rpc: RpcConvert<Primitives = N::Primitives, Error = SeismicEthApiError>,
{
    fn try_handle_sentinel_transaction<T>(
        &self,
        recovered: &Recovered<T>,
        whitelist: &Whitelist,
    ) -> Result<bool, SeismicEthApiError>
    where
        T: alloy_consensus::Transaction,
    {
        let Some(envelope) = parse_sentinel_action(recovered)? else { return Ok(false) };

        // 1. signer must be the configured governance address.
        let governance_address = self.ops_governance_address()?;
        if recovered.signer() != governance_address {
            return Err(rpc_error("unauthorized ops whitelist sentinel signer"));
        }

        // 2. payload must be bound to this validator's session.
        if envelope.validator_id != whitelist.validator_id() {
            return Err(rpc_error("ops sentinel validator_id mismatch"));
        }

        // 3. recent_block_hash must be on this node's canonical chain, and the [reference,
        //    expires_at_block] window must satisfy the range bound.
        let provider = self.provider();
        let reference_block_number =
            resolve_canonical_reference(provider, envelope.recent_block_hash)?;
        if envelope.expires_at_block < reference_block_number {
            return Err(rpc_error("ops sentinel expires_at_block precedes reference block"));
        }
        if envelope.expires_at_block.saturating_sub(reference_block_number) >
            MAX_SENTINEL_BLOCK_RANGE
        {
            return Err(rpc_error("ops sentinel block range exceeds bound"));
        }

        // 4. tx must not have expired against the current canonical head.
        let current_block = provider.best_block_number().map_err(SeismicEthApiError::from)?;
        if current_block > envelope.expires_at_block {
            return Err(rpc_error("ops sentinel has expired"));
        }

        // 5. nonce must be strictly greater than the last consumed nonce; advance it.
        //    Strict-greater so out-of-order delivery silently drops older payloads rather than
        //    blocking later ones. Advanced *after* the action-specific check below so that an
        //    envelope rejected for an action-level reason (e.g. stale `key_expires_at_block`)
        //    doesn't burn a nonce that governance can otherwise reuse.
        match envelope.action {
            SentinelAction::Whitelist { target, key_expires_at_block } => {
                // The whitelist entry's validity is anchored to block height, not wall-clock
                // time, so a TEE host can't manipulate `SystemTime::now()` to forge expiry.
                // Compared against the same head we used for check #4.
                if key_expires_at_block <= current_block {
                    return Err(rpc_error(
                        "ops whitelist key_expires_at_block must be in the future",
                    ));
                }
                if !whitelist.try_advance_admin_nonce(envelope.nonce) {
                    return Err(rpc_error("ops sentinel nonce has already been consumed"));
                }
                whitelist.add(target, key_expires_at_block);
            }
            SentinelAction::Revoke { target } => {
                if !whitelist.try_advance_admin_nonce(envelope.nonce) {
                    return Err(rpc_error("ops sentinel nonce has already been consumed"));
                }
                whitelist.remove(&target);
            }
        }

        Ok(true)
    }

    fn ops_governance_address(&self) -> Result<Address, SeismicEthApiError> {
        let state = self.provider().latest().map_err(SeismicEthApiError::from)?;
        let value = state
            .storage(OPS_AUTH_CONTRACT, OPS_AUTH_SLOT)
            .map_err(SeismicEthApiError::from)?
            .ok_or_else(|| rpc_error("ops governance slot is unset"))?;
        let bytes = value.value.to_be_bytes::<32>();
        let address = Address::from_slice(&bytes[12..]);
        if address.is_zero() {
            return Err(rpc_error("ops governance address resolved to zero address"));
        }
        Ok(address)
    }

    async fn submit_recovered_raw_transaction(
        &self,
        recovered: Recovered<
            <<<Self as RpcNodeCore>::Pool as TransactionPool>::Transaction as PoolTransaction>::Pooled,
        >,
    ) -> Result<B256, <Self as reth_rpc_eth_api::EthApiTypes>::Error> {
        tracing::debug!(target: "reth-seismic-rpc::eth", tx_hash = %recovered.tx_hash(), "serving seismic_eth_api::send_raw_transaction");

        if let Some(whitelist) = self.ops_whitelist.as_ref() {
            if self.try_handle_sentinel_transaction(&recovered, whitelist)? {
                return Ok(B256::from(*recovered.tx_hash()));
            }
        }

        let pool_transaction =
            <<Self as RpcNodeCore>::Pool as TransactionPool>::Transaction::from_pooled(recovered);

        // Submit with `External` origin (upstream reth uses `Local` for RPC submissions).
        //
        // The default differs because the operating models differ. Ethereum assumes a
        // run-your-own-node-at-home setting, where txs hitting your RPC are your own — so
        // tagging them `Local` (auto-exempt from the per-sender slot cap, price rules, and
        // stale-queued eviction) is reasonable. Seismic is a TEE chain requiring proof of
        // cloud to run a node, so most users do NOT run their own node and instead submit to
        // someone else's public RPC. There, RPC submitters are untrusted and those exemptions
        // become a queued-subpool DoS vector.
        //
        // `External` withholds the exemptions by default; an operator who does run their own
        // node can still exempt specific trusted senders by address via `--txpool.locals`.
        // External transactions are still propagated to peers (only `Private` is withheld), so
        // submissions reach block producers.
        let AddedTransactionOutcome { hash, .. } = self
            .pool()
            .add_transaction(TransactionOrigin::External, pool_transaction)
            .await
            .map_err(<Self as reth_rpc_eth_api::EthApiTypes>::Error::from_eth_err)?;

        Ok(hash)
    }
}

impl<N, Rpc> EthTransactions for SeismicEthApi<N, Rpc>
where
    N: RpcNodeCore,
    Rpc: RpcConvert<Primitives = N::Primitives, Error = SeismicEthApiError>,
{
    fn signers(&self) -> &SignersForRpc<Self::Provider, Self::NetworkTypes> {
        self.inner.signers()
    }

    async fn send_raw_transaction(&self, tx: Bytes) -> Result<B256, Self::Error> {
        let recovered: Recovered<
            <<Self::Pool as TransactionPool>::Transaction as PoolTransaction>::Pooled,
        > = recover_raw_transaction(&tx)?;
        self.submit_recovered_raw_transaction(recovered).await
    }

    /// Sentinel txs targeting [`WHITELIST_TX_SENTINEL`] are intercepted at the
    /// RPC layer and never enter the pool or a block, so the default impl's
    /// "wait for on-chain inclusion" loop would time out at 30s while the
    /// whitelist mutation has already applied. Reject those up front; for all
    /// other txs run the upstream submit-and-wait flow.
    ///
    /// The non-sentinel branch mirrors the default impl at
    /// `reth_rpc_eth_api::helpers::EthTransactions::send_raw_transaction_sync`,
    /// inlined here because Rust does not allow calling a trait's default
    /// method from an override. Keep in sync with upstream if the receipt-
    /// waiting strategy changes there.
    async fn send_raw_transaction_sync(
        &self,
        tx: Bytes,
    ) -> Result<RpcReceipt<Self::NetworkTypes>, Self::Error>
    where
        Self: LoadReceipt + 'static,
    {
        let recovered: Recovered<
            <<Self::Pool as TransactionPool>::Transaction as PoolTransaction>::Pooled,
        > = recover_raw_transaction(&tx)?;
        if recovered.to() == Some(WHITELIST_TX_SENTINEL) {
            return Err(Self::Error::from_eth_err(EthApiError::Other(Box::new(
                jsonrpsee_types::ErrorObject::owned(
                    -32000,
                    "ops sentinel transactions are not supported via eth_sendRawTransactionSync; \
                     use eth_sendRawTransaction",
                    None::<()>,
                ),
            ))));
        }

        let hash = self.submit_recovered_raw_transaction(recovered).await?;
        let mut stream = self.provider().canonical_state_stream();
        const TIMEOUT_DURATION: tokio::time::Duration = tokio::time::Duration::from_secs(30);
        tokio::time::timeout(TIMEOUT_DURATION, async {
            while let Some(notification) = stream.next().await {
                let chain = notification.committed();
                for block in chain.blocks_iter() {
                    if block.body().contains_transaction(&hash) {
                        if let Some(receipt) = self.transaction_receipt(hash).await? {
                            return Ok(receipt);
                        }
                    }
                }
            }
            Err(Self::Error::from_eth_err(TransactionConfirmationTimeout {
                hash,
                duration: TIMEOUT_DURATION,
            }))
        })
        .await
        .unwrap_or_else(|_elapsed| {
            Err(Self::Error::from_eth_err(TransactionConfirmationTimeout {
                hash,
                duration: TIMEOUT_DURATION,
            }))
        })
    }
}

impl<N, Rpc> LoadTransaction for SeismicEthApi<N, Rpc>
where
    N: RpcNodeCore,
    Rpc: RpcConvert<Primitives = N::Primitives, Error = SeismicEthApiError>,
{
}

fn parse_sentinel_action<T>(
    recovered: &Recovered<T>,
) -> Result<Option<SentinelEnvelope>, SeismicEthApiError>
where
    T: alloy_consensus::Transaction,
{
    if recovered.to() != Some(WHITELIST_TX_SENTINEL) {
        return Ok(None);
    }

    let input = recovered.input();
    let selector = input
        .get(..4)
        .ok_or_else(|| rpc_error("ops whitelist sentinel calldata is missing selector"))?;

    if selector == OpsWhitelistTxAuth::whitelistKeyCall::SELECTOR {
        let call = OpsWhitelistTxAuth::whitelistKeyCall::abi_decode(input)
            .map_err(|_| rpc_error("failed to decode ops whitelist calldata"))?;
        return Ok(Some(SentinelEnvelope {
            action: SentinelAction::Whitelist {
                target: call.target,
                key_expires_at_block: call.keyExpiresAtBlock,
            },
            recent_block_hash: call.recentBlockHash,
            expires_at_block: call.expiresAtBlock,
            validator_id: call.validatorId,
            nonce: call.nonce,
        }));
    }

    if selector == OpsWhitelistTxAuth::revokeKeyCall::SELECTOR {
        let call = OpsWhitelistTxAuth::revokeKeyCall::abi_decode(input)
            .map_err(|_| rpc_error("failed to decode ops revoke calldata"))?;
        return Ok(Some(SentinelEnvelope {
            action: SentinelAction::Revoke { target: call.target },
            recent_block_hash: call.recentBlockHash,
            expires_at_block: call.expiresAtBlock,
            validator_id: call.validatorId,
            nonce: call.nonce,
        }));
    }

    Err(rpc_error("unknown ops whitelist sentinel selector"))
}

/// Resolves `recent_block_hash` to a canonical block number, rejecting any hash that is not on the
/// node's canonical chain.
///
/// `block_number(hash)` is only a hash->number index lookup: it can still resolve a block that was
/// reorged out (lingering in the in-memory tree or a not-yet-unwound index entry). We therefore
/// re-anchor by confirming the canonical chain at that height still maps back to
/// `recent_block_hash`; otherwise the reference block lost a reorg and the replay window would be
/// open again. (`BlockNumReader: BlockHashReader`, so both lookups come from the same provider.)
fn resolve_canonical_reference<P>(
    provider: &P,
    recent_block_hash: B256,
) -> Result<u64, SeismicEthApiError>
where
    P: BlockNumReader + BlockHashReader,
{
    let reference_block_number = provider
        .block_number(recent_block_hash)
        .map_err(SeismicEthApiError::from)?
        .ok_or_else(|| rpc_error("ops sentinel recent_block_hash not on canonical chain"))?;
    let canonical_hash = provider
        .block_hash(reference_block_number)
        .map_err(SeismicEthApiError::from)?
        .ok_or_else(|| rpc_error("ops sentinel recent_block_hash not on canonical chain"))?;
    if canonical_hash != recent_block_hash {
        return Err(rpc_error("ops sentinel recent_block_hash not on canonical chain"));
    }
    Ok(reference_block_number)
}

fn rpc_error(message: &'static str) -> SeismicEthApiError {
    SeismicEthApiError::Eth(EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
        -32000, message, None::<()>,
    ))))
}

/// Seismic RPC transaction converter.
///
/// Every RPC surface that returns transaction objects converts through
/// [`RpcTxConverter::convert_rpc_tx`], which emits ML-DSA-65 transactions in the
/// Ethereum-compatible redacted shape: `r/s/v/yParity = "0x0"` and none of `signatureScheme`,
/// `pqPublicKey`, `pqSignature`, with the exact `hash` and `from`. That covers blocks,
/// transaction lookups, pending-transaction subscriptions and filters, `txpool_content` and
/// simulated blocks on every server. ECDSA transactions are emitted unchanged.
///
/// [`Self::convert_rpc_tx_with_pq_signatures`] is the only way to produce a transaction object
/// that carries the post-quantum signature fields.
#[derive(Clone, Debug)]
pub struct SeismicRpcTxConverter;

impl Default for SeismicRpcTxConverter {
    fn default() -> Self {
        Self::new()
    }
}

impl SeismicRpcTxConverter {
    /// Creates a new converter
    pub const fn new() -> Self {
        Self
    }

    /// Converts a transaction keeping its post-quantum signature fields (`signatureScheme`,
    /// `pqPublicKey`, `pqSignature`).
    ///
    /// Reserved for the endpoints that accept `includePqSignatures`, and only when the caller
    /// set it to `true`. Everything else must use [`RpcTxConverter::convert_rpc_tx`].
    pub fn convert_rpc_tx_with_pq_signatures(
        tx: SeismicTransactionSigned,
        signer: Address,
        tx_info: TransactionInfo,
    ) -> Result<Transaction<SeismicTxEnvelope>, SeismicEthApiError> {
        Ok(rpc_transaction(envelope(tx)?, signer, tx_info))
    }
}

/// The RPC envelope of a consensus transaction, signature included.
///
/// The transaction `eth_simulateV1` builds for an ML-DSA-65 signed request carries
/// [`SeismicSignature::dummy_ml_dsa65`]: no key and no signature, which is also what redaction
/// leaves of a real one. [`SeismicTxEnvelope::try_from`] refuses those widths, so that
/// placeholder is wrapped as it is, on the transaction types that can carry a post-quantum
/// signature.
fn envelope(tx: SeismicTransactionSigned) -> Result<SeismicTxEnvelope, SeismicEthApiError> {
    let invalid_signature = || SeismicEthApiError::Eth(EthApiError::InvalidTransactionSignature);
    if *tx.signature() != SeismicSignature::dummy_ml_dsa65() {
        return SeismicTxEnvelope::try_from(tx).map_err(|_| invalid_signature())
    }
    let (tx, signature, hash) = tx.into_parts();
    match tx {
        SeismicTypedTransaction::Eip2930(tx) => {
            Ok(SeismicTxEnvelope::Eip2930(Signed::new_unchecked(tx, signature, hash)))
        }
        SeismicTypedTransaction::Eip1559(tx) => {
            Ok(SeismicTxEnvelope::Eip1559(Signed::new_unchecked(tx, signature, hash)))
        }
        SeismicTypedTransaction::Seismic(tx) => {
            Ok(SeismicTxEnvelope::Seismic(Signed::new_unchecked(tx, signature, hash)))
        }
        SeismicTypedTransaction::Legacy(_) |
        SeismicTypedTransaction::Eip4844(_) |
        SeismicTypedTransaction::Eip7702(_) => Err(invalid_signature()),
    }
}

/// Builds the RPC transaction object for `envelope` as it is, redacted or not.
fn rpc_transaction(
    envelope: SeismicTxEnvelope,
    signer: Address,
    tx_info: TransactionInfo,
) -> Transaction<SeismicTxEnvelope> {
    let recovered_tx = Recovered::new_unchecked(envelope, signer);

    let TransactionInfo { block_hash, block_number, index: transaction_index, base_fee, .. } =
        tx_info;

    let effective_gas_price = base_fee
        .map(|base_fee| {
            recovered_tx.effective_tip_per_gas(base_fee).unwrap_or_default() + base_fee as u128
        })
        .unwrap_or_else(|| recovered_tx.max_fee_per_gas());

    Transaction::<SeismicTxEnvelope> {
        inner: recovered_tx,
        block_hash,
        block_number,
        transaction_index,
        effective_gas_price: Some(effective_gas_price),
    }
}

/// Seismic simulation transaction converter that implements Debug
#[derive(Clone, Debug)]
pub struct SeismicSimTxConverter;

impl Default for SeismicSimTxConverter {
    fn default() -> Self {
        Self::new()
    }
}

impl SeismicSimTxConverter {
    /// Creates a new converter
    pub const fn new() -> Self {
        Self
    }
}

impl RpcTxConverter<SeismicTransactionSigned, Transaction<SeismicTxEnvelope>, TransactionInfo>
    for SeismicRpcTxConverter
{
    type Err = SeismicEthApiError;

    /// Converts a transaction for an RPC response, redacting a post-quantum signature to the
    /// Ethereum-compatible form. See [`SeismicRpcTxConverter`].
    fn convert_rpc_tx(
        &self,
        tx: SeismicTransactionSigned,
        signer: alloy_primitives::Address,
        tx_info: TransactionInfo,
    ) -> Result<Transaction<SeismicTxEnvelope>, Self::Err> {
        Ok(rpc_transaction(envelope(tx)?.into_eth_compat(), signer, tx_info))
    }
}

impl SimTxConverter<alloy_rpc_types_eth::TransactionRequest, SeismicTransactionSigned>
    for SeismicSimTxConverter
{
    type Err = SeismicEthApiError;

    fn convert_sim_tx(
        &self,
        tx_req: alloy_rpc_types_eth::TransactionRequest,
    ) -> Result<SeismicTransactionSigned, Self::Err> {
        let request: SeismicTransactionRequest = tx_req.into();
        let Ok(tx) = request.build_typed_tx() else {
            return Err(SeismicEthApiError::Eth(EthApiError::TransactionConversionError));
        };

        // Unsigned simulations default to dummy ECDSA (0 extra signature gas) so standard
        // Ethereum tooling (MetaMask, Foundry) receives standard 21,000 gas estimates.
        Ok(SeismicTransactionSigned::new_unhashed(tx, SeismicSignature::dummy_ecdsa()))
    }
}

// Additional implementation for SeismicTransactionRequest directly
impl SimTxConverter<SeismicTransactionRequest, SeismicTransactionSigned> for SeismicSimTxConverter {
    type Err = SeismicEthApiError;

    fn convert_sim_tx(
        &self,
        request: SeismicTransactionRequest,
    ) -> Result<SeismicTransactionSigned, Self::Err> {
        let Ok(tx) = request.build_typed_tx() else {
            return Err(SeismicEthApiError::Eth(EthApiError::TransactionConversionError));
        };

        // Unsigned simulations default to dummy ECDSA (0 extra signature gas).
        Ok(SeismicTransactionSigned::new_unhashed(tx, SeismicSignature::dummy_ecdsa()))
    }
}

// Implementation for SignableSeismicTransactionRequest wrapper
impl SimTxConverter<SignableSeismicTransactionRequest, SeismicTransactionSigned>
    for SeismicSimTxConverter
{
    type Err = SeismicEthApiError;

    fn convert_sim_tx(
        &self,
        request: SignableSeismicTransactionRequest,
    ) -> Result<SeismicTransactionSigned, Self::Err> {
        let signature = if request.signature_gas > 0 {
            SeismicSignature::dummy_ml_dsa65()
        } else {
            SeismicSignature::dummy_ecdsa()
        };
        let Ok(tx) = request.inner.build_typed_tx() else {
            return Err(SeismicEthApiError::Eth(EthApiError::TransactionConversionError));
        };
        Ok(SeismicTransactionSigned::new_unhashed(tx, signature))
    }

    /// The simulated transaction carries the decrypted calldata, and is metered on the ciphertext
    /// the request was signed over, as block execution meters it.
    fn sim_wire_input(&self, request: &SignableSeismicTransactionRequest) -> Option<Bytes> {
        request.wire_input.clone()
    }
}

/// Every RPC surface converts transactions with [`SeismicRpcTxConverter`]: these tests pin the
/// JSON it emits by default and on the `includePqSignatures` opt-in path.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod pq_signature_redaction_tests {
    use super::SeismicRpcTxConverter;
    use alloy_consensus::{TxEip1559, TxEip2930};
    use alloy_primitives::{hex, Address, Signature, TxKind, B256, U256};
    use alloy_rpc_types_eth::TransactionInfo;
    use reth_primitives_traits::SignedTransaction;
    use reth_rpc_convert::transaction::RpcTxConverter;
    use reth_seismic_primitives::SeismicTransactionSigned;
    use reth_seismic_test_utils::{get_seismic_tx, get_signing_address, get_signing_private_key};
    use seismic_alloy_consensus::{
        SeismicSignature, SeismicTypedTransaction, ML_DSA_65_SCHEME_NAME,
    };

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
                SeismicSignature::ml_dsa65_sign(&get_signing_private_key(), &tx.signature_hash());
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
        let tx = SeismicRpcTxConverter::convert_rpc_tx_with_pq_signatures(tx.clone(), signer, info)
            .unwrap();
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod test {
    use alloy_primitives::{Bytes, FixedBytes};
    use reth_primitives_traits::SignedTransaction;
    use reth_rpc_eth_types::utils::recover_raw_transaction;
    use reth_seismic_primitives::SeismicTransactionSigned;
    use std::str::FromStr;

    /// Helper function to generate a new raw seismic transaction for testing.
    /// Kept here for future use if the protocol changes and test data needs regeneration.
    ///
    /// Uses:
    /// - The test signing key (seed: first Anvil private key,
    ///   0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80)
    /// - An encapsulation to the network public key from seismic-crypto (insecure sample key)
    #[allow(dead_code)]
    fn generate_test_raw_tx() -> (Bytes, FixedBytes<32>) {
        use alloy_consensus::SignableTransaction;
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{aliases::U96, Address, TxKind, U256};
        use seismic_alloy_consensus::{TxSeismic, TxSeismicElements};

        // Create a seismic transaction
        let tx = TxSeismic {
            chain_id: 5123, // seismic dev chain id
            nonce: 1,
            gas_price: 20000000000,
            gas_limit: 210000,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
            to: TxKind::Call(
                Address::from_str("0x3aB946eEC2553114040dE82D2e18798a51cf1e14").unwrap(),
            ),
            value: U256::from(1000000000000000u64),
            input: Bytes::from_str(
                "0x4e69e56c3bb999b8c98772ebb32aebcbd43b33e9e65a46333dfe6636f37f3009e93bad33",
            )
            .unwrap(),
            seismic_elements: TxSeismicElements {
                encapsulated_key: reth_seismic_test_utils::get_client_encapsulation().0,
                encryption_nonce: U96::from_str("0x7da3a99bf0f90d56551d99ea").unwrap(),
                message_version: 2,
                recent_block_hash: reth_seismic_chainspec::SEISMIC_DEV_GENESIS_HASH,
                expires_at_block: 1000000,
                signed_read: false,
            },
            authorization_list: vec![],
        };

        // Sign the transaction
        let signature = reth_seismic_test_utils::sign_seismic_tx(
            &tx,
            &reth_seismic_test_utils::get_signing_private_key(),
        );

        // Create signed transaction
        let signed: SeismicTransactionSigned = SignableTransaction::<
            seismic_alloy_consensus::SeismicSignature,
        >::into_signed(tx, signature)
        .try_into()
        .unwrap();

        // Encode to raw bytes
        let mut encoded = Vec::new();
        signed.encode_2718(&mut encoded);

        // Get hash
        let hash = *signed.tx_hash();

        (Bytes::from(encoded), hash)
    }

    #[test]
    fn test_generate_and_recover_raw_tx() {
        let (raw_bytes, hash) = generate_test_raw_tx();
        let recovered = recover_raw_transaction::<SeismicTransactionSigned>(&raw_bytes).unwrap();
        assert_eq!(recovered.tx_hash(), &hash);
    }

    mod canonical_reference {
        use super::super::resolve_canonical_reference;
        use alloy_primitives::{BlockNumber, B256};
        use reth_chainspec::ChainInfo;
        use reth_provider::{BlockHashReader, BlockNumReader};
        use reth_storage_errors::provider::ProviderResult;
        use std::collections::HashMap;

        /// Stub provider that resolves the hash->number and number->canonical-hash lookups
        /// independently, so we can construct the resolvable-but-non-canonical state a reorg
        /// produces without driving an actual reorg.
        struct StubProvider {
            number_by_hash: HashMap<B256, u64>,
            hash_by_number: HashMap<u64, B256>,
        }

        impl BlockHashReader for StubProvider {
            fn block_hash(&self, number: BlockNumber) -> ProviderResult<Option<B256>> {
                Ok(self.hash_by_number.get(&number).copied())
            }
            fn canonical_hashes_range(
                &self,
                _start: BlockNumber,
                _end: BlockNumber,
            ) -> ProviderResult<Vec<B256>> {
                Ok(vec![])
            }
        }

        impl BlockNumReader for StubProvider {
            fn chain_info(&self) -> ProviderResult<ChainInfo> {
                unimplemented!("not exercised by resolve_canonical_reference")
            }
            fn best_block_number(&self) -> ProviderResult<BlockNumber> {
                unimplemented!("not exercised by resolve_canonical_reference")
            }
            fn last_block_number(&self) -> ProviderResult<BlockNumber> {
                unimplemented!("not exercised by resolve_canonical_reference")
            }
            fn block_number(&self, hash: B256) -> ProviderResult<Option<BlockNumber>> {
                Ok(self.number_by_hash.get(&hash).copied())
            }
        }

        #[test]
        fn rejects_unknown_hash() {
            let hash = B256::repeat_byte(0xaa);
            let provider =
                StubProvider { number_by_hash: HashMap::new(), hash_by_number: HashMap::new() };
            assert!(resolve_canonical_reference(&provider, hash).is_err());
        }

        #[test]
        fn rejects_reorged_out_hash() {
            // The reorg case: `block_number` still resolves the old hash to height 5, but the
            // canonical chain at height 5 now holds a different block. Without the re-anchor check
            // this would (wrongly) succeed and reopen the replay window.
            let reorged = B256::repeat_byte(0xaa);
            let canonical = B256::repeat_byte(0xbb);
            let provider = StubProvider {
                number_by_hash: HashMap::from([(reorged, 5u64)]),
                hash_by_number: HashMap::from([(5u64, canonical)]),
            };
            assert!(resolve_canonical_reference(&provider, reorged).is_err());
        }

        #[test]
        fn accepts_canonical_hash() {
            let hash = B256::repeat_byte(0xaa);
            let provider = StubProvider {
                number_by_hash: HashMap::from([(hash, 5u64)]),
                hash_by_number: HashMap::from([(5u64, hash)]),
            };
            assert_eq!(resolve_canonical_reference(&provider, hash).unwrap(), 5);
        }
    }
}
