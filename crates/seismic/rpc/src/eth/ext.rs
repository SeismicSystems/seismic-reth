//! seismic implementation of eth api and its extensions
//!
//! Overrides the eth_ namespace to be compatible with seismic specific types
//! Most endpoints handle transaction decrytpion before passing to the inner eth api
//! For `eth_sendRawTransaction`, we directly call the inner eth api without decryption
//! See that function's docs for more details

use crate::utils::{
    parse_request_sender, resolve_seismic_call, seismic_call_to_plaintext_tx, SeismicCall,
};
use alloy_consensus::proofs::calculate_transaction_root;
use alloy_dyn_abi::TypedData;
use alloy_eips::eip2718::Encodable2718;
use alloy_json_rpc::RpcObject;
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rpc_types::{
    state::{EvmOverrides, StateOverride},
    BlockId, BlockNumberOrTag, BlockOverrides, Index, TransactionRequest,
};
use alloy_rpc_types_eth::{
    simulate::{SimBlock as EthSimBlock, SimulatePayload as EthSimulatePayload, SimulatedBlock},
    AccountInfo, Block as RpcEthBlock, BlockTransactions, Bundle, EthCallResponse, StateContext,
    Transaction as RpcEthTransaction,
};
use jsonrpsee::{
    core::{async_trait, RegisterMethodError, RpcResult},
    proc_macros::rpc,
    RpcModule,
};
use reth_network_api::PeersInfo;
use reth_network_peers::NodeRecord;
use reth_primitives_traits::{Recovered, RecoveredBlock};
use reth_rpc_eth_api::{
    helpers::{EthBlocks, EthCall, EthState, EthTransactions, FullEthApi},
    AsEthApiError, EthApiTypes, FromEthApiError, RpcBlock, RpcTypes,
};
use reth_rpc_eth_types::{
    simulate::SimulatedBlockExecution, EthApiError, RevertError, RpcInvalidTransactionError,
};
use reth_seismic_keys::PurposeKeyring;
use reth_seismic_primitives::{SeismicPrimitives, SeismicTransactionSigned};
use reth_tracing::tracing::*;
use seismic_alloy_consensus::{
    Decodable712, InputDecryptionElements, SeismicTxEnvelope, SeismicTypedTransaction,
    TxSeismicMetadata,
};
use seismic_alloy_rpc_types::{
    SeismicCallRequest, SeismicRawTxRequest, SeismicTransactionRequest,
    SimBlock as SeismicSimBlock, SimulatePayload as SeismicSimulatePayload,
};
use seismic_crypto::pq::TxDecapsulationKey;
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

/// Fixed wallet-compatibility reply for `eth_getBalance` unless `native = true`.
///
/// This placeholder is independent of account holdings. It is not funds, proof of affordability,
/// or a value that may be used to construct native transfers. Internal accounting never uses it.
pub const COMPATIBILITY_BALANCE: U256 =
    alloy_primitives::uint!(0x9612084f0316e0ebd5182f398e5195a51b5ca47667d4c9b26c9b26c9b26c9b2_U256);

/// trait interface for a custom rpc namespace: `seismic`
///
/// This defines an additional namespace where all methods are configured as trait functions.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "seismic"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "seismic"))]
pub trait SeismicApi {
    /// Returns the network public key.
    #[method(name = "getTeePublicKey")]
    async fn get_tee_public_key(&self) -> RpcResult<Bytes>;

    /// Returns the active key epoch, its network public key, and the pending key
    /// rotation (if one is announced), so wallets can pre-fetch the next key, switch
    /// exactly at activation, and set `expires_at_block` values that clear the
    /// rotation boundary (`docs/design/purpose-key-rotation.md` §8).
    #[method(name = "getKeyEpochInfo")]
    async fn get_key_epoch_info(&self) -> RpcResult<KeyEpochInfo>;

    /// `admin` namespace is disabled for safety, but we still need the enode exposed for new
    /// joining nodes wanting to locate discv5 bootnodes. Operators starting new nodes who have
    /// the IP address of bootstrap nodes can query this endpoint for their enode record and add
    /// it to reth's startup config via `--bootnodes <ENODE>[,<ENODE>...]`.
    #[method(name = "nodeInfo")]
    async fn node_info(&self) -> RpcResult<SeismicNodeInfo>;
}

/// Key-epoch information served by `seismic_getKeyEpochInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEpochInfo {
    /// The key epoch active at the node's canonical tip.
    pub current_epoch: u64,
    /// The block at which `current_epoch` activated (0 for the genesis epoch).
    pub activation_block: u64,
    /// The network encryption key wallets encrypt to today; identical to
    /// `seismic_getTeePublicKey`.
    pub tee_public_key: Bytes,
    /// The announced-but-not-yet-activated rotation, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_rotation: Option<PendingRotation>,
}

/// An announced key rotation that has not activated yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRotation {
    /// The epoch that will activate.
    pub epoch: u64,
    /// The first block that will execute with the new epoch's keys; wallets must
    /// encrypt to the new key from this block on, and until then cap
    /// `expires_at_block` below it.
    pub activation_block: u64,
    /// The next network encryption key, present once this node has fetched it from
    /// its custodian (usually well before activation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tee_public_key: Option<Bytes>,
}

/// Public devp2p information for a Seismic node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeismicNodeInfo {
    /// The structured local node record, serialized as an enode URL.
    #[serde(rename = "enode")]
    pub node_record: NodeRecord,
}

/// Implementation of the seismic rpc api
#[derive(Debug, Clone)]
pub struct SeismicApi<P> {
    // Read through the keyring (not a key snapshot) so the advertised key follows
    // rotations at runtime.
    keyring: Arc<PurposeKeyring>,
    // Keep the PeersInfo provider instead of snapshotting a NodeRecord because discovery
    // may update the externally advertised address after startup.
    peers_info: P,
}

impl<P: PeersInfo> SeismicApi<P> {
    /// Creates a new seismic api instance.
    pub const fn new(keyring: Arc<PurposeKeyring>, peers_info: P) -> Self {
        Self { keyring, peers_info }
    }
}

#[async_trait]
impl<P: PeersInfo + 'static> SeismicApiServer for SeismicApi<P> {
    async fn get_tee_public_key(&self) -> RpcResult<Bytes> {
        trace!(target: "rpc::seismic", "Serving seismic_getTeePublicKey");
        let (_, keys) = self.keyring.current().map_err(keyring_unavailable_error)?;
        Ok(Bytes::copy_from_slice(keys.tx_io.public_key()))
    }

    async fn get_key_epoch_info(&self) -> RpcResult<KeyEpochInfo> {
        trace!(target: "rpc::seismic", "Serving seismic_getKeyEpochInfo");
        Ok(key_epoch_info(&self.keyring).map_err(keyring_unavailable_error)?)
    }

    async fn node_info(&self) -> RpcResult<SeismicNodeInfo> {
        trace!(target: "rpc::seismic", "Serving seismic_nodeInfo");
        Ok(SeismicNodeInfo { node_record: self.peers_info.local_node_record() })
    }
}

/// Assembles the [`KeyEpochInfo`] response from the keyring's current view.
fn key_epoch_info(
    keyring: &PurposeKeyring,
) -> Result<KeyEpochInfo, reth_seismic_keys::MissingEpochKeys> {
    let view = keyring.canonical_view();
    let current_epoch = view.schedule.epoch_at_block(view.head_number);
    let keys =
        keyring.keys_for_epoch(current_epoch).ok_or(reth_seismic_keys::MissingEpochKeys {
            epoch: current_epoch,
            block: view.head_number,
        })?;
    let activation_block = view
        .schedule
        .entries()
        .iter()
        .find(|entry| entry.epoch == current_epoch)
        .map_or(0, |entry| entry.activation_block);
    let pending_rotation =
        view.schedule.pending_after(view.head_number).map(|entry| PendingRotation {
            epoch: entry.epoch,
            activation_block: entry.activation_block,
            tee_public_key: keyring
                .keys_for_epoch(entry.epoch)
                .map(|k| Bytes::copy_from_slice(k.tx_io.public_key())),
        });
    Ok(KeyEpochInfo {
        current_epoch,
        activation_block,
        tee_public_key: Bytes::copy_from_slice(keys.tx_io.public_key()),
        pending_rotation,
    })
}

/// Localhost with port 0 so a free port is used.
pub const fn test_address() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
}

/// Seismic `eth_` RPC namespace overrides.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "eth"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "eth"))]
pub trait EthApiOverride<B: RpcObject> {
    /// Signs the given EIP-712 typed structured data for the specified address and returns the
    /// resulting signature.
    #[method(name = "signTypedData_v4")]
    async fn sign_typed_data_v4(&self, address: Address, data: TypedData) -> RpcResult<String>;

    /// `eth_simulateV1` executes an arbitrary number of transactions on top of the requested state.
    /// The transactions are packed into individual blocks. Overrides can be provided.
    #[method(name = "simulateV1")]
    async fn simulate_v1(
        &self,
        opts: SeismicSimulatePayload<SeismicCallRequest>,
        block_number: Option<BlockId>,
    ) -> RpcResult<Vec<SimulatedBlock<B>>>;

    /// Executes a new message call immediately without creating a transaction on the block chain.
    #[method(name = "call")]
    async fn call(
        &self,
        request: SeismicCallRequest,
        block_number: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<Box<BlockOverrides>>,
    ) -> RpcResult<Bytes>;

    /// Simulate arbitrary number of transactions at an arbitrary blockchain index, with the
    /// optionality of state overrides.
    #[method(name = "callMany")]
    async fn call_many(
        &self,
        bundles: Vec<Bundle<SeismicCallRequest>>,
        state_context: Option<StateContext>,
        state_override: Option<StateOverride>,
    ) -> RpcResult<Vec<Vec<EthCallResponse>>>;

    /// Sends signed transaction, returning its hash.
    #[method(name = "sendRawTransaction")]
    async fn send_raw_transaction(&self, bytes: SeismicRawTxRequest) -> RpcResult<B256>;

    /// Generates and returns an estimate of how much gas is necessary to allow the transaction to
    /// complete.
    #[method(name = "estimateGas")]
    async fn estimate_gas(
        &self,
        request: SeismicCallRequest,
        block_number: Option<BlockId>,
        state_override: Option<StateOverride>,
    ) -> RpcResult<U256>;

    /// Returns [`COMPATIBILITY_BALANCE`] unless `native = true`, which selects the actual
    /// public native balance. Omitted/null/false selects the constant without resolving state
    /// (even for a syntactically valid nonexistent block). Neither mode reads USDC storage.
    ///
    /// Breaking change: positional `true` previously selected the USDC-inclusive effective
    /// balance. It now selects native balance. The named `includeGasToken` option is rejected.
    #[method(name = "getBalance")]
    async fn get_balance(
        &self,
        address: Address,
        block_number: Option<BlockId>,
        native: Option<bool>,
    ) -> RpcResult<U256>;

    /// Returns the actual public native `{balance, nonce, code}` for an account.
    /// Unlike default `eth_getBalance`, this resolves state and never returns a placeholder.
    /// No third parameter or USDC balance lookup is supported.
    #[method(name = "getAccountInfo")]
    async fn get_account_info(&self, address: Address, block: BlockId) -> RpcResult<AccountInfo>;

    /// Returns information about a block by hash.
    ///
    /// By default (`include_pq_signatures` omitted or `false`), ML-DSA-65 transactions in full
    /// blocks are returned in Ethereum-compatible form (`r/s/v/yParity = "0x0"`, omitting
    /// `signatureScheme`, `publicKey`, and `signature`) while preserving exact `hash` and `from`.
    /// Passing `include_pq_signatures = true` includes full post-quantum signature fields.
    #[method(name = "getBlockByHash")]
    async fn block_by_hash(
        &self,
        hash: B256,
        full: bool,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<B>>;

    /// Returns information about a block by number.
    ///
    /// See [`Self::block_by_hash`] for `include_pq_signatures` semantics.
    #[method(name = "getBlockByNumber")]
    async fn block_by_number(
        &self,
        number: BlockNumberOrTag,
        full: bool,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<B>>;

    /// Returns information about a transaction by hash.
    ///
    /// By default (`include_pq_signatures` omitted or `false`), ML-DSA-65 transactions are
    /// returned in Ethereum-compatible form (`r/s/v/yParity = "0x0"`, omitting PQ signature
    /// fields) while preserving exact `hash` and `from`. Passing `include_pq_signatures = true`
    /// includes `signatureScheme`, `publicKey`, and `signature`.
    #[method(name = "getTransactionByHash")]
    async fn transaction_by_hash(
        &self,
        hash: B256,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>>;

    /// Returns information about a transaction by block hash and transaction index position.
    ///
    /// See [`Self::transaction_by_hash`] for `include_pq_signatures` semantics.
    #[method(name = "getTransactionByBlockHashAndIndex")]
    async fn transaction_by_block_hash_and_index(
        &self,
        hash: B256,
        index: Index,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>>;

    /// Returns information about a transaction by block number and transaction index position.
    ///
    /// See [`Self::transaction_by_hash`] for `include_pq_signatures` semantics.
    #[method(name = "getTransactionByBlockNumberAndIndex")]
    async fn transaction_by_block_number_and_index(
        &self,
        number: BlockNumberOrTag,
        index: Index,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>>;
}

// Serde's struct deserializer accepts both positional arrays and named objects. Unlike
// jsonrpsee's generated parsing, it checks the entire sequence length (including extra nulls).
// Defaults allow omitted trailing optional parameters; deny_unknown_fields makes maps strict.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BalanceParams {
    address: Address,
    #[serde(default, rename = "blockNumber", alias = "block_number")]
    block_number: Option<BlockId>,
    #[serde(default)]
    native: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountInfoParams {
    address: Address,
    block: BlockId,
}

/// Implementation of the `eth_` namespace override
#[derive(Debug, Clone)]
pub struct EthApiExt<Eth> {
    eth_api: Eth,
    keyring: Arc<PurposeKeyring>,
}

impl<Eth> EthApiExt<Eth> {
    /// Create a new `EthApiExt` module.
    pub const fn new(eth_api: Eth, keyring: Arc<PurposeKeyring>) -> Self {
        Self { eth_api, keyring }
    }

    /// The tx-io secret key active at the canonical tip. Signed reads always decrypt
    /// with the tip epoch — wallets encrypt to the currently advertised public key,
    /// and freshness validation already pins requests to the tip window.
    //
    // TODO(purpose-key rotation, spec §8): once activation enforcement lands, retry
    // AEAD failures once with the previous epoch's key within the freshness window
    // to smooth the boundary. Dead code until rotations can activate.
    fn tx_io_sk(&self) -> Result<TxDecapsulationKey, EthApiError> {
        let (_, keys) = self
            .keyring
            .current()
            .map_err(|e| EthApiError::Other(Box::new(keyring_unavailable_error(e))))?;
        Ok(keys.tx_io.secret_key().clone())
    }

    /// Build transaction metadata for encryption/decryption.
    /// Returns an error if required fields are missing.
    fn build_metadata(
        request: &SeismicTransactionRequest,
        sender: Address,
    ) -> Result<TxSeismicMetadata, EthApiError> {
        request.metadata(sender).map_err(|e| {
            EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
                -32602,
                format!("Failed to build seismic metadata: {e}"),
                None::<String>,
            )))
        })
    }

    /// Builds strict wire handlers for the two balance endpoints.
    ///
    /// Install these with `replace_configured` **after** the generated `into_rpc()` module.
    /// jsonrpsee's generated server handlers ignore extra positional and unknown named
    /// parameters, so validation inside the typed trait methods alone is not sufficient.
    pub fn into_balance_rpc(self) -> Result<RpcModule<Self>, RegisterMethodError>
    where
        Eth: EthApiTypes,
        Self: EthApiOverrideServer<RpcBlock<Eth::NetworkTypes>>,
    {
        let mut module = RpcModule::new(self);
        module.register_async_method("eth_getBalance", |params, api, _| async move {
            let BalanceParams { address, block_number, native } = params.parse()?;
            api.get_balance(address, block_number, native).await
        })?;
        module.register_async_method("eth_getAccountInfo", |params, api, _| async move {
            let AccountInfoParams { address, block } = params.parse()?;
            api.get_account_info(address, block).await
        })?;
        Ok(module)
    }

    /// Re-encrypts the output bytes of a reverted call for a signed-read caller.
    ///
    /// A contract's revert data can embed arbitrary values from private state (e.g. a custom
    /// error like `revert InsufficientBalance(actualBalance)`), just like a successful return
    /// value can. For signed reads, `err` is re-wrapped with the revert output bytes encrypted
    /// under the caller's key (mirroring the encryption already applied to successful output),
    /// so a revert can't be used to exfiltrate private state in cleartext.
    ///
    /// Uses the key captured when decrypting the request: activation or a reorg
    /// during execution must not change the response's encryption key.
    /// Non-revert errors, and reverts with empty output, are returned unchanged.
    fn reencrypt_revert_output<E>(
        err: E,
        seismic_tx_request: &SeismicTransactionRequest,
        tx_io_sk: &TxDecapsulationKey,
    ) -> Result<E, EthApiError>
    where
        E: AsEthApiError + FromEthApiError,
    {
        let Some(EthApiError::InvalidTransaction(RpcInvalidTransactionError::Revert(revert))) =
            err.as_err()
        else {
            return Ok(err);
        };
        let output = revert.output();
        if output.is_empty() {
            return Ok(err);
        }

        let sender = parse_request_sender(seismic_tx_request)?;
        let metadata = Self::build_metadata(seismic_tx_request, sender)?;
        let encrypted = metadata
            .encrypt_response(tx_io_sk, output)
            .map_err(|e| ext_encryption_error(e.to_string()))?;

        Ok(E::from_eth_err(EthApiError::InvalidTransaction(RpcInvalidTransactionError::Revert(
            RevertError::new(encrypted),
        ))))
    }
}

/// Applies Ethereum-compatible signature redaction to an RPC transaction unless
/// `include_pq_signatures == Some(true)`.
///
/// For `MlDsa65` transactions, replaces the carried signature bytes with an empty placeholder
/// while preserving the exact `tx.hash` and recovered `from`, so JSON-RPC serialization emits
/// only `{ r: "0x0", s: "0x0", v: "0x0", yParity: "0x0" }`. ECDSA transactions are untouched.
pub fn apply_tx_sig_compat(
    mut tx: RpcEthTransaction<SeismicTxEnvelope>,
    include_pq_signatures: Option<bool>,
) -> RpcEthTransaction<SeismicTxEnvelope> {
    if include_pq_signatures != Some(true) {
        let (envelope, signer) = tx.inner.into_parts();
        tx.inner = Recovered::new_unchecked(envelope.into_eth_compat(), signer);
    }
    tx
}

/// Applies Ethereum-compatible signature redaction to every full transaction in an RPC block
/// unless `include_pq_signatures == Some(true)`.
pub fn apply_block_sig_compat<H>(
    mut block: RpcEthBlock<RpcEthTransaction<SeismicTxEnvelope>, H>,
    include_pq_signatures: Option<bool>,
) -> RpcEthBlock<RpcEthTransaction<SeismicTxEnvelope>, H> {
    if include_pq_signatures != Some(true) {
        block.transactions = match block.transactions {
            BlockTransactions::Full(txs) => BlockTransactions::Full(
                txs.into_iter().map(|tx| apply_tx_sig_compat(tx, include_pq_signatures)).collect(),
            ),
            other => other,
        };
    }
    block
}

/// Rebuilds a simulated signed-read transaction with its original ciphertext input so the
/// response hash is recomputed from the bytes returned to the client.
fn rebuild_simulated_signed_read_tx(
    tx: Recovered<SeismicTransactionSigned>,
    ciphertext_input: Bytes,
) -> Result<Recovered<SeismicTransactionSigned>, EthApiError> {
    let (signed_tx, signer) = tx.into_parts();
    let (mut typed_tx, signature) = signed_tx.split();
    match &mut typed_tx {
        SeismicTypedTransaction::Legacy(tx) => tx.input = ciphertext_input,
        SeismicTypedTransaction::Eip2930(tx) => tx.input = ciphertext_input,
        SeismicTypedTransaction::Eip1559(tx) => tx.input = ciphertext_input,
        SeismicTypedTransaction::Eip4844(tx) => tx.input = ciphertext_input,
        SeismicTypedTransaction::Eip7702(tx) => tx.input = ciphertext_input,
        SeismicTypedTransaction::Seismic(tx) => tx.input = ciphertext_input,
    }

    Ok(Recovered::new_unchecked(
        SeismicTransactionSigned::new_unhashed(typed_tx, signature),
        signer,
    ))
}

/// Reconstructs raw simulated blocks so their bodies and headers commit to the ciphertext-backed
/// transactions returned to signed-read callers.
///
/// Execution results remain those produced by the plaintext transactions. For consecutive
/// simulated blocks, each reconstructed header is linked to the hash of the preceding
/// reconstructed block.
fn reconstruct_simulated_blocks<Halt>(
    seismic_sim_blocks: &[SeismicSimBlock<SeismicCallRequest>],
    raw_results: Vec<SimulatedBlockExecution<SeismicPrimitives, Halt>>,
) -> Result<Vec<SimulatedBlockExecution<SeismicPrimitives, Halt>>, EthApiError> {
    if seismic_sim_blocks.len() != raw_results.len() {
        return Err(EthApiError::InternalEthError)
    }

    let mut reconstructed = Vec::with_capacity(raw_results.len());
    let mut parent_hash = None;

    for (sim_block, execution) in seismic_sim_blocks.iter().zip(raw_results) {
        if sim_block.calls.len() != execution.block.body().transactions.len() {
            return Err(EthApiError::InternalEthError)
        }

        let mut response_transactions = Vec::with_capacity(sim_block.calls.len());
        for (call, executed_tx) in
            sim_block.calls.iter().zip(execution.block.clone_transactions_recovered())
        {
            let response_tx = match resolve_seismic_call(call.clone())? {
                SeismicCall::Transparent(_) => executed_tx,
                SeismicCall::SignedRead { request, .. } => {
                    let ciphertext_input = request.inner.input.input.clone().ok_or_else(|| {
                        EthApiError::InvalidParams(
                            "signed-read simulate transaction missing input".to_string(),
                        )
                    })?;
                    rebuild_simulated_signed_read_tx(executed_tx, ciphertext_input)?
                }
            };
            response_transactions.push(response_tx);
        }

        let (mut response_block, senders) = execution.block.split();
        response_block.body.transactions =
            response_transactions.into_iter().map(|tx| tx.into_parts().0).collect();
        if let Some(parent_hash) = parent_hash {
            response_block.header.parent_hash = parent_hash;
        }
        response_block.header.transactions_root =
            calculate_transaction_root(&response_block.body.transactions);

        let response_block = RecoveredBlock::new_unhashed(response_block, senders);
        parent_hash = Some(response_block.hash());
        reconstructed
            .push(SimulatedBlockExecution { block: response_block, results: execution.results });
    }

    Ok(reconstructed)
}

#[async_trait]
impl<Eth> EthApiOverrideServer<RpcBlock<Eth::NetworkTypes>> for EthApiExt<Eth>
where
    Eth: FullEthApi<Primitives = SeismicPrimitives> + Send + Sync + 'static,
    Eth::Error: Send + Sync + 'static,
    jsonrpsee_types::error::ErrorObject<'static>: From<Eth::Error>,
    Eth::NetworkTypes: RpcTypes<TransactionResponse = RpcEthTransaction<SeismicTxEnvelope>>,
    <Eth::NetworkTypes as RpcTypes>::TransactionRequest: From<TransactionRequest>
        + From<SeismicTransactionRequest>
        + From<(SeismicTransactionRequest, u64)>
        + AsRef<TransactionRequest>
        + Send
        + Sync
        + 'static,
{
    /// Handler for: `eth_signTypedData_v4`
    ///
    /// TODO: determine if this should be removed, seems the same as eth functionality
    async fn sign_typed_data_v4(&self, from: Address, data: TypedData) -> RpcResult<String> {
        debug!(target: "reth-seismic-rpc::eth", "Serving seismic eth_signTypedData_v4 extension");
        let signature = EthTransactions::sign_typed_data(&self.eth_api, &data, from)
            .map_err(|err| err.into())?;
        let signature = alloy_primitives::hex::encode(signature);
        Ok(format!("0x{signature}"))
    }

    /// Handler for: `eth_simulateV1`
    async fn simulate_v1(
        &self,
        payload: SeismicSimulatePayload<SeismicCallRequest>,
        block_number: Option<BlockId>,
    ) -> RpcResult<Vec<SimulatedBlock<RpcBlock<Eth::NetworkTypes>>>> {
        debug!(target: "reth-seismic-rpc::eth", "Serving seismic eth_simulateV1 extension");

        let trace_transfers = payload.trace_transfers;
        let validation = payload.validation;
        let return_full_transactions = payload.return_full_transactions;
        let tx_io_sk = self.tx_io_sk()?;
        let seismic_sim_blocks: Vec<SeismicSimBlock<SeismicCallRequest>> =
            payload.block_state_calls.clone();

        // Recover EthSimBlocks from the SeismicSimulatePayload<SeismicCallRequest>
        let mut eth_simulated_blocks: Vec<
            EthSimBlock<<Eth::NetworkTypes as RpcTypes>::TransactionRequest>,
        > = Vec::with_capacity(payload.block_state_calls.len());
        for block in payload.block_state_calls {
            let SeismicSimBlock { block_overrides, state_overrides, calls } = block;
            let mut prepared_calls = Vec::with_capacity(calls.len());

            for call in calls {
                let call = resolve_seismic_call(call)?;
                let signature_gas = call.signature_gas();
                let plaintext_tx_req =
                    seismic_call_to_plaintext_tx(&call, &tx_io_sk, self.eth_api.provider())?;
                prepared_calls.push((plaintext_tx_req, signature_gas).into());
            }

            let prepared_block =
                EthSimBlock { block_overrides, state_overrides, calls: prepared_calls };

            eth_simulated_blocks.push(prepared_block);
        }

        // Execute the simulated blocks while keeping the structured block/results form so the
        // Seismic wrapper can rebuild the response transactions from ciphertext-backed inputs.
        let raw_results = EthCall::simulate_v1_raw(
            &self.eth_api,
            EthSimulatePayload {
                block_state_calls: eth_simulated_blocks,
                trace_transfers,
                validation,
                return_full_transactions,
            },
            block_number,
        )
        .await?;

        let raw_results = reconstruct_simulated_blocks(&seismic_sim_blocks, raw_results)?;

        let mut result = Vec::with_capacity(raw_results.len());

        // Convert reconstructed Seismic blocks into RPC blocks.
        for (block, execution) in seismic_sim_blocks.iter().zip(raw_results) {
            let SeismicSimBlock::<SeismicCallRequest> { calls, .. } = block;
            let mut simulated_block = reth_rpc_eth_types::simulate::build_simulated_block(
                execution.block,
                execution.results,
                return_full_transactions.into(),
                self.eth_api.tx_resp_builder(),
            )?;
            let SimulatedBlock { calls: call_results, .. } = &mut simulated_block;

            // Encrypt signed-read outputs and replace plaintext revert messages with the generic
            // form after the response block has been rebuilt with ciphertext-backed tx hashes.
            for (call_result, call) in call_results.iter_mut().zip(calls.iter()) {
                let SeismicCall::SignedRead { request, .. } = resolve_seismic_call(call.clone())?
                else {
                    continue
                };

                // `build_simulated_block` sets a non-empty `return_data` only for
                // `ExecutionResult::Revert` (halts always leave it empty), and derives
                // `error.message` by decoding that same output as a revert reason. That
                // decoded reason can embed private state (e.g. a custom error like
                // `revert InsufficientBalance(actualBalance)`), so it must not reach the
                // client in cleartext. Replace it with a generic message: the caller can
                // still recover the real reason by decrypting `return_data` below.
                let is_revert_with_reason =
                    !call_result.status && !call_result.return_data.is_empty();

                let sender = parse_request_sender(&request)?;
                let metadata = Self::build_metadata(&request, sender)?;
                let encrypted_output = metadata
                    .encrypt_response(&tx_io_sk, &call_result.return_data)
                    .map_err(|e| ext_encryption_error(e.to_string()))?;
                call_result.return_data = encrypted_output;

                if is_revert_with_reason {
                    if let Some(error) = call_result.error.as_mut() {
                        error.message = "execution reverted".to_string();
                    }
                }
            }

            result.push(simulated_block);
        }

        Ok(result)
    }

    /// Handler for: `eth_callMany`
    async fn call_many(
        &self,
        bundles: Vec<Bundle<SeismicCallRequest>>,
        state_context: Option<StateContext>,
        state_override: Option<StateOverride>,
    ) -> RpcResult<Vec<Vec<EthCallResponse>>> {
        debug!(
            target: "reth-seismic-rpc::eth",
            bundle_count = bundles.len(),
            has_state_context = state_context.is_some(),
            has_state_override = state_override.is_some(),
            "Serving seismic eth_callMany extension"
        );

        let tx_io_sk = self.tx_io_sk()?;
        // Keep originals so we can encrypt return data per-call after the inner call_many.
        let seismic_bundles = bundles.clone();

        // Convert each Bundle<SeismicCallRequest> into the upstream Bundle<TransactionRequest>:
        // unsigned requests are sanitized; signed requests have their freshness validated and
        // calldata decrypted by `seismic_call_to_plaintext_tx`.
        let mut prepared_bundles: Vec<Bundle<<Eth::NetworkTypes as RpcTypes>::TransactionRequest>> =
            Vec::with_capacity(bundles.len());
        for bundle in bundles {
            let Bundle { transactions, block_override } = bundle;
            let mut prepared = Vec::with_capacity(transactions.len());
            for call in transactions {
                let call = resolve_seismic_call(call)?;
                let signature_gas = call.signature_gas();
                let plaintext_tx_req =
                    seismic_call_to_plaintext_tx(&call, &tx_io_sk, self.eth_api.provider())?;
                prepared.push((plaintext_tx_req, signature_gas).into());
            }
            prepared_bundles.push(Bundle { transactions: prepared, block_override });
        }

        // Use the raw per-call `Result` form so a revert's structured `RevertError` (and its
        // output bytes) is still available to re-encrypt below — the public `call_many` method
        // downgrades errors to a `String` immediately, which would discard them.
        let raw_results =
            EthCall::call_many_raw(&self.eth_api, prepared_bundles, state_context, state_override)
                .await?;

        // Encrypt return data (and re-encrypt revert output) for signed-read calls so the
        // response is readable only by the signer (matches the single-call `eth_call` behavior).
        let mut result: Vec<Vec<EthCallResponse>> = Vec::with_capacity(raw_results.len());
        for (bundle, bundle_results) in
            seismic_bundles.iter().filter(|bundle| !bundle.transactions.is_empty()).zip(raw_results)
        {
            let mut encrypted_bundle_results = Vec::with_capacity(bundle_results.len());
            for (call, call_result) in bundle.transactions.iter().zip(bundle_results) {
                let call = resolve_seismic_call(call.clone())?;

                let response = match (call, call_result) {
                    (SeismicCall::Transparent(_), Ok(value)) => {
                        EthCallResponse { value: Some(value), error: None }
                    }
                    (SeismicCall::Transparent(_), Err(err)) => {
                        EthCallResponse { value: None, error: Some(err.to_string()) }
                    }
                    (SeismicCall::SignedRead { request, .. }, Ok(mut value)) => {
                        let sender = parse_request_sender(&request)?;
                        let metadata = Self::build_metadata(&request, sender)?;
                        value = metadata
                            .encrypt_response(&tx_io_sk, &value)
                            .map_err(|e| ext_encryption_error(e.to_string()))?;
                        EthCallResponse { value: Some(value), error: None }
                    }
                    (SeismicCall::SignedRead { request, .. }, Err(err)) => {
                        // `EthCallResponse.error` is a plain string with no `data` field, so the
                        // encrypted revert output is appended as hex; otherwise the ciphertext
                        // would be dropped and the signer couldn't decrypt the revert reason.
                        let err = Self::reencrypt_revert_output(err, &request, &tx_io_sk)?;
                        let err_str = match err.as_err() {
                            Some(EthApiError::InvalidTransaction(
                                RpcInvalidTransactionError::Revert(revert),
                            )) if !revert.output().is_empty() => {
                                format!("execution reverted: {}", revert.output())
                            }
                            _ => err.to_string(),
                        };
                        EthCallResponse { value: None, error: Some(err_str) }
                    }
                };
                encrypted_bundle_results.push(response);
            }
            result.push(encrypted_bundle_results);
        }

        Ok(result)
    }

    /// Handler for: `eth_call`
    async fn call(
        &self,
        request: SeismicCallRequest,
        block_number: Option<BlockId>,
        state_overrides: Option<StateOverride>,
        block_overrides: Option<Box<BlockOverrides>>,
    ) -> RpcResult<Bytes> {
        debug!(
            target: "reth-seismic-rpc::eth",
            ?block_number,
            has_state_overrides = state_overrides.is_some(),
            has_block_overrides = block_overrides.is_some(),
            "Serving seismic eth_call extension"
        );

        let tx_io_sk = self.tx_io_sk()?;
        let call = resolve_seismic_call(request)?;
        let signature_gas = call.signature_gas();
        let plaintext_tx_req =
            seismic_call_to_plaintext_tx(&call, &tx_io_sk, self.eth_api.provider())?;

        // call inner
        let result = EthCall::call(
            &self.eth_api,
            (plaintext_tx_req, signature_gas).into(),
            block_number,
            EvmOverrides::new(state_overrides, block_overrides),
        )
        .await;

        match call {
            SeismicCall::Transparent(_) => Ok(result?),
            SeismicCall::SignedRead { request, .. } => {
                // On revert, re-encrypt the output bytes before they reach the client: a contract's
                // revert data can embed private state just like a successful return value can.
                let result = match result {
                    Err(err) => Err(Self::reencrypt_revert_output(err, &request, &tx_io_sk)?),
                    Ok(result) => Ok(result),
                }?;

                let sender = parse_request_sender(&request)?;
                let metadata = Self::build_metadata(&request, sender)?;
                Ok(metadata
                    .encrypt_response(&tx_io_sk, &result)
                    .map_err(|e| ext_encryption_error(e.to_string()))?)
            }
        }
    }

    /// Handler for: `eth_sendRawTransaction`
    ///
    /// Directly calls the inner eth api without decryption
    /// We do this so that it is encrypted in the tx pool, so it is encrypted in blocks
    /// decryption during execution is handled by the [`SeismicBlockExecutor`]
    async fn send_raw_transaction(&self, tx: SeismicRawTxRequest) -> RpcResult<B256> {
        debug!(
            target: "reth-seismic-rpc::eth",
            "Serving overridden eth_sendRawTransaction extension"
        );
        let bytes = match tx {
            SeismicRawTxRequest::Bytes(bytes) => bytes,
            SeismicRawTxRequest::TypedData(typed_data) => {
                // Re-encode EIP-712 typed-data submissions as RLP so they flow through
                // the same `Decodable2718` pipeline as raw-bytes submissions. This keeps
                // decode-time checks (e.g. signed-read rejection) uniformly enforced across all
                // signed-tx ingress paths.
                //
                // TODO(samlaf): we should update our clients to submit EIP-712 transactions as RLP
                // bytes directly rather than using the redundant `SeismicRawTxRequest::TypedData`
                // wrapper, and then delete this TypedData ingress path.
                let envelope = SeismicTxEnvelope::decode_712(&typed_data)
                    .map_err(|_| EthApiError::FailedToDecodeSignedTransaction)?;
                envelope.encoded_2718().into()
            }
        };
        Ok(EthTransactions::send_raw_transaction(&self.eth_api, bytes).await?)
    }

    async fn estimate_gas(
        &self,
        request: SeismicCallRequest,
        block_number: Option<BlockId>,
        state_override: Option<StateOverride>,
    ) -> RpcResult<U256> {
        debug!(
            target: "reth-seismic-rpc::eth",
            ?block_number,
            has_state_override = state_override.is_some(),
            "serving seismic eth_estimateGas extension"
        );

        let tx_io_sk = self.tx_io_sk()?;
        // Same sanitization as eth_call: unsigned requests have `from`,
        // gas/value fields, and seismic_elements cleared to prevent caller
        // spoofing that could leak private state. Signed requests (TypedData/Bytes)
        // authenticate the sender cryptographically and must be call-only.
        let call = resolve_seismic_call(request)?;
        let signature_gas = call.signature_gas();
        let decrypted_req =
            seismic_call_to_plaintext_tx(&call, &tx_io_sk, self.eth_api.provider())?;

        // call inner
        let result = EthCall::estimate_gas_at(
            &self.eth_api,
            (decrypted_req, signature_gas).into(),
            block_number.unwrap_or_default(),
            state_override,
        )
        .await;

        match call {
            SeismicCall::Transparent(_) => Ok(result?),
            SeismicCall::SignedRead { request, .. } => {
                // On revert, re-encrypt the output bytes before they reach the client: a contract's
                // revert data can embed private state just like a successful return value can.
                let result = match result {
                    Err(err) => Err(Self::reencrypt_revert_output(err, &request, &tx_io_sk)?),
                    Ok(result) => Ok(result),
                }?;
                Ok(result)
            }
        }
    }

    async fn get_balance(
        &self,
        address: Address,
        block_number: Option<BlockId>,
        native: Option<bool>,
    ) -> RpcResult<U256> {
        debug!(target: "reth-seismic-rpc::eth", ?block_number, ?native, "Serving seismic eth_getBalance extension");

        // Return before any state resolution, including pending block construction or header
        // lookups. Address and block syntax have already been validated by deserialization.
        if native != Some(true) {
            return Ok(COMPATIBILITY_BALANCE);
        }
        Ok(EthState::balance(&self.eth_api, address, block_number).await?)
    }

    async fn get_account_info(&self, address: Address, block: BlockId) -> RpcResult<AccountInfo> {
        debug!(target: "reth-seismic-rpc::eth", ?block, "Serving seismic eth_getAccountInfo extension");
        Ok(EthState::get_account_info(&self.eth_api, address, block).await?)
    }

    async fn block_by_hash(
        &self,
        hash: B256,
        full: bool,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcBlock<Eth::NetworkTypes>>> {
        trace!(
            target: "reth-seismic-rpc::eth",
            ?hash,
            ?full,
            ?include_pq_signatures,
            "Serving seismic eth_getBlockByHash"
        );
        let block = EthBlocks::rpc_block(&self.eth_api, hash.into(), full).await?;
        Ok(block.map(|b| apply_block_sig_compat(b, include_pq_signatures)))
    }

    async fn block_by_number(
        &self,
        number: BlockNumberOrTag,
        full: bool,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcBlock<Eth::NetworkTypes>>> {
        trace!(
            target: "reth-seismic-rpc::eth",
            ?number,
            ?full,
            ?include_pq_signatures,
            "Serving seismic eth_getBlockByNumber"
        );
        let block = EthBlocks::rpc_block(&self.eth_api, number.into(), full).await?;
        Ok(block.map(|b| apply_block_sig_compat(b, include_pq_signatures)))
    }

    async fn transaction_by_hash(
        &self,
        hash: B256,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>> {
        trace!(
            target: "reth-seismic-rpc::eth",
            ?hash,
            ?include_pq_signatures,
            "Serving seismic eth_getTransactionByHash"
        );
        let tx = EthTransactions::transaction_by_hash(&self.eth_api, hash)
            .await?
            .map(|tx| tx.into_transaction(self.eth_api.tx_resp_builder()))
            .transpose()?;
        Ok(tx.map(|t| apply_tx_sig_compat(t, include_pq_signatures)))
    }

    async fn transaction_by_block_hash_and_index(
        &self,
        hash: B256,
        index: Index,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>> {
        trace!(
            target: "reth-seismic-rpc::eth",
            ?hash,
            ?index,
            ?include_pq_signatures,
            "Serving seismic eth_getTransactionByBlockHashAndIndex"
        );
        let tx = EthTransactions::transaction_by_block_and_tx_index(
            &self.eth_api,
            hash.into(),
            index.into(),
        )
        .await?;
        Ok(tx.map(|t| apply_tx_sig_compat(t, include_pq_signatures)))
    }

    async fn transaction_by_block_number_and_index(
        &self,
        number: BlockNumberOrTag,
        index: Index,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>> {
        trace!(
            target: "reth-seismic-rpc::eth",
            ?number,
            ?index,
            ?include_pq_signatures,
            "Serving seismic eth_getTransactionByBlockNumberAndIndex"
        );
        let tx = EthTransactions::transaction_by_block_and_tx_index(
            &self.eth_api,
            number.into(),
            index.into(),
        )
        .await?;
        Ok(tx.map(|t| apply_tx_sig_compat(t, include_pq_signatures)))
    }
}

/// Creates an [`EthApiError`] that says that seismic decryption failed
pub fn ext_decryption_error(e_str: String) -> EthApiError {
    EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
        -32000, // TODO: pick a better error code?
        "Error Decrypting in Seismic EthApiExt",
        Some(e_str),
    )))
}

/// Error for a keyring that cannot serve the current epoch's keys (a rotation
/// activated before this node's custodian fetch completed).
pub fn keyring_unavailable_error(
    e: reth_seismic_keys::MissingEpochKeys,
) -> jsonrpsee_types::ErrorObjectOwned {
    jsonrpsee_types::ErrorObject::owned(
        -32000,
        "Purpose keys unavailable for the current epoch",
        Some(e.to_string()),
    )
}

/// Error for a failed encryption/decryption inside the Seismic `eth_` overrides.
pub fn ext_encryption_error(e_str: String) -> EthApiError {
    EthApiError::Other(Box::new(jsonrpsee_types::ErrorObject::owned(
        -32000, // TODO: pick a better error code?
        "Error Encrypting in Seismic EthApiExt",
        Some(e_str),
    )))
}

#[cfg(test)]
mod balance_tests {
    use super::*;
    use jsonrpsee::types::Params;

    const ADDRESS: &str = "0x0000000000000000000000000000000000000001";

    #[test]
    fn balance_params_accept_positional_and_named_forms() -> RpcResult<()> {
        for raw in [
            format!(r#"["{ADDRESS}"]"#),
            format!(r#"["{ADDRESS}",null]"#),
            format!(r#"["{ADDRESS}",null,null]"#),
            format!(r#"{{"address":"{ADDRESS}"}}"#),
            format!(r#"{{"address":"{ADDRESS}","blockNumber":null,"native":null}}"#),
        ] {
            let parsed: BalanceParams = Params::new(Some(&raw)).parse()?;
            assert_eq!(parsed.address, Address::with_last_byte(1));
            assert_eq!(parsed.block_number, None);
            assert_eq!(parsed.native, None);
        }
        for native in [false, true] {
            for raw in [
                format!(r#"["{ADDRESS}","latest",{native}]"#),
                format!(r#"{{"address":"{ADDRESS}","blockNumber":"latest","native":{native}}}"#),
                format!(r#"{{"address":"{ADDRESS}","block_number":"latest","native":{native}}}"#),
            ] {
                let parsed: BalanceParams = Params::new(Some(&raw)).parse()?;
                assert_eq!(parsed.block_number, Some(BlockId::latest()));
                assert_eq!(parsed.native, Some(native));
            }
        }
        Ok(())
    }

    #[test]
    fn balance_params_reject_unknown_fields_types_and_all_extra_elements() {
        for raw in [
            "[]".to_string(),
            "null".to_string(),
            "{}".to_string(),
            r#"["0x1234","latest"]"#.to_string(),
            r#"[null,"latest"]"#.to_string(),
            format!(r#"["{ADDRESS}","not-a-block"]"#),
            format!(r#"["{ADDRESS}",true]"#),
            format!(r#"["{ADDRESS}","latest",0]"#),
            format!(r#"["{ADDRESS}","latest","true"]"#),
            format!(r#"["{ADDRESS}","latest",{{"native":true}}]"#),
            format!(r#"["{ADDRESS}","latest",false,null]"#),
            format!(r#"["{ADDRESS}","latest",null,null,true]"#),
            format!(r#"["{ADDRESS}","latest",true,false]"#),
            format!(r#"{{"address":"{ADDRESS}","includeGasToken":true}}"#),
            format!(r#"{{"address":"{ADDRESS}","include_gas_token":false}}"#),
            format!(r#"{{"address":"{ADDRESS}","unknown":null}}"#),
            format!(r#"{{"address":"{ADDRESS}","native":0}}"#),
            format!(r#"{{"address":"{ADDRESS}","native":false,"native":true}}"#),
            format!(r#"{{"address":"{ADDRESS}","blockNumber":"latest","block_number":"pending"}}"#),
        ] {
            let parsed = Params::new(Some(&raw)).parse::<BalanceParams>();
            assert_eq!(parsed.err().map(|err| err.code()), Some(-32602), "{raw}");
        }
    }

    #[test]
    fn account_info_params_require_exactly_address_and_block() -> RpcResult<()> {
        for raw in [
            format!(r#"["{ADDRESS}","latest"]"#),
            format!(r#"{{"address":"{ADDRESS}","block":"latest"}}"#),
        ] {
            let parsed: AccountInfoParams = Params::new(Some(&raw)).parse()?;
            assert_eq!(parsed.address, Address::with_last_byte(1));
            assert_eq!(parsed.block, BlockId::latest());
        }
        for raw in [
            format!(r#"["{ADDRESS}"]"#),
            format!(r#"["{ADDRESS}",null]"#),
            format!(r#"["{ADDRESS}","latest",null]"#),
            format!(r#"["{ADDRESS}","latest",null,true]"#),
            format!(r#"["{ADDRESS}","latest",false]"#),
            format!(r#"["{ADDRESS}","latest",true]"#),
            format!(r#"{{"address":"{ADDRESS}","block":"latest","native":true}}"#),
            format!(r#"{{"address":"{ADDRESS}","block":"latest","includeGasToken":null}}"#),
            format!(r#"{{"address":"{ADDRESS}","block":"latest","include_gas_token":true}}"#),
            format!(r#"{{"address":"{ADDRESS}","block":"latest","unknown":false}}"#),
        ] {
            let parsed = Params::new(Some(&raw)).parse::<AccountInfoParams>();
            assert_eq!(parsed.err().map(|err| err.code()), Some(-32602), "{raw}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code

    use super::*;
    use alloy_seismic_evm::PurposeKeys;
    use reth_seismic_keys::{CanonicalRotationView, RotationEntry, RotationSchedule};
    use seismic_crypto::pq::{Kem, TxIoKeypair, TxKem};

    fn test_keys(seed: u8) -> PurposeKeys {
        PurposeKeys {
            tx_io: TxIoKeypair::from_seed(&[seed; 64]),
            rng_ikm: seismic_crypto::RngIkm::from_bytes([seed; 64]),
        }
    }

    #[test]
    fn revert_response_keeps_request_key_across_activation_and_reorg() {
        use seismic_alloy_consensus::{TxSeismic, TxSeismicElements};

        let keyring = Arc::new(PurposeKeyring::single_epoch(test_keys(1)));
        keyring.insert_epoch(1, test_keys(2)).unwrap();
        let api = EthApiExt::new((), keyring.clone());
        let before_activation = CanonicalRotationView {
            head_hash: B256::repeat_byte(1),
            head_number: 99,
            schedule: RotationSchedule::from_entries([RotationEntry {
                epoch: 1,
                activation_block: 100,
                announced_at_block: 10,
            }])
            .unwrap(),
        };
        let after_activation = CanonicalRotationView {
            head_hash: B256::repeat_byte(2),
            head_number: 100,
            schedule: before_activation.schedule.clone(),
        };
        let plaintext = Bytes::from_static(b"private revert data");

        // Forward activation and a reorg back to the outgoing epoch must both
        // preserve the key captured before awaiting the inner RPC execution.
        for (start, end) in [
            (before_activation.clone(), after_activation.clone()),
            (after_activation, before_activation),
        ] {
            keyring.replace_canonical_view(start);
            let request_key = api.tx_io_sk().unwrap();
            let request_pk = keyring.current().unwrap().1.tx_io.public_key().to_vec();
            let (encapsulated_key, shared_secret) =
                TxSeismicElements::encapsulate(&request_pk).unwrap();
            let elements = TxSeismicElements {
                encapsulated_key,
                signed_read: true,
                expires_at_block: 200,
                ..Default::default()
            };
            let request: SeismicTransactionRequest =
                TxSeismic { seismic_elements: elements.clone(), ..Default::default() }.into();
            let request = request.from(Address::ZERO);
            let metadata = request.metadata(Address::ZERO).unwrap();
            let ciphertext =
                elements.client_encrypt(&plaintext, &shared_secret, &metadata).unwrap();
            assert_eq!(
                metadata.decrypt_request(&request_key, &ciphertext).unwrap(),
                plaintext.as_ref()
            );

            keyring.replace_canonical_view(end);
            let current_key = api.tx_io_sk().unwrap();
            assert_ne!(request_pk, keyring.current().unwrap().1.tx_io.public_key());
            let error = EthApiError::InvalidTransaction(RpcInvalidTransactionError::Revert(
                RevertError::new(plaintext.clone()),
            ));
            let encrypted =
                EthApiExt::<()>::reencrypt_revert_output(error, &request, &request_key).unwrap();
            let output = match encrypted {
                EthApiError::InvalidTransaction(RpcInvalidTransactionError::Revert(revert)) => {
                    revert.output().clone()
                }
                _ => panic!("expected a revert error"),
            };
            assert_eq!(
                elements.client_decrypt(&output, &shared_secret, &metadata).unwrap(),
                plaintext
            );
            // The secret the current key derives from the same ciphertext does not open it.
            let current_secret =
                TxKem::decapsulate(&current_key, &elements.encapsulated_key).unwrap();
            assert!(elements.client_decrypt(&output, &current_secret, &metadata).is_err());
        }
    }

    /// Pre-rotation networks (all of them today): epoch 0, no pending rotation.
    #[test]
    fn epoch_info_before_any_rotation() {
        let keyring = PurposeKeyring::single_epoch(test_keys(1));
        let info = key_epoch_info(&keyring).unwrap();
        assert_eq!(info.current_epoch, 0);
        assert_eq!(info.activation_block, 0);
        assert_eq!(info.tee_public_key.as_ref(), test_keys(1).tx_io.public_key());
        assert_eq!(info.pending_rotation, None);
    }

    /// With a rotation announced, the pending section carries the activation block
    /// and — once the watcher has fetched the epoch — the next public key, so
    /// wallets can switch exactly at activation.
    #[test]
    fn epoch_info_reports_a_pending_rotation() {
        let keyring = PurposeKeyring::single_epoch(test_keys(1));
        let schedule = RotationSchedule::from_entries([RotationEntry {
            epoch: 1,
            activation_block: 100,
            announced_at_block: 10,
        }])
        .unwrap();
        keyring.replace_canonical_view(CanonicalRotationView {
            head_hash: B256::repeat_byte(1),
            head_number: 10,
            schedule: schedule.clone(),
        });

        // Announced but not yet fetched: pending key unknown.
        let info = key_epoch_info(&keyring).unwrap();
        let pending = info.pending_rotation.unwrap();
        assert_eq!((pending.epoch, pending.activation_block), (1, 100));
        assert_eq!(pending.tee_public_key, None);

        // Fetched: pending key advertised ahead of activation.
        keyring.insert_epoch(1, test_keys(2)).unwrap();
        let info = key_epoch_info(&keyring).unwrap();
        assert_eq!(info.current_epoch, 0);
        let pending = info.pending_rotation.unwrap();
        assert_eq!(
            pending.tee_public_key,
            Some(Bytes::copy_from_slice(test_keys(2).tx_io.public_key()))
        );

        // Past activation the rotation is current, not pending.
        keyring.replace_canonical_view(CanonicalRotationView {
            head_hash: B256::repeat_byte(2),
            head_number: 100,
            schedule,
        });
        let info = key_epoch_info(&keyring).unwrap();
        assert_eq!(info.current_epoch, 1);
        assert_eq!(info.activation_block, 100);
        assert_eq!(info.tee_public_key.as_ref(), test_keys(2).tx_io.public_key());
        assert_eq!(info.pending_rotation, None);

        // A lower replacement head removes the orphaned rotation, not its keys.
        keyring.replace_canonical_view(CanonicalRotationView {
            head_hash: B256::repeat_byte(3),
            head_number: 9,
            schedule: RotationSchedule::new(),
        });
        let info = key_epoch_info(&keyring).unwrap();
        assert_eq!(info.current_epoch, 0);
        assert_eq!(info.activation_block, 0);
        assert_eq!(info.pending_rotation, None);
        assert_eq!(info.tee_public_key.as_ref(), test_keys(1).tx_io.public_key());
        assert!(keyring.keys_for_epoch(1).is_some());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod eth_compat_signature_rpc_tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_primitives::{hex, Signature, TxKind};
    use alloy_rpc_types_eth::Header as RpcHeader;
    use reth_seismic_test_utils::{get_signing_address, get_signing_private_key};
    use seismic_alloy_consensus::{SeismicSignature, ML_DSA_65_SCHEME_NAME};

    fn make_pq_rpc_tx() -> (RpcEthTransaction<SeismicTxEnvelope>, B256, Address, Bytes, Bytes) {
        let sk = get_signing_private_key();
        let sender = get_signing_address();
        let tx = TxEip1559 {
            chain_id: 5124,
            nonce: 7,
            gas_limit: 120_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(Address::repeat_byte(0x42)),
            value: U256::from(1234u64),
            ..Default::default()
        };
        let sighash = <TxEip1559 as SignableTransaction<SeismicSignature>>::signature_hash(&tx);
        let sig = SeismicSignature::ml_dsa65_sign(&sk, &sighash);
        let pq = sig.as_ml_dsa65().unwrap().clone();
        let signed = SignableTransaction::<SeismicSignature>::into_signed(tx, sig);
        let expected_hash = *signed.hash();
        let envelope = SeismicTxEnvelope::Eip1559(signed);
        let rpc_tx = RpcEthTransaction {
            inner: Recovered::new_unchecked(envelope, sender),
            block_hash: Some(B256::repeat_byte(0xaa)),
            block_number: Some(10),
            transaction_index: Some(0),
            effective_gas_price: Some(1_000_000_000),
        };
        (rpc_tx, expected_hash, sender, pq.public_key().clone(), pq.signature().clone())
    }

    fn make_ecdsa_rpc_tx() -> (RpcEthTransaction<SeismicTxEnvelope>, B256, Address, Signature) {
        let sender = Address::repeat_byte(0x11);
        let tx = TxEip1559 {
            chain_id: 5124,
            nonce: 3,
            gas_limit: 21_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(Address::repeat_byte(0x42)),
            value: U256::from(99u64),
            ..Default::default()
        };
        let sig = Signature::new(U256::from(0x1234u64), U256::from(0x5678u64), true);
        let signed = SignableTransaction::<Signature>::into_signed(tx, sig);
        let expected_hash = *signed.hash();
        let envelope = SeismicTxEnvelope::from(signed);
        let rpc_tx = RpcEthTransaction {
            inner: Recovered::new_unchecked(envelope, sender),
            block_hash: Some(B256::repeat_byte(0xaa)),
            block_number: Some(10),
            transaction_index: Some(1),
            effective_gas_price: Some(1_000_000_000),
        };
        (rpc_tx, expected_hash, sender, sig)
    }

    fn assert_pq_redacted_json(
        val: &serde_json::Value,
        expected_hash: B256,
        expected_from: Address,
    ) {
        assert_eq!(val["hash"], serde_json::json!(expected_hash));
        assert_eq!(val["from"], serde_json::json!(expected_from));
        assert_eq!(val["r"], "0x0");
        assert_eq!(val["s"], "0x0");
        assert_eq!(val["v"], "0x0");
        assert_eq!(val["yParity"], "0x0");
        assert!(val.get("signatureScheme").is_none(), "default JSON must omit signatureScheme");
        assert!(val.get("publicKey").is_none(), "default JSON must omit publicKey");
        assert!(val.get("signature").is_none(), "default JSON must omit signature");
    }

    fn assert_pq_full_json(
        val: &serde_json::Value,
        expected_hash: B256,
        expected_from: Address,
        expected_pk: &Bytes,
        expected_sig: &Bytes,
    ) {
        assert_eq!(val["hash"], serde_json::json!(expected_hash));
        assert_eq!(val["from"], serde_json::json!(expected_from));
        assert_eq!(val["r"], "0x0");
        assert_eq!(val["s"], "0x0");
        assert_eq!(val["v"], "0x0");
        assert_eq!(val["yParity"], "0x0");
        assert_eq!(val["signatureScheme"], ML_DSA_65_SCHEME_NAME);
        assert_eq!(val["publicKey"], format!("0x{}", hex::encode(expected_pk)));
        assert_eq!(val["signature"], format!("0x{}", hex::encode(expected_sig)));
    }

    fn assert_ecdsa_json(
        val: &serde_json::Value,
        expected_hash: B256,
        expected_from: Address,
        expected_sig: Signature,
    ) {
        assert_eq!(val["hash"], serde_json::json!(expected_hash));
        assert_eq!(val["from"], serde_json::json!(expected_from));
        assert_eq!(val["r"], format!("{:#x}", expected_sig.r()));
        assert_eq!(val["s"], format!("{:#x}", expected_sig.s()));
        assert_eq!(val["v"], "0x1");
        assert_eq!(val["yParity"], "0x1");
        assert!(val.get("signatureScheme").is_none());
        assert!(val.get("publicKey").is_none());
        assert!(val.get("signature").is_none());
    }

    #[test]
    fn tx_sig_compat_default_redacts_pq_and_opt_in_includes_full_pq() {
        let (pq_tx, pq_hash, pq_from, pq_pk, pq_sig) = make_pq_rpc_tx();
        let (ecdsa_tx, ecdsa_hash, ecdsa_from, ecdsa_sig) = make_ecdsa_rpc_tx();

        for mode in [None, Some(false)] {
            let redacted = apply_tx_sig_compat(pq_tx.clone(), mode);
            let json = serde_json::to_value(&redacted).unwrap();
            assert_pq_redacted_json(&json, pq_hash, pq_from);

            let ecdsa_out = apply_tx_sig_compat(ecdsa_tx.clone(), mode);
            let ecdsa_json = serde_json::to_value(&ecdsa_out).unwrap();
            assert_ecdsa_json(&ecdsa_json, ecdsa_hash, ecdsa_from, ecdsa_sig);
        }

        let full_pq = apply_tx_sig_compat(pq_tx, Some(true));
        let full_pq_json = serde_json::to_value(&full_pq).unwrap();
        assert_pq_full_json(&full_pq_json, pq_hash, pq_from, &pq_pk, &pq_sig);

        let full_ecdsa = apply_tx_sig_compat(ecdsa_tx, Some(true));
        let full_ecdsa_json = serde_json::to_value(&full_ecdsa).unwrap();
        assert_ecdsa_json(&full_ecdsa_json, ecdsa_hash, ecdsa_from, ecdsa_sig);
    }

    #[test]
    fn block_sig_compat_transforms_full_blocks_and_preserves_hash_only_blocks() {
        let (pq_tx, pq_hash, pq_from, pq_pk, pq_sig) = make_pq_rpc_tx();
        let (ecdsa_tx, ecdsa_hash, ecdsa_from, ecdsa_sig) = make_ecdsa_rpc_tx();

        let full_block: RpcEthBlock<
            RpcEthTransaction<SeismicTxEnvelope>,
            RpcHeader<alloy_consensus::Header>,
        > = RpcEthBlock {
            header: RpcHeader::default(),
            uncles: vec![],
            transactions: BlockTransactions::Full(vec![pq_tx, ecdsa_tx]),
            withdrawals: None,
        };

        for mode in [None, Some(false)] {
            let out = apply_block_sig_compat(full_block.clone(), mode);
            let json = serde_json::to_value(&out).unwrap();
            assert_pq_redacted_json(&json["transactions"][0], pq_hash, pq_from);
            assert_ecdsa_json(&json["transactions"][1], ecdsa_hash, ecdsa_from, ecdsa_sig);
        }

        let out_full = apply_block_sig_compat(full_block, Some(true));
        let json_full = serde_json::to_value(&out_full).unwrap();
        assert_pq_full_json(&json_full["transactions"][0], pq_hash, pq_from, &pq_pk, &pq_sig);
        assert_ecdsa_json(&json_full["transactions"][1], ecdsa_hash, ecdsa_from, ecdsa_sig);

        let hashes_block: RpcEthBlock<
            RpcEthTransaction<SeismicTxEnvelope>,
            RpcHeader<alloy_consensus::Header>,
        > = RpcEthBlock {
            header: RpcHeader::default(),
            uncles: vec![],
            transactions: BlockTransactions::Hashes(vec![pq_hash, ecdsa_hash]),
            withdrawals: None,
        };
        for mode in [None, Some(false), Some(true)] {
            let out = apply_block_sig_compat(hashes_block.clone(), mode);
            assert_eq!(out.transactions, BlockTransactions::Hashes(vec![pq_hash, ecdsa_hash]));
        }
    }
}
