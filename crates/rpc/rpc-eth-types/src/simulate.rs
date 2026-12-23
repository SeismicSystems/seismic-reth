//! Utilities for serving `eth_simulateV1`

use crate::{
    error::{
        api::{FromEthApiError, FromEvmHalt},
        ToRpcError,
    },
    EthApiError, RevertError,
};
use alloy_consensus::{BlockHeader, Transaction as _};
use alloy_eips::eip2718::WithEncoded;
use alloy_network::TransactionBuilder;
use alloy_primitives::{Sealable, B256};
use alloy_rpc_types_eth::{
    simulate::{SimCallResult, SimulateError, SimulatedBlock},
    Block, BlockTransactions, BlockTransactionsKind, TransactionInfo,
};
use jsonrpsee_types::ErrorObject;
use reth_evm::{
    execute::{BlockBuilder, BlockBuilderOutcome, BlockExecutor, ExecutorTx, WithTxEnv},
    Evm, ToTxEnv, TransactionEnv,
};
use reth_primitives_traits::{
    BlockBody as _, BlockTy, NodePrimitives, Recovered, RecoveredBlock, SignedTransaction,
};
use reth_rpc_convert::{RpcBlock, RpcConvert, RpcTxReq};
use reth_rpc_server_types::result::rpc_err;
use reth_storage_api::noop::NoopProvider;
use revm::{
    context_interface::result::ExecutionResult,
    primitives::{Address, Bytes, TxKind},
    Database,
};

/// Errors which may occur during `eth_simulateV1` execution.
#[derive(Debug, thiserror::Error)]
pub enum EthSimulateError {
    /// Total gas limit of transactions for the block exceeds the block gas limit.
    #[error("Block gas limit exceeded by the block's transactions")]
    BlockGasLimitExceeded,
    /// Max gas limit for entire operation exceeded.
    #[error("Client adjustable limit reached")]
    GasLimitReached,
}

impl EthSimulateError {
    const fn error_code(&self) -> i32 {
        match self {
            Self::BlockGasLimitExceeded => -38015,
            Self::GasLimitReached => -38026,
        }
    }
}

impl ToRpcError for EthSimulateError {
    fn to_rpc_error(&self) -> ErrorObject<'static> {
        rpc_err(self.error_code(), self.to_string(), None)
    }
}

/// Raw execution output for a single simulated block before it is converted into an RPC response.
///
/// Exposing this lets callers rebuild the response transactions from different bytes than were
/// actually executed (see [`build_simulated_block_with_transactions`]) — e.g. to restore
/// ciphertext input for a confidential-execution wrapper.
#[derive(Debug)]
pub struct SimulatedBlockExecution<P: NodePrimitives, Halt> {
    /// Executed block with the transactions that were actually run.
    pub block: RecoveredBlock<BlockTy<P>>,
    /// Per-transaction execution results in block order.
    pub results: Vec<ExecutionResult<Halt>>,
}

/// Converts all [`TransactionRequest`]s into [`Recovered`] transactions and applies them to the
/// given [`BlockExecutor`].
///
/// Returns all executed transactions and the result of the execution.
///
/// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
#[expect(clippy::type_complexity)]
pub fn execute_transactions<S, T>(
    mut builder: S,
    calls: Vec<RpcTxReq<T::Network>>,
    default_gas_limit: u64,
    chain_id: u64,
    tx_resp_builder: &T,
) -> Result<
    (
        BlockBuilderOutcome<S::Primitives>,
        Vec<ExecutionResult<<<S::Executor as BlockExecutor>::Evm as Evm>::HaltReason>>,
    ),
    EthApiError,
>
where
    S: BlockBuilder<
        Executor: BlockExecutor<
            Evm: Evm<Tx: TransactionEnv, DB: Database<Error: Into<EthApiError>>>,
        >,
    >,
    T: RpcConvert<Primitives = S::Primitives>,
{
    builder.apply_pre_execution_changes()?;

    let mut results = Vec::with_capacity(calls.len());
    for call in calls {
        // The input a signed request is metered on, when it is not the input it executes.
        let wire_input = tx_resp_builder.sim_wire_input(&call);
        // Resolve transaction, populate missing fields and enforce calls
        // correctness.
        let tx = resolve_transaction(
            call,
            default_gas_limit,
            builder.evm().block().basefee,
            chain_id,
            builder.evm_mut().db_mut(),
            tx_resp_builder,
        )?;
        // Create transaction with an empty envelope.
        // The effect for a layer-2 execution client is that it does not charge L1 cost.
        let tx = WithEncoded::new(Default::default(), tx);
        let mut tx_env = ExecutorTx::<S::Executor>::as_executable(&tx).to_tx_env();
        if let Some(wire_input) = wire_input {
            tx_env.set_wire_input(wire_input);
        }

        builder.execute_transaction_with_result_closure(WithTxEnv { tx_env, tx }, |result| {
            results.push(result.clone())
        })?;
    }

    // Pass noop provider to skip state root calculations.
    let result = builder.finish(NoopProvider::default())?;

    Ok((result, results))
}

/// Goes over the list of [`TransactionRequest`]s and populates missing fields trying to resolve
/// them into primitive transactions.
///
/// This will set the defaults as defined in <https://github.com/ethereum/execution-apis/blob/e56d3208789259d0b09fa68e9d8594aa4d73c725/docs/ethsimulatev1-notes.md#default-values-for-transactions>
///
/// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
pub fn resolve_transaction<DB: Database, Tx, T>(
    mut tx: RpcTxReq<T::Network>,
    default_gas_limit: u64,
    block_base_fee_per_gas: u64,
    chain_id: u64,
    db: &mut DB,
    tx_resp_builder: &T,
) -> Result<Recovered<Tx>, EthApiError>
where
    DB::Error: Into<EthApiError>,
    T: RpcConvert<Primitives: NodePrimitives<SignedTx = Tx>>,
{
    // If we're missing any fields we try to fill nonce, gas and
    // gas price.
    let tx_type = tx.as_ref().output_tx_type();

    let from = if let Some(from) = tx.as_ref().from() {
        from
    } else {
        tx.as_mut().set_from(Address::ZERO);
        Address::ZERO
    };

    if tx.as_ref().nonce().is_none() {
        tx.as_mut().set_nonce(
            db.basic(from).map_err(Into::into)?.map(|acc| acc.nonce).unwrap_or_default(),
        );
    }

    if tx.as_ref().gas_limit().is_none() {
        tx.as_mut().set_gas_limit(default_gas_limit);
    }

    if tx.as_ref().chain_id().is_none() {
        tx.as_mut().set_chain_id(chain_id);
    }

    if tx.as_ref().kind().is_none() {
        tx.as_mut().set_kind(TxKind::Create);
    }

    // if we can't build the _entire_ transaction yet, we need to check the fee values
    if tx.as_ref().output_tx_type_checked().is_none() {
        if tx_type.is_legacy() || tx_type.is_eip2930() {
            if tx.as_ref().gas_price().is_none() {
                tx.as_mut().set_gas_price(block_base_fee_per_gas as u128);
            }
        } else {
            // set dynamic 1559 fees
            if tx.as_ref().max_fee_per_gas().is_none() {
                let mut max_fee_per_gas = block_base_fee_per_gas as u128;
                if let Some(prio_fee) = tx.as_ref().max_priority_fee_per_gas() {
                    // if a prio fee is provided we need to select the max fee accordingly
                    // because the base fee must be higher than the prio fee.
                    max_fee_per_gas = prio_fee.max(max_fee_per_gas);
                }
                tx.as_mut().set_max_fee_per_gas(max_fee_per_gas);
            }
            if tx.as_ref().max_priority_fee_per_gas().is_none() {
                tx.as_mut().set_max_priority_fee_per_gas(0);
            }
        }
    }

    let tx = tx_resp_builder
        .build_simulate_v1_transaction(tx)
        .map_err(|e| EthApiError::other(e.into()))?;

    Ok(Recovered::new_unchecked(tx, from))
}

/// Handles outputs of the calls execution and builds a [`SimulatedBlock`].
pub fn build_simulated_block<T, Halt: Clone>(
    block: RecoveredBlock<BlockTy<T::Primitives>>,
    results: Vec<ExecutionResult<Halt>>,
    txs_kind: BlockTransactionsKind,
    tx_resp_builder: &T,
) -> Result<SimulatedBlock<RpcBlock<T::Network>>, T::Error>
where
    T: RpcConvert<Error: FromEthApiError + FromEvmHalt<Halt>>,
{
    let response_transactions = block.clone_transactions_recovered().collect();
    build_simulated_block_with_transactions(
        &block,
        response_transactions,
        results,
        txs_kind,
        tx_resp_builder,
    )
}

/// Handles outputs of the calls execution and builds a [`SimulatedBlock`] using explicit
/// response transactions.
pub fn build_simulated_block_with_transactions<T, Halt: Clone>(
    block: &RecoveredBlock<BlockTy<T::Primitives>>,
    response_transactions: Vec<Recovered<<T::Primitives as NodePrimitives>::SignedTx>>,
    results: Vec<ExecutionResult<Halt>>,
    txs_kind: BlockTransactionsKind,
    tx_resp_builder: &T,
) -> Result<SimulatedBlock<RpcBlock<T::Network>>, T::Error>
where
    T: RpcConvert<Error: FromEthApiError + FromEvmHalt<Halt>>,
{
    // `response_transactions` must be positionally 1:1 with `block.body().transactions()`:
    // logs, call results, and transaction indices below are associated by index, not by hash.
    debug_assert_eq!(results.len(), block.body().transactions().len());
    debug_assert_eq!(response_transactions.len(), block.body().transactions().len());

    let tx_hashes: Vec<B256> = response_transactions.iter().map(|tx| *tx.tx_hash()).collect();
    let mut calls: Vec<SimCallResult> = Vec::with_capacity(results.len());

    let mut log_index = 0;
    for (index, ((result, tx), tx_hash)) in
        results.into_iter().zip(block.body().transactions()).zip(tx_hashes.iter()).enumerate()
    {
        let call = match result {
            ExecutionResult::Halt { reason, gas_used } => {
                let error = T::Error::from_evm_halt(reason, tx.gas_limit());
                SimCallResult {
                    return_data: Bytes::new(),
                    error: Some(SimulateError {
                        message: error.to_string(),
                        code: error.into().code(),
                    }),
                    gas_used,
                    logs: Vec::new(),
                    status: false,
                }
            }
            ExecutionResult::Revert { output, gas_used } => {
                let error = RevertError::new(output.clone());
                SimCallResult {
                    return_data: output,
                    error: Some(SimulateError {
                        code: error.error_code(),
                        message: error.to_string(),
                    }),
                    gas_used,
                    status: false,
                    logs: Vec::new(),
                }
            }
            ExecutionResult::Success { output, gas_used, logs, .. } => SimCallResult {
                return_data: output.into_data(),
                error: None,
                gas_used,
                logs: logs
                    .into_iter()
                    .map(|log| {
                        log_index += 1;
                        alloy_rpc_types_eth::Log {
                            inner: log,
                            log_index: Some(log_index - 1),
                            transaction_index: Some(index as u64),
                            transaction_hash: Some(*tx_hash),
                            block_number: Some(block.header().number()),
                            block_timestamp: Some(block.header().timestamp()),
                            ..Default::default()
                        }
                    })
                    .collect(),
                status: true,
            },
        };

        calls.push(call);
    }

    let block_hash = Some(block.hash());
    let block_number = block.header().number();
    let base_fee = block.header().base_fee_per_gas();
    let rlp_length = block.rlp_length();
    let header = tx_resp_builder.convert_header(block.clone_sealed_header(), rlp_length)?;
    let withdrawals = block.body().withdrawals().cloned();
    let uncles = block.body().ommers().unwrap_or(&[]).iter().map(|h| h.hash_slow()).collect();

    let transactions = match txs_kind {
        BlockTransactionsKind::Hashes => BlockTransactions::Hashes(tx_hashes),
        BlockTransactionsKind::Full => {
            let transactions = response_transactions
                .into_iter()
                .enumerate()
                .map(|(index, tx)| {
                    let tx_info = TransactionInfo {
                        hash: Some(*tx.tx_hash()),
                        block_hash,
                        block_number: Some(block_number),
                        base_fee,
                        index: Some(index as u64),
                    };

                    tx_resp_builder.fill(tx, tx_info)
                })
                .collect::<Result<Vec<_>, _>>()?;
            BlockTransactions::Full(transactions)
        }
    };

    let block = Block { header, uncles, transactions, withdrawals };
    Ok(SimulatedBlock { inner: block, calls })
}
