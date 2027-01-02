//! Opt-in `includePqSignatures` lookup and enrichment helpers for [`EthApiExt`].
//!
//! By default, RPC responses redact ML-DSA-65 signatures through `SeismicRpcTxConverter`.
//! The five block and transaction endpoints that accept `includePqSignatures` delegate here
//! so callers that explicitly pass `includePqSignatures = true` receive the full post-quantum
//! signature fields while every other response path stays identical to the default builder.

use super::EthApiExt;
use crate::{eth::transaction::SeismicRpcTxConverter, SeismicEthApiError};
use alloy_consensus::BlockHeader;
use alloy_primitives::B256;
use alloy_rpc_types::BlockId;
use alloy_rpc_types_eth::{
    BlockTransactionsKind, Transaction as RpcEthTransaction, TransactionInfo,
};
use jsonrpsee::{core::RpcResult, types::ErrorObjectOwned};
use reth_primitives_traits::SignedTransaction;
use reth_rpc_eth_api::{
    helpers::{EthBlocks, EthTransactions, FullEthApi, LoadBlock},
    RpcBlock, RpcConvert, RpcTypes,
};
use reth_seismic_primitives::SeismicPrimitives;
use seismic_alloy_consensus::SeismicTxEnvelope;

impl<Eth> EthApiExt<Eth>
where
    Eth: FullEthApi<Primitives = SeismicPrimitives> + Send + Sync + 'static,
    jsonrpsee_types::error::ErrorObject<'static>: From<Eth::Error>,
    Eth::NetworkTypes: RpcTypes<TransactionResponse = RpcEthTransaction<SeismicTxEnvelope>>,
{
    /// Fetches a block by id, returning post-quantum signature fields on its transactions when
    /// both `full` and `include_pq_signatures == Some(true)` are set.
    pub(super) async fn block_by_id(
        &self,
        block_id: BlockId,
        full: bool,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcBlock<Eth::NetworkTypes>>> {
        if full && include_pq_signatures == Some(true) {
            return self.rpc_block_with_pq_signatures(block_id).await
        }
        Ok(EthBlocks::rpc_block(&self.eth_api, block_id, full).await?)
    }

    /// Fetches a transaction by hash, keeping its post-quantum signature fields only when
    /// `include_pq_signatures == Some(true)`.
    pub(super) async fn transaction_by_hash_opt_pq(
        &self,
        hash: B256,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>> {
        let Some(source) = EthTransactions::transaction_by_hash(&self.eth_api, hash).await? else {
            return Ok(None)
        };
        if include_pq_signatures == Some(true) {
            let (tx, tx_info) = source.split();
            let (tx, signer) = tx.into_parts();
            return Ok(Some(SeismicRpcTxConverter::convert_rpc_tx_with_pq_signatures(
                tx, signer, tx_info,
            )?))
        }
        Ok(Some(source.into_transaction(self.eth_api.tx_resp_builder())?))
    }

    /// Fetches a transaction by block id and index, keeping its post-quantum signature fields
    /// only when `include_pq_signatures == Some(true)`.
    pub(super) async fn transaction_by_block_and_index_opt_pq(
        &self,
        block_id: BlockId,
        index: usize,
        include_pq_signatures: Option<bool>,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>> {
        if include_pq_signatures == Some(true) {
            return self.transaction_by_block_and_index_with_pq_signatures(block_id, index).await
        }
        Ok(EthTransactions::transaction_by_block_and_tx_index(&self.eth_api, block_id, index)
            .await?)
    }

    /// The full block with post-quantum signature fields on its transactions.
    async fn rpc_block_with_pq_signatures(
        &self,
        block_id: BlockId,
    ) -> RpcResult<Option<RpcBlock<Eth::NetworkTypes>>> {
        let Some(block) = LoadBlock::recovered_block(&self.eth_api, block_id).await? else {
            return Ok(None)
        };
        let block = block.clone_into_rpc_block(
            BlockTransactionsKind::Full,
            |tx, tx_info| {
                let (tx, signer) = tx.into_parts();
                SeismicRpcTxConverter::convert_rpc_tx_with_pq_signatures(tx, signer, tx_info)
                    .map_err(|error: SeismicEthApiError| -> ErrorObjectOwned { error.into() })
            },
            |header, size| {
                self.eth_api.tx_resp_builder().convert_header(header, size).map_err(Into::into)
            },
        )?;
        Ok(Some(block))
    }

    /// The transaction at `index` of a block, with its post-quantum signature fields.
    async fn transaction_by_block_and_index_with_pq_signatures(
        &self,
        block_id: BlockId,
        index: usize,
    ) -> RpcResult<Option<RpcEthTransaction<SeismicTxEnvelope>>> {
        let Some(block) = LoadBlock::recovered_block(&self.eth_api, block_id).await? else {
            return Ok(None)
        };
        let Some((signer, tx)) = block.transactions_with_sender().nth(index) else {
            return Ok(None)
        };
        let tx_info = TransactionInfo {
            hash: Some(*tx.tx_hash()),
            block_hash: Some(block.hash()),
            block_number: Some(block.number()),
            base_fee: block.base_fee_per_gas(),
            index: Some(index as u64),
        };
        Ok(Some(SeismicRpcTxConverter::convert_rpc_tx_with_pq_signatures(
            tx.clone(),
            *signer,
            tx_info,
        )?))
    }
}
