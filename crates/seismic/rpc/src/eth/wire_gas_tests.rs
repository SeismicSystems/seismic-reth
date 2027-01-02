//! A signed simulation request is metered on the ciphertext it was signed over, exactly as block
//! execution meters the transaction, while it executes the decrypted calldata.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{
    transaction::SeismicSimTxConverter,
    utils::{resolve_seismic_call, seismic_call_to_plaintext_tx},
    SignableSeismicTransactionRequest,
};
use alloy_consensus::{Header, SignableTransaction};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, BlockNumber, Bytes, TxKind, B256};
use alloy_seismic_evm::PurposeKeys;
use reth_chainspec::{ChainInfo, EthChainSpec};
use reth_evm::{ConfigureEvm, Evm, FromRecoveredTx, TransactionEnv};
use reth_primitives_traits::crypto::secp256k1::sign_message;
use reth_provider::{BlockHashReader, BlockNumReader, ProviderError};
use reth_rpc_convert::transaction::{SimTxConverter, TryIntoTxEnv};
use reth_seismic_chainspec::SEISMIC_MAINNET;
use reth_seismic_evm::SeismicEvmConfig;
use reth_seismic_keys::PurposeKeyring;
use reth_seismic_primitives::SeismicTransactionSigned;
use reth_seismic_test_utils::{
    client_encrypt, get_seismic_elements, get_signing_address, get_signing_private_key,
    SIGNING_KEY_SEED,
};
use reth_storage_errors::provider::ProviderResult;
use revm::{
    context::{
        result::{EVMError, InvalidTransaction},
        TxEnv,
    },
    database::CacheDB,
    database_interface::EmptyDBTyped,
};
use seismic_alloy_consensus::{
    InputDecryptionElements, SeismicSignature, SeismicTxEnvelope, TxSeismic, WireGas,
    ML_DSA_65_SIGNATURE_GAS,
};
use seismic_alloy_rpc_types::SeismicCallRequest;
use seismic_crypto::pq::TxIoKeypair;
use seismic_revm::SeismicTransaction;
use std::sync::Arc;

/// A chain whose only block, the tip, has hash zero: every test request is fresh.
struct TipProvider;

impl BlockHashReader for TipProvider {
    fn block_hash(&self, number: BlockNumber) -> ProviderResult<Option<B256>> {
        Ok((number == 0).then_some(B256::ZERO))
    }

    fn canonical_hashes_range(&self, _: BlockNumber, _: BlockNumber) -> ProviderResult<Vec<B256>> {
        Ok(vec![])
    }
}

impl BlockNumReader for TipProvider {
    fn chain_info(&self) -> ProviderResult<ChainInfo> {
        Ok(ChainInfo::default())
    }

    fn best_block_number(&self) -> ProviderResult<BlockNumber> {
        Ok(0)
    }

    fn last_block_number(&self) -> ProviderResult<BlockNumber> {
        Ok(0)
    }

    fn block_number(&self, hash: B256) -> ProviderResult<Option<BlockNumber>> {
        Ok((hash == B256::ZERO).then_some(0))
    }
}

#[derive(Clone, Copy, Debug)]
enum Scheme {
    Ecdsa,
    MlDsa65,
}

impl Scheme {
    fn sender(self) -> Address {
        match self {
            Self::Ecdsa => {
                alloy_signer_local::PrivateKeySigner::from_bytes(&B256::from(SIGNING_KEY_SEED))
                    .unwrap()
                    .address()
            }
            Self::MlDsa65 => get_signing_address(),
        }
    }

    fn sign(self, tx: &TxSeismic) -> SeismicSignature {
        let hash = <TxSeismic as SignableTransaction<SeismicSignature>>::signature_hash(tx);
        match self {
            Self::Ecdsa => {
                SeismicSignature::Ecdsa(sign_message(B256::from(SIGNING_KEY_SEED), hash).unwrap())
            }
            Self::MlDsa65 => SeismicSignature::ml_dsa65_sign(&get_signing_private_key(), &hash)
                .expect("test key or signature"),
        }
    }

    const fn signature_gas(self) -> u64 {
        match self {
            Self::Ecdsa => 0,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_GAS,
        }
    }
}

/// 1 KiB of calldata, 900 bytes of it zero. Encrypted, almost none of it is: metering the
/// plaintext undercounts the calldata by more than half. As initcode it stops at once and
/// deploys nothing.
fn zero_heavy_plaintext() -> Bytes {
    let mut plaintext = vec![0u8; 900];
    plaintext.extend_from_slice(&[0xab; 124]);
    plaintext.into()
}

/// A signed-read request as a wallet submits it to `eth_call` or `eth_estimateGas`.
struct SignedRead {
    sender: Address,
    plaintext: Bytes,
    ciphertext: Bytes,
    signed: SeismicTransactionSigned,
}

fn signed_read(scheme: Scheme, to: TxKind, chain_id: u64) -> SignedRead {
    let sender = scheme.sender();
    let plaintext = zero_heavy_plaintext();
    let mut seismic_elements = get_seismic_elements(B256::ZERO);
    seismic_elements.signed_read = true;
    let mut tx = TxSeismic {
        chain_id,
        nonce: 0,
        gas_price: 0,
        gas_limit: 1_000_000,
        to,
        seismic_elements,
        ..Default::default()
    };
    let ciphertext = client_encrypt(&tx.metadata(sender).unwrap(), &plaintext).unwrap();
    tx.input = ciphertext.clone();
    let signature = scheme.sign(&tx);
    let signed =
        SignableTransaction::<SeismicSignature>::into_signed(tx, signature).try_into().unwrap();
    SignedRead { sender, plaintext, ciphertext, signed }
}

fn evm_config() -> SeismicEvmConfig {
    SeismicEvmConfig::new(
        SEISMIC_MAINNET.clone(),
        Arc::new(PurposeKeyring::single_epoch(
            PurposeKeys::well_known().expect("test key or signature"),
        )),
    )
}

fn header() -> Header {
    Header { excess_blob_gas: Some(0), gas_limit: 30_000_000, ..Default::default() }
}

/// Executes `tx` with `gas_limit` on an empty state, as the estimator's search does.
fn transact(
    tx: &SeismicTransaction<TxEnv>,
    gas_limit: u64,
) -> Result<u64, EVMError<ProviderError>> {
    let config = evm_config();
    let db = CacheDB::<EmptyDBTyped<ProviderError>>::default();
    let mut evm = config.evm_with_env(db, config.evm_env(&header()));
    let result = evm.transact(tx.clone().with_gas_limit(gas_limit))?;
    assert!(result.result.is_success(), "{:?}", result.result);
    Ok(result.result.gas_used())
}

/// The environment the RPC builds for `request`, through the same resolution, decryption and
/// conversion `eth_call`, `eth_estimateGas` and `eth_callMany` run.
fn rpc_tx_env(request: &SignedRead) -> SeismicTransaction<TxEnv> {
    signable_request(request)
        .try_into_tx_env(
            &evm_config().evm_env(&header()).cfg_env,
            &evm_config().evm_env(&header()).block_env.inner,
        )
        .unwrap()
}

fn signable_request(request: &SignedRead) -> SignableSeismicTransactionRequest {
    let raw: Bytes = SeismicTxEnvelope::try_from(request.signed.clone())
        .expect("a Seismic transaction converts to its envelope")
        .encoded_2718()
        .into();
    let call = resolve_seismic_call(SeismicCallRequest::Bytes(raw)).unwrap();
    assert_eq!(call.wire_input().as_ref(), Some(&request.ciphertext));
    let plaintext = seismic_call_to_plaintext_tx(
        &call,
        TxIoKeypair::well_known().expect("test key or signature").secret_key(),
        &TipProvider,
    )
    .unwrap();
    assert_eq!(plaintext.inner.input.input(), Some(&request.plaintext));
    (plaintext, call.signature_gas(), call.wire_input()).into()
}

/// The environment block execution builds for a decrypted transaction: the signed transaction's
/// own environment, executing the plaintext and metered on the signed input.
fn block_tx_env(request: &SignedRead) -> SeismicTransaction<TxEnv> {
    let mut tx = SeismicTransaction::<TxEnv>::from_recovered_tx(&request.signed, request.sender);
    tx.wire_input = Some(core::mem::replace(&mut tx.base.data, request.plaintext.clone()));
    tx
}

fn cases() -> impl Iterator<Item = (Scheme, TxKind)> {
    [Scheme::Ecdsa, Scheme::MlDsa65].into_iter().flat_map(|scheme| {
        [TxKind::Call(Address::repeat_byte(0xbb)), TxKind::Create]
            .into_iter()
            .map(move |to| (scheme, to))
    })
}

#[test]
fn signed_requests_are_metered_on_their_ciphertext_like_block_execution() {
    let chain_id = SEISMIC_MAINNET.chain_id();
    for (scheme, to) in cases() {
        let request = signed_read(scheme, to, chain_id);
        let wire = WireGas::new(&request.ciphertext, to.is_create(), scheme.signature_gas());
        let plaintext = WireGas::new(&request.plaintext, to.is_create(), scheme.signature_gas());
        assert!(
            plaintext.pool_minimum() < wire.pool_minimum(),
            "the plaintext must be cheaper than the ciphertext for this test to mean anything"
        );

        let rpc = rpc_tx_env(&request);
        assert_eq!(rpc.wire_input.as_ref(), Some(&request.ciphertext), "{scheme:?} {to:?}");
        assert_eq!(rpc.base.data, request.plaintext);
        assert_eq!(rpc.signature_gas, scheme.signature_gas());

        for (path, tx) in [("rpc", rpc), ("block", block_tx_env(&request))] {
            let context = format!("{path} {scheme:?} {to:?}");

            // One gas below the intrinsic gas of the ciphertext is refused, naming that gas.
            match transact(&tx, wire.intrinsic - 1) {
                Err(EVMError::Transaction(InvalidTransaction::CallGasCostMoreThanGasLimit {
                    initial_gas,
                    ..
                })) => assert_eq!(initial_gas, wire.intrinsic, "{context}"),
                other => panic!("{context}: expected an intrinsic gas rejection, got {other:?}"),
            }
            // So is one gas below the EIP-7623 floor of the ciphertext, where it dominates.
            if wire.floor > wire.intrinsic {
                match transact(&tx, wire.floor - 1) {
                    Err(EVMError::Transaction(InvalidTransaction::GasFloorMoreThanGasLimit {
                        gas_floor,
                        ..
                    })) => assert_eq!(gas_floor, wire.floor, "{context}"),
                    other => panic!("{context}: expected a floor rejection, got {other:?}"),
                }
            }
            // The pool's admission minimum executes, and is what the transaction is charged:
            // neither the call target nor the initcode runs any code.
            assert_eq!(transact(&tx, wire.pool_minimum()).unwrap(), wire.pool_minimum());
        }
    }
}

/// The same request without its wire input is the pre-fix behaviour: metered on the plaintext,
/// it runs with less gas than the pool or a block accept for the transaction.
#[test]
fn metering_the_plaintext_would_undercut_the_pool_minimum() {
    let chain_id = SEISMIC_MAINNET.chain_id();
    for (scheme, to) in cases() {
        let request = signed_read(scheme, to, chain_id);
        let wire = WireGas::new(&request.ciphertext, to.is_create(), scheme.signature_gas());
        let plaintext = WireGas::new(&request.plaintext, to.is_create(), scheme.signature_gas());
        let unmetered = rpc_tx_env(&request).with_wire_input(None);
        assert_eq!(
            transact(&unmetered, plaintext.pool_minimum()).unwrap(),
            plaintext.pool_minimum()
        );
        assert!(transact(&rpc_tx_env(&request), plaintext.pool_minimum()).is_err());
        assert!(plaintext.pool_minimum() < wire.pool_minimum());
    }
}

/// `eth_simulateV1` executes a transaction built from the request, which carries the decrypted
/// calldata. The converter hands the ciphertext over separately so the block executor meters it.
#[test]
fn simulated_transactions_keep_the_ciphertext_as_their_wire_input() {
    let chain_id = SEISMIC_MAINNET.chain_id();
    for (scheme, to) in cases() {
        let request = signed_read(scheme, to, chain_id);
        let signable = signable_request(&request);
        let converter = SeismicSimTxConverter::new();
        assert_eq!(converter.sim_wire_input(&signable).as_ref(), Some(&request.ciphertext));

        let simulated = converter.convert_sim_tx(signable).unwrap();
        let mut tx = SeismicTransaction::<TxEnv>::from_recovered_tx(&simulated, request.sender);
        assert_eq!(tx.base.data, request.plaintext);
        assert_eq!(tx.signature_gas, scheme.signature_gas());
        tx.set_wire_input(request.ciphertext.clone());

        let wire = WireGas::new(&request.ciphertext, to.is_create(), scheme.signature_gas());
        assert!(transact(&tx, wire.pool_minimum() - 1).is_err());
        assert_eq!(transact(&tx, wire.pool_minimum()).unwrap(), wire.pool_minimum());
    }
}

/// Unsigned requests carry no ciphertext and are metered on the calldata they execute.
#[test]
fn unsigned_requests_have_no_wire_input() {
    let request = alloy_rpc_types_eth::TransactionRequest {
        to: Some(TxKind::Call(Address::repeat_byte(0xbb))),
        input: zero_heavy_plaintext().into(),
        ..Default::default()
    };
    let call = resolve_seismic_call(SeismicCallRequest::TransactionRequest(request.clone().into()))
        .unwrap();
    assert_eq!(call.wire_input(), None);

    let signable = SignableSeismicTransactionRequest::from(request);
    assert_eq!(SeismicSimTxConverter::new().sim_wire_input(&signable), None);
    let env = signable
        .try_into_tx_env(
            &evm_config().evm_env(&header()).cfg_env,
            &evm_config().evm_env(&header()).block_env.inner,
        )
        .unwrap();
    assert_eq!(env.wire_input, None);
    let plaintext = WireGas::new(&zero_heavy_plaintext(), false, 0);
    assert_eq!(transact(&env, plaintext.pool_minimum()).unwrap(), plaintext.pool_minimum());
}
