//! Integration tests for the Seismic node RPC.
//!
//! Each test spawns its own in-process Seismic node via `setup(1)`, eliminating
//! the previous subprocess-based approach (`cargo run --bin seismic-reth`).
//! Blocks are produced explicitly via `node.advance_block()` instead of relying
//! on dev-mode auto-mining with `thread::sleep`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)] // Test
                                                                                             // file
                                                                                             // - panics
                                                                                             // are acceptable

use super::common::gas_tokens::{
    Receipt as FixtureReceipt, TokenFixture, TokenKind, TokenTestContext,
};
use crate::common::{
    e2e::{ensure_mock_purpose_keys, setup, SeismicTestNode, Wallet},
    rpc::get_nonce,
};
use alloy_consensus::{
    proofs::calculate_transaction_root, SignableTransaction, Transaction as _, TxEip1559,
    TxEip4844, TxEip7702, TxLegacy,
};
use alloy_dyn_abi::EventExt;
use alloy_eips::{
    eip2718::Encodable2718,
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_json_abi::{Event, EventParam};
use alloy_network::{ReceiptResponse, TransactionBuilder, TransactionResponse};
use alloy_primitives::{
    aliases::{B96, U96},
    hex,
    hex::FromHex,
    Address, Bytes, IntoLogData, TxKind, B256, U256,
};
use alloy_provider::{Provider, SendableTx};
use alloy_rpc_types::{
    state::{AccountOverride, StateOverride},
    Block, Header, TransactionInput, TransactionRequest,
};
use alloy_rpc_types_eth::{Bundle, StateContext};
use alloy_sol_types::{sol, SolCall, SolValue};
use core::str::FromStr;
use jsonrpsee::{core::client::ClientT, http_client::HttpClientBuilder, rpc_params};
use reth_primitives_traits::SignedTransaction;
use reth_rpc_eth_api::EthApiClient;
use reth_seismic_primitives::{SeismicBlock, SeismicTransactionSigned};
use reth_seismic_rpc::{
    ext::{EthApiOverrideClient, COMPATIBILITY_BALANCE},
    REDACTED_STORAGE_ROOT,
};
use reth_seismic_test_utils::{
    client_decrypt, get_plaintext, get_signed_read_seismic_metadata, get_signed_seismic_call_bytes,
    get_signed_seismic_call_typed_data, get_signed_seismic_tx_bytes,
    get_unsigned_eip2930_tx_request, get_unsigned_seismic_call_request,
    get_unsigned_seismic_tx_request, sign_tx,
};
use seismic_alloy_consensus::{SeismicSignature, SeismicTxEnvelope, SeismicTypedTransaction};
use seismic_alloy_network::{
    reth::builder::seismic_reth_tx_builder,
    wallet::{PqSigner, SeismicWallet},
    SeismicReth,
};
use seismic_alloy_provider::{
    test_utils::ContractTestContext, SeismicProviderBuilder, SignedProviderExt,
};
use seismic_alloy_rpc_types::{
    SeismicCallRequest, SeismicTransactionReceipt, SeismicTransactionRequest, SimBlock,
    SimulatePayload,
};
use seismic_crypto::aes_decrypt;
use seismic_revm::handler::TX_SIGNATURE_GAS;

const PRECOMPILES_TEST_SET_AES_KEY_SELECTOR: &str = "a0619040"; // setAESKey(suint256)
const PRECOMPILES_TEST_ENCRYPTED_LOG_SELECTOR: &str = "28696e36"; // submitMessage(bytes)

/// Helper function to get a recent block hash from the client
async fn get_recent_block_hash(client: &jsonrpsee::http_client::HttpClient) -> B256 {
    let result: serde_json::Value = client
        .request("eth_getBlockByNumber", rpc_params!["latest", false])
        .await
        .expect("Failed to get latest block");

    let hash_str = result["hash"].as_str().expect("Block hash not found in response");

    B256::from_str(hash_str).expect("Failed to parse block hash")
}

/// Helper function to create a regular (non-seismic) deployment transaction
async fn get_signed_deploy_tx_bytes(
    wallet: PqSigner,
    nonce: u64,
    chain_id: u64,
    deploy_bytecode: Bytes,
) -> Bytes {
    let tx = TransactionRequest {
        from: None,
        to: Some(TxKind::Create),
        gas: Some(6000000),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(1e9 as u128),
        value: Some(U256::ZERO),
        input: TransactionInput { input: Some(deploy_bytecode), data: None },
        nonce: Some(nonce),
        chain_id: Some(chain_id),
        ..Default::default()
    };

    sign_tx(wallet, tx.into()).await.encoded_2718().into()
}

/// Helper function to create a regular (non-seismic) call transaction.
async fn get_signed_call_tx_bytes(
    wallet: PqSigner,
    nonce: u64,
    chain_id: u64,
    to: Address,
    calldata: Bytes,
) -> Bytes {
    let tx = TransactionRequest {
        from: None,
        to: Some(TxKind::Call(to)),
        gas: Some(6000000),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(1e9 as u128),
        value: Some(U256::ZERO),
        input: TransactionInput { input: Some(calldata), data: None },
        nonce: Some(nonce),
        chain_id: Some(chain_id),
        ..Default::default()
    };

    sign_tx(wallet, tx.into()).await.encoded_2718().into()
}

/// Sets up a single in-process Seismic node for testing and returns the node,
/// an HTTP RPC client, `chain_id`, wallet, and task manager.
///
/// The `TaskManager` must be held alive for the test duration — dropping it
/// cancels background tasks that power the node.
pub(super) async fn setup_test_node() -> eyre::Result<(
    SeismicTestNode,
    jsonrpsee::http_client::HttpClient,
    u64,
    Wallet,
    reth_tasks::TaskManager,
)> {
    reth_tracing::init_test_tracing();
    ensure_mock_purpose_keys();
    // Spawn node setup on a separate task to move the large async state machine
    // (node + engine + RPC + EVM) onto the heap, avoiding stack overflow on
    // x86_64 CI where stack frames are larger than on ARM64.
    let (mut nodes, tasks, wallet) =
        tokio::spawn(setup(1)).await.expect("node setup task panicked")?;
    let node = nodes.pop().unwrap();
    let rpc_url = node.rpc_url().to_string();
    let chain_id = wallet.chain_id;
    let client = HttpClientBuilder::default().build(&rpc_url)?;
    Ok((node, client, chain_id, wallet, tasks))
}

/// Start with an empty registry, then deploy, mint and register real SUSDC through execution.
/// The token-only account keeps zero native balance; no token balance is seeded in genesis.
pub(super) async fn setup_susdc_test_node() -> eyre::Result<(
    SeismicTestNode,
    jsonrpsee::http_client::HttpClient,
    u64,
    Wallet,
    reth_tasks::TaskManager,
    TokenFixture,
)> {
    reth_tracing::init_test_tracing();
    let mut context = TokenTestContext::new(false).await?;
    let signer = token_only_signer();
    let token = context.bootstrap(TokenKind::Susdc, signer.address(), false).await?;
    assert_eq!(
        EthApiOverrideClient::<Block>::get_balance(
            &context.client,
            signer.address(),
            None,
            Some(true)
        )
        .await?,
        U256::ZERO
    );
    let (node, client, wallet, tasks) = context.into_parts();
    Ok((node, client, wallet.chain_id, wallet, tasks, token))
}

/// Deploy contract, verify receipt and code, then return the contract address + block hash.
async fn rpc_test_deploy_contract(
    node: &mut SeismicTestNode,
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
) -> eyre::Result<(alloy_primitives::Address, B256)> {
    let tx_hash = EthApiOverrideClient::<Block>::send_raw_transaction(
        client,
        get_signed_deploy_tx_bytes(
            wallet.inner.clone(),
            get_nonce(client, wallet.inner.address()).await,
            chain_id,
            ContractTestContext::get_deploy_input_plaintext(),
        )
        .await
        .into(),
    )
    .await
    .unwrap();
    node.advance_block().await?;

    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(client, tx_hash)
    .await
    .unwrap()
    .unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    assert!(receipt.status());

    let code = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::get_code(client, contract_addr, None)
    .await
    .unwrap();
    assert_eq!(ContractTestContext::get_code(), code);

    let recent_block_hash = get_recent_block_hash(client).await;
    Ok((contract_addr, recent_block_hash))
}

/// Verify parity via encrypted `eth_call`, returning the decrypted result as `U256`.
async fn rpc_test_check_parity(
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
    contract_addr: alloy_primitives::Address,
    recent_block_hash: B256,
) -> eyre::Result<U256> {
    let nonce = get_nonce(client, wallet.inner.address()).await;
    let to = TxKind::Call(contract_addr);
    let output = EthApiOverrideClient::<Block>::call(
        client,
        get_signed_seismic_call_bytes(
            &wallet.inner,
            nonce,
            to,
            chain_id,
            ContractTestContext::get_is_odd_input_plaintext(),
            recent_block_hash,
        )
        .await
        .into(),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let metadata = get_signed_read_seismic_metadata(
        wallet.inner.address(),
        chain_id,
        nonce,
        to,
        U256::ZERO,
        recent_block_hash,
    );
    let decrypted = client_decrypt(metadata, &output).unwrap();
    Ok(U256::from_be_slice(&decrypted))
}

/// Send `set_number` transaction and advance block.
async fn rpc_test_set_number(
    node: &mut SeismicTestNode,
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
    contract_addr: alloy_primitives::Address,
    recent_block_hash: B256,
) -> eyre::Result<()> {
    let tx_hash = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::send_raw_transaction(
        client,
        get_signed_seismic_tx_bytes(
            &wallet.inner,
            get_nonce(client, wallet.inner.address()).await,
            TxKind::Call(contract_addr),
            chain_id,
            ContractTestContext::get_set_number_input_plaintext(),
            recent_block_hash,
        )
        .await,
    )
    .await
    .unwrap();
    node.advance_block().await?;

    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(client, tx_hash)
    .await
    .unwrap()
    .unwrap();
    assert!(receipt.status());
    Ok(())
}

/// Test estimateGas, legacy call, and no-type call.
async fn rpc_test_gas_and_call_variants(
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
    contract_addr: alloy_primitives::Address,
    recent_block_hash: B256,
) -> eyre::Result<()> {
    let simulate_tx_request = get_unsigned_seismic_tx_request(
        &wallet.inner,
        get_nonce(client, wallet.inner.address()).await,
        TxKind::Call(contract_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
        recent_block_hash,
    )
    .await;

    // test eth_estimateGas with signed bytes (unsigned requests have `from` sanitized)
    let gas = EthApiOverrideClient::<Block>::estimate_gas(
        client,
        get_signed_seismic_call_bytes(
            &wallet.inner,
            get_nonce(client, wallet.inner.address()).await,
            TxKind::Call(contract_addr),
            chain_id,
            ContractTestContext::get_is_odd_input_plaintext(),
            recent_block_hash,
        )
        .await
        .into(),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(gas > U256::ZERO);

    // Regression for registry-aware caller gas allowance: account #6 has zero
    // native balance and real Shielded SUSDC minted and registered by setup.
    let usdc_only_signer = token_only_signer();
    let usdc_gas = EthApiOverrideClient::<Block>::estimate_gas(
        client,
        get_signed_seismic_call_bytes(
            &usdc_only_signer,
            get_nonce(client, usdc_only_signer.address()).await,
            TxKind::Call(contract_addr),
            chain_id,
            ContractTestContext::get_is_odd_input_plaintext(),
            recent_block_hash,
        )
        .await
        .into(),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(
        usdc_gas > U256::ZERO,
        "eth_estimateGas must honor USDC balance for caller_gas_allowance \
         (got 0 allowance for a USDC-only wallet)"
    );

    // Public balance RPCs never expose USDC holdings. Native inspection remains uniform
    // (Veridise 1206), with one intentional exception: default eth_getBalance is a fixed
    // compatibility placeholder. Internal gas allowance still uses real USDC funds above.
    let usdc_addr = usdc_only_signer.address();
    let compatibility_balance =
        EthApiOverrideClient::<Block>::get_balance(client, usdc_addr, None, None).await.unwrap();
    assert_eq!(compatibility_balance, COMPATIBILITY_BALANCE);
    let native_balance =
        EthApiOverrideClient::<Block>::get_balance(client, usdc_addr, None, Some(true))
            .await
            .unwrap();
    assert_eq!(native_balance, U256::ZERO, "USDC-only wallets have no native funds");
    let native_account_info = EthApiOverrideClient::<Block>::get_account_info(
        client,
        usdc_addr,
        alloy_eips::BlockId::latest(),
    )
    .await
    .unwrap();
    assert_eq!(native_account_info.balance, native_balance);

    // eth_getAccount must NOT substitute the effective balance: it is either absent (the
    // account has no native presence) or reports the raw native balance (0 here).
    let raw_account = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::get_account(client, usdc_addr, alloy_eips::BlockId::latest())
    .await
    .unwrap();
    assert!(
        raw_account.is_none_or(|a| a.balance == U256::ZERO),
        "eth_getAccount must keep the raw native balance, not the effective USDC balance"
    );

    // test eth_estimateGas sanitizes unsigned seismic requests (clears `from` and
    // seismic_elements to prevent caller spoofing, same as eth_call)
    let unsigned_seismic_result = EthApiOverrideClient::<Block>::estimate_gas(
        client,
        SeismicCallRequest::TransactionRequest(simulate_tx_request.clone()),
        None,
        None,
    )
    .await;
    // Sanitized request simulates ciphertext as address(0) — expected to fail
    assert!(
        unsigned_seismic_result.is_err(),
        "unsigned seismic estimateGas should fail after sanitization"
    );

    // test eth_estimateGas works for plain unsigned requests (standard Ethereum behavior)
    let plain_unsigned_result = EthApiOverrideClient::<Block>::estimate_gas(
        client,
        SeismicCallRequest::TransactionRequest(SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(contract_addr)),
                input: TransactionInput {
                    data: Some(ContractTestContext::get_is_odd_input_plaintext()),
                    ..Default::default()
                },
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }),
        None,
        None,
    )
    .await
    .unwrap();
    println!("eth_estimateGas for plain unsigned is_odd() gas: {plain_unsigned_result:?}");
    assert!(plain_unsigned_result > U256::ZERO);

    // NB: eth_createAccessList is intentionally not exercised here — it is disabled on Seismic
    // as a state-introspection side channel (see node.rs and test_create_access_list_disabled).

    let is_odd_tx_request = get_unsigned_eip2930_tx_request(
        &wallet.inner,
        get_nonce(client, wallet.inner.address()).await,
        TxKind::Call(contract_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
    )
    .await;

    let _output = EthApiOverrideClient::<Block>::call(
        client,
        is_odd_tx_request.clone().into(),
        None,
        None,
        None,
    )
    .await
    .unwrap();

    // call with no transaction type
    let _output = EthApiOverrideClient::<Block>::call(
        client,
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                input: TransactionInput {
                    data: Some(ContractTestContext::get_is_odd_input_plaintext()),
                    ..Default::default()
                },
                to: Some(TxKind::Call(contract_addr)),
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }
        .into(),
        None,
        None,
        None,
    )
    .await
    .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_reth_rpc() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks, _token) = setup_susdc_test_node().await?;

    let (contract_addr, recent_block_hash) =
        rpc_test_deploy_contract(&mut node, &client, chain_id, &wallet).await?;

    // parity should be 0 before set_number
    let parity =
        rpc_test_check_parity(&client, chain_id, &wallet, contract_addr, recent_block_hash).await?;
    assert_eq!(parity, U256::ZERO);

    rpc_test_set_number(&mut node, &client, chain_id, &wallet, contract_addr, recent_block_hash)
        .await?;

    // parity should be 1 after set_number
    let parity =
        rpc_test_check_parity(&client, chain_id, &wallet, contract_addr, recent_block_hash).await?;
    assert_eq!(parity, U256::from(1));

    rpc_test_gas_and_call_variants(&client, chain_id, &wallet, contract_addr, recent_block_hash)
        .await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_reth_rpc_with_typed_data() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let (contract_addr, recent_block_hash) =
        rpc_test_deploy_contract(&mut node, &client, chain_id, &wallet).await?;

    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let to = TxKind::Call(contract_addr);
    let output = EthApiOverrideClient::<Block>::call(
        &client,
        get_signed_seismic_call_typed_data(
            &wallet.inner,
            nonce,
            to,
            chain_id,
            ContractTestContext::get_is_odd_input_plaintext(),
            recent_block_hash,
        )
        .await
        .into(),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let mut metadata = get_signed_read_seismic_metadata(
        wallet.inner.address(),
        chain_id,
        nonce,
        to,
        U256::ZERO,
        recent_block_hash,
    );
    metadata.seismic_elements.message_version = 2;
    let decrypted_output = client_decrypt(metadata, &output).unwrap();
    assert_eq!(U256::from_be_slice(&decrypted_output), U256::ZERO);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_reth_rpc_with_rust_client() -> eyre::Result<()> {
    let (mut node, _client, chain_id, _wallet, _tasks) = setup_test_node().await?;
    let reth_rpc_url = node.rpc_url().to_string();

    let _wallet = Wallet::default().with_chain_id(chain_id);
    let wallet: SeismicWallet<SeismicReth> = SeismicWallet::from(_wallet.inner);

    let provider = SeismicProviderBuilder::new()
        .wallet(wallet)
        .connect_http(reqwest::Url::parse(&reth_rpc_url).unwrap())
        .await
        .unwrap();

    // TODO(seismic-alloy): the explicit gas limits in this test are a temporary workaround.
    // Without one, SeismicGasFiller estimates gas by signing the tx and submitting the raw
    // bytes to eth_estimateGas. The txs here are plain (non-seismic) txs with no
    // seismic_elements (the builder never sets tx type 0x4a), so the node rejects the
    // estimate as a signed read (#419). Remove once seismic-alloy falls back to unsigned
    // estimation for non-seismic txs and the pin is bumped.
    let req = seismic_reth_tx_builder()
        .with_input(ContractTestContext::get_deploy_input_plaintext())
        .with_kind(TxKind::Create)
        .with_gas_limit(6_000_000)
        .into();
    let pending_transaction = provider.send_transaction(req).await.unwrap();
    let tx_hash = *pending_transaction.tx_hash();
    node.advance_block().await?;

    let receipt = provider.get_transaction_receipt(tx_hash).await.unwrap().unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    assert!(receipt.status());

    let code = provider.get_code_at(contract_addr).await.unwrap();
    assert_eq!(ContractTestContext::get_code(), code);

    let output = provider
        .seismic_call_raw(SendableTx::Builder(TransactionBuilder::<SeismicReth>::with_to(
            TransactionBuilder::<SeismicReth>::with_input(
                SeismicTransactionRequest::default(),
                ContractTestContext::get_is_odd_input_plaintext(),
            ),
            contract_addr,
        )))
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&output), U256::ZERO);

    let set_num_tx = seismic_reth_tx_builder()
        .with_input(ContractTestContext::get_set_number_input_plaintext())
        .with_to(contract_addr)
        // Explicit gas: see the TODO(seismic-alloy) on the deploy above.
        .with_gas_limit(6_000_000)
        .into();
    let pending_transaction = provider.send_transaction(set_num_tx).await.unwrap();
    let tx_hash = *pending_transaction.tx_hash();
    node.advance_block().await?;

    let receipt = provider.get_transaction_receipt(tx_hash).await.unwrap().unwrap();
    assert!(receipt.status());

    let output = provider
        .seismic_call_raw(SendableTx::Builder(TransactionBuilder::<SeismicReth>::with_to(
            TransactionBuilder::<SeismicReth>::with_input(
                SeismicTransactionRequest::default(),
                ContractTestContext::get_is_odd_input_plaintext(),
            ),
            contract_addr,
        )))
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&output), U256::from(1));

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_precompiles_end_to_end() -> eyre::Result<()> {
    let (mut node, _client, chain_id, _wallet, _tasks) = setup_test_node().await?;
    let reth_rpc_url = node.rpc_url().to_string();

    let _wallet = Wallet::default().with_chain_id(chain_id);
    let from = _wallet.inner.address();
    let wallet: SeismicWallet<SeismicReth> = SeismicWallet::from(_wallet.inner);

    let provider = SeismicProviderBuilder::new()
        .wallet(wallet)
        .connect_http(reqwest::Url::parse(&reth_rpc_url).unwrap())
        .await
        .unwrap();
    // TODO(seismic-alloy): explicit gas limit is a temporary workaround so SeismicGasFiller
    // skips signed gas estimation, which the node rejects for plain (non-seismic) txs since
    // #419. See the comment in test_seismic_reth_rpc_with_rust_client.
    let req = seismic_reth_tx_builder()
        .with_input(get_encryption_precompiles_contracts())
        .with_kind(TxKind::Create)
        .with_gas_limit(6_000_000)
        .into();
    let pending_transaction = provider.send_transaction(req).await.unwrap();
    let tx_hash = *pending_transaction.tx_hash();
    node.advance_block().await?;

    let receipt = provider.get_transaction_receipt(tx_hash).await.unwrap().unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    assert!(receipt.status());

    let code = provider.get_code_at(contract_addr).await.unwrap();
    assert!(!code.is_empty(), "contract should have runtime code after deployment");

    let private_key =
        B256::from_hex("7e34abdcd62eade2e803e0a8123a0015ce542b380537eff288d6da420bcc2d3b").unwrap();

    // Tx #1: Set AES key in the contract
    let unencrypted_aes_key = get_input_data(PRECOMPILES_TEST_SET_AES_KEY_SELECTOR, private_key);
    let pending = provider
        .send_transaction(
            seismic_reth_tx_builder()
                .with_from(from)
                .with_to(contract_addr)
                .with_input(unencrypted_aes_key)
                // Explicit gas: see the TODO(seismic-alloy) on the deploy above.
                .with_gas_limit(6_000_000)
                .into(),
        )
        .await
        .unwrap();
    let set_key_tx_hash = *pending.tx_hash();
    node.advance_block().await?;
    let receipt = provider.get_transaction_receipt(set_key_tx_hash).await.unwrap().unwrap();
    assert!(receipt.status());

    // Tx #2: Encrypt & send "hello world"
    let raw_message = "hello world";
    let message = Bytes::from(raw_message);
    type PlaintextType = Bytes;

    let encoded_message = PlaintextType::abi_encode(&message);
    let unencrypted_input =
        concat_input_data(PRECOMPILES_TEST_ENCRYPTED_LOG_SELECTOR, encoded_message.into());

    let pending = provider
        .send_transaction(
            seismic_reth_tx_builder()
                .with_from(from)
                .with_to(contract_addr)
                .with_input(unencrypted_input)
                // Explicit gas: see the TODO(seismic-alloy) on the deploy above.
                .with_gas_limit(6_000_000)
                .into(),
        )
        .await
        .unwrap();
    let encrypt_tx_hash = *pending.tx_hash();
    node.advance_block().await?;
    let receipt = provider.get_transaction_receipt(encrypt_tx_hash).await.unwrap().unwrap();

    // Verify the encrypted log event
    let logs = receipt.inner.logs();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].inner.address, contract_addr);

    let log_data = logs[0].inner.data.clone();
    let event = Event {
        name: "EncryptedMessage".into(),
        inputs: vec![
            EventParam { ty: "uint96".into(), indexed: true, ..Default::default() },
            EventParam { ty: "bytes".into(), indexed: false, ..Default::default() },
        ],
        anonymous: false,
    };
    let decoded = event.decode_log(&log_data.into_log_data()).unwrap();

    sol! {
        #[derive(Debug, PartialEq, Eq)]
        interface Encryption {
            function decrypt(uint96 nonce, bytes calldata ciphertext)
                external
                view
                onlyOwner
                returns (bytes memory plaintext);
        }
    }

    let nonce: U96 =
        U96::from_be_bytes(B96::from_slice(&decoded.indexed[0].abi_encode_packed()).into());
    let ciphertext = Bytes::from(decoded.body[0].abi_encode_packed());

    let call = Encryption::decryptCall { nonce, ciphertext: ciphertext.clone() };
    let unencrypted_decrypt_call = Bytes::from(call.abi_encode());

    let tx_req = seismic_reth_tx_builder()
        .with_from(from)
        .with_to(contract_addr)
        .with_input(unencrypted_decrypt_call)
        .into()
        .seismic();

    let output = provider.seismic_call_raw(SendableTx::Builder(tx_req)).await.unwrap();

    // Locally decrypt to cross-check
    let aes_key: &[u8; 32] = &private_key.0;
    let nonce: [u8; 12] = decoded.indexed[0].abi_encode_packed().try_into().unwrap();
    let decrypted_locally =
        aes_decrypt(aes_key.into(), &ciphertext, nonce).expect("AES decryption failed");
    assert_eq!(decrypted_locally, message);

    let result_bytes = PlaintextType::abi_decode(&output).expect("failed to decode the bytes");
    let final_string =
        String::from_utf8(result_bytes.to_vec()).expect("invalid utf8 in decrypted bytes");
    assert_eq!(final_string, raw_message);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_rejects_sload_on_private_storage() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    // Raw SLOAD on private storage via eth_call - should FAIL
    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_SLOAD_RAW).unwrap().into();
    let result = EthApiOverrideClient::<Block>::call(
        &client,
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(contract_addr)),
                input: TransactionInput { data: Some(read_calldata), ..Default::default() },
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }
        .into(),
        None,
        None,
        None,
    )
    .await;

    match &result {
        Ok(output) => panic!("SLOAD on private storage should fail, but got Ok: {output:?}"),
        Err(e) => {
            let err_msg = e.to_string().to_lowercase();
            assert!(
                err_msg.contains("invalidprivatestorageaccess"),
                "Expected 'InvalidPrivateStorageAccess' revert, got: {err_msg}"
            );
        }
    }

    Ok(())
}

/// Deploy flagged storage contract and write a value, returning contract address.
async fn flagged_storage_deploy_and_write(
    node: &mut SeismicTestNode,
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
    selector: &str,
    value: U256,
) -> eyre::Result<alloy_primitives::Address> {
    let tx_hash = EthApiOverrideClient::<Block>::send_raw_transaction(
        client,
        get_signed_deploy_tx_bytes(
            wallet.inner.clone(),
            get_nonce(client, wallet.inner.address()).await,
            chain_id,
            Bytes::from_static(FLAGGED_STORAGE_TEST_BYTECODE),
        )
        .await
        .into(),
    )
    .await
    .unwrap();
    node.advance_block().await?;

    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(client, tx_hash)
    .await
    .unwrap()
    .unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    assert!(receipt.status());

    // Write value via seismic tx
    let block_hash = get_recent_block_hash(client).await;
    let set_data = get_input_data(selector, B256::from(value));
    EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::send_raw_transaction(
        client,
        get_signed_seismic_tx_bytes(
            &wallet.inner,
            get_nonce(client, wallet.inner.address()).await,
            TxKind::Call(contract_addr),
            chain_id,
            set_data,
            block_hash,
        )
        .await,
    )
    .await
    .unwrap();
    node.advance_block().await?;

    Ok(contract_addr)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_allows_cload_on_public_storage() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PUBLIC,
        U256::from(123),
    )
    .await?;

    let block_hash = get_recent_block_hash(&client).await;
    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PUBLIC_CLOAD).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let result = EthApiOverrideClient::<Block>::call(
        &client,
        get_signed_seismic_call_bytes(
            &wallet.inner,
            nonce,
            TxKind::Call(contract_addr),
            chain_id,
            read_calldata,
            block_hash,
        )
        .await
        .into(),
        None,
        None,
        None,
    )
    .await;

    assert!(result.is_ok(), "CLOAD on public storage should succeed, got: {:?}", result.err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_allows_cload_on_private_storage() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let block_hash = get_recent_block_hash(&client).await;
    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_CLOAD).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let to = TxKind::Call(contract_addr);
    let output = EthApiOverrideClient::<Block>::call(
        &client,
        get_signed_seismic_call_bytes(
            &wallet.inner,
            nonce,
            to,
            chain_id,
            read_calldata,
            block_hash,
        )
        .await
        .into(),
        None,
        None,
        None,
    )
    .await
    .expect("CLOAD on private storage should succeed");

    let metadata = get_signed_read_seismic_metadata(
        wallet.inner.address(),
        chain_id,
        nonce,
        to,
        U256::ZERO,
        block_hash,
    );
    let decrypted = client_decrypt(metadata, &output).unwrap();
    assert_eq!(U256::from_be_slice(&decrypted), U256::from(42));
    Ok(())
}

/// `eth_getAccount` must not return the real storage root: it commits to plaintext private
/// values, so a contract with a low-entropy private slot could be brute-forced against it.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_get_account_redacts_storage_root() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let account = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::get_account(&client, contract_addr, alloy_eips::BlockId::latest())
    .await
    .unwrap()
    .expect("deployed contract must exist");

    assert_eq!(account.storage_root, REDACTED_STORAGE_ROOT);
    assert_ne!(account.code_hash, alloy_consensus::constants::KECCAK_EMPTY);
    Ok(())
}

/// Test that Solidity-level `readPublicSload()` succeeds.
/// (compiler uses regular SLOAD on public slot — should work)
#[tokio::test(flavor = "multi_thread")]
async fn test_solidity_read_public_sload_succeeds() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PUBLIC,
        U256::from(123),
    )
    .await?;

    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PUBLIC_SLOAD).unwrap().into();
    let result = EthApiOverrideClient::<Block>::call(
        &client,
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(contract_addr)),
                input: TransactionInput { data: Some(read_calldata), ..Default::default() },
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }
        .into(),
        None,
        None,
        None,
    )
    .await
    .expect("Solidity readPublicSload() should succeed");

    assert_eq!(
        U256::from_be_slice(&result),
        U256::from(123),
        "readPublicSload() should return 123"
    );
    Ok(())
}

/// Test that Solidity-level `readPrivateSload()` succeeds.
/// (compiler uses CLOAD internally for suint256 types, so this passes)
#[tokio::test(flavor = "multi_thread")]
async fn test_solidity_read_private_succeeds() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_SLOAD).unwrap().into();
    let result = EthApiOverrideClient::<Block>::call(
        &client,
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(contract_addr)),
                input: TransactionInput { data: Some(read_calldata), ..Default::default() },
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }
        .into(),
        None,
        None,
        None,
    )
    .await
    .expect("Solidity readPrivateSload() should succeed (compiler uses CLOAD)");

    assert_eq!(U256::from_be_slice(&result), U256::from(42), "readPrivateSload() should return 42");
    Ok(())
}

// FlaggedStorageTestContract bytecode and selectors
const FLAGGED_STORAGE_TEST_BYTECODE: &[u8] = &hex!("6080604052348015600e575f5ffd5b506103048061001c5f395ff3fe608060405234801561000f575f5ffd5b5060043610610086575f3560e01c8063717d5de311610059578063717d5de3146100fe57806394193f111461011c5780639ad95ef81461013a578063ef5617921461015857610086565b806331845f7d1461008a578063420f38f8146100a65780634e0d898c146100c25780635d5b397f146100e0575b5f5ffd5b6100a4600480360381019061009f91906101f6565b610176565b005b6100c060048036038101906100bb9190610254565b61017f565b005b6100ca610189565b6040516100d7919061028e565b60405180910390f35b6100e8610192565b6040516100f5919061028e565b60405180910390f35b610106610197565b604051610113919061028e565b60405180910390f35b61012461019f565b604051610131919061028e565b60405180910390f35b6101426101aa565b60405161014f919061028e565b60405180910390f35b6101606101b6565b60405161016d919061028e565b60405180910390f35b805f8190555050565b8060018190b15050565b5f600154905090565b5f5481565b5f5f54905090565b5f5fb0805f5260205ff35b5f6001b0805f5260205ff35b5f6001b0905090565b5f5ffd5b5f819050919050565b6101d5816101c3565b81146101df575f5ffd5b50565b5f813590506101f0816101cc565b92915050565b5f6020828403121561020b5761020a6101bf565b5b5f610218848285016101e2565b91505092915050565b5f819050919050565b61023381610221565b811461023d575f5ffd5b50565b5f8135905061024e8161022a565b92915050565b5f60208284031215610269576102686101bf565b5b5f61027684828501610240565b91505092915050565b610288816101c3565b82525050565b5f6020820190506102a15f83018461027f565b9291505056fea2646970667358221220bed26217d42178260b773a5edf5b427f93dde38ce69f366f5ac8ace37b09e4fd64736f6c637829302e382e33312d646576656c6f702e323032352e31312e31322b636f6d6d69742e3637366264656363005a");
const FLAGGED_STORAGE_SET_PUBLIC: &str = "31845f7d"; // setPublic(uint256)
const FLAGGED_STORAGE_SET_PRIVATE: &str = "420f38f8"; // setPrivate(suint256)
const FLAGGED_STORAGE_READ_PUBLIC_SLOAD: &str = "717d5de3"; // readPublicSload()
const FLAGGED_STORAGE_READ_PRIVATE_SLOAD: &str = "ef561792"; // readPrivateSload()
const FLAGGED_STORAGE_READ_PRIVATE_SLOAD_RAW: &str = "4e0d898c"; // readPrivateSloadRaw()
const FLAGGED_STORAGE_READ_PRIVATE_CLOAD: &str = "9ad95ef8"; // readPrivateCload()
const FLAGGED_STORAGE_READ_PUBLIC_CLOAD: &str = "94193f11"; // readPublicCload()

// CLoadWarmLeak test contracts (no inline assembly):
//
//   * CLoadWarmPublicReader interprets slot 0 of the caller's storage as a public `mapping(uint256
//     => uint256)`; `read(k)` is therefore a standard `sload` of slot `keccak(k, 0)`.
//   * CLoadWarmLeak holds a shielded mapping at slot 0. Its `probe(reader, k)` performs a
//     confidential `cload` of `keccak(k, 0)` (`values[k]`) and then a standard `sload` of the fixed
//     slot `keccak(5, 0)` by delegatecalling `reader.read(5)`.
//
// The regression test asserts the combined cost is independent of `k`; if `cload`
// warmed the access set, `probe(reader, 5)` would be 2000 gas cheaper than
// `probe(reader, 6)` because only `k == 5` makes the two slots coincide.
//
// Solidity source (compiled with seismic ssolc 0.8.31, `--optimize`):
//   crates/seismic/node/tests/e2e/testdata/CLoadWarmLeak.sol
//
// The `cload` result is used (`v = uint256(c) + ...`) on purpose: if it is discarded
// the optimizer drops the `cload` entirely and the leak never reaches the bytecode.
const CLOAD_WARM_LEAK_TEST_BYTECODE: &[u8] = &hex!("6080604052348015600e575f5ffd5b5061024f8061001c5f395ff3fe608060405234801561000f575f5ffd5b5060043610610029575f3560e01c8063e357a6051461002d575b5f5ffd5b61004061003b36600461016c565b610052565b60405190815260200160405180910390f35b5f81815260208190526040808220b0905160056024820152829081906001600160a01b0387169060440160408051601f198184030181529181526020820180516001600160e01b031663ed2e5a9760e01b179052516100b191906101a1565b5f60405180830381855af49150503d805f81146100e9576040519150601f19603f3d011682016040523d82523d5f602084013e6100ee565b606091505b5091509150816101445760405162461bcd60e51b815260206004820152601a60248201527f7265616465722064656c656761746563616c6c206661696c6564000000000000604482015260640160405180910390fd5b8080602001905181019061015891906101b7565b61016290846101ce565b9695505050505050565b5f5f6040838503121561017d575f5ffd5b82356001600160a01b0381168114610193575f5ffd5b946020939093013593505050565b5f82518060208501845e5f920191825250919050565b5f602082840312156101c7575f5ffd5b5051919050565b808201808211156101ed57634e487b7160e01b5f52601160045260245ffd5b9291505056fea2646970667358221220abf7745955ceeade70d2e87a03ad2cf6283c067eff95eaf7bd3a1915df9ea47164736f6c637828302e382e33312d646576656c6f702e323032362e372e32382b636f6d6d69742e66643566333839630059");
const CLOAD_WARM_PUBLIC_READER_BYTECODE: &[u8] = &hex!("6080604052348015600e575f5ffd5b5060d180601a5f395ff3fe6080604052348015600e575f5ffd5b50600436106026575f3560e01c8063ed2e5a9714602a575b5f5ffd5b60396035366004605f565b604b565b60405190815260200160405180910390f35b5f8181526020819052604081205492915050565b5f60208284031215606e575f5ffd5b503591905056fea26469706673582212207624a694b8aa32164d62f99dbed16dabba4a5bfe2c043908b4c00dafe56590cc64736f6c637828302e382e33312d646576656c6f702e323032362e372e32382b636f6d6d69742e66643566333839630059");

sol! {
    interface CLoadWarmLeakProbe {
        function probe(address reader, uint256 k) external returns (uint256);
    }
}

/// Sends a plain (non-seismic) call to `CLoadWarmLeak.probe(reader, k)`, advances a
/// block, and returns the receipt's exact `gas_used`. Using real transactions (rather
/// than `eth_estimateGas`, which returns a gas limit found by binary search with a
/// ~1.5% early-stop tolerance) makes the warm/cold SLOAD delta exact.
async fn send_plain_cload_probe(
    node: &mut SeismicTestNode,
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
    contract_addr: Address,
    reader_addr: Address,
    k: u64,
) -> eyre::Result<u64> {
    let calldata = Bytes::from(
        CLoadWarmLeakProbe::probeCall { reader: reader_addr, k: U256::from(k) }.abi_encode(),
    );
    let tx_bytes = get_signed_call_tx_bytes(
        wallet.inner.clone(),
        get_nonce(client, wallet.inner.address()).await,
        chain_id,
        contract_addr,
        calldata,
    )
    .await;

    let tx_hash =
        EthApiOverrideClient::<Block>::send_raw_transaction(client, tx_bytes.into()).await.unwrap();
    node.advance_block().await?;

    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(client, tx_hash)
    .await
    .unwrap()
    .unwrap();
    assert!(receipt.status());
    Ok(receipt.gas_used())
}

/// Regression test: `cload` must not affect EIP-2929 warm/cold accounting for a later
/// standard `sload`. `CLoadWarmLeak.probe(reader, k)` performs a confidential load of
/// slot `keccak(k, 0)` and then a standard load of slot `keccak(5, 0)` (via a
/// delegatecall that reinterprets the same storage under a public mapping type). If
/// `cload` leaves the access set untouched, both probes cost exactly the same; if it
/// warms `k`, `probe(reader, 5)` becomes 2000 gas cheaper than `probe(reader, 6)` and
/// leaks whether the confidential target equals the probed slot.
///
/// Asserts the secure behavior (`probe(reader, 5) == probe(reader, 6)`). The two
/// probes differed by 2000 gas against seismic-revm revisions before `894ac536`, which
/// warmed the access set from `cload`/`cstore`; the pinned revision fixes that, so the
/// two probes must now cost exactly the same.
#[tokio::test(flavor = "multi_thread")]
async fn test_cload_does_not_warm_access_set() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    // Deploy the public reader whose `read(k)` performs a standard `sload` of slot
    // `keccak(k, 0)` when delegatecalled by `CLoadWarmLeak`.
    let reader_tx_hash = EthApiOverrideClient::<Block>::send_raw_transaction(
        &client,
        get_signed_deploy_tx_bytes(
            wallet.inner.clone(),
            get_nonce(&client, wallet.inner.address()).await,
            chain_id,
            Bytes::from_static(CLOAD_WARM_PUBLIC_READER_BYTECODE),
        )
        .await
        .into(),
    )
    .await
    .unwrap();
    node.advance_block().await?;

    let reader_receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(&client, reader_tx_hash)
    .await
    .unwrap()
    .unwrap();
    assert!(reader_receipt.status());
    let reader_addr = reader_receipt.contract_address.unwrap();

    let tx_hash = EthApiOverrideClient::<Block>::send_raw_transaction(
        &client,
        get_signed_deploy_tx_bytes(
            wallet.inner.clone(),
            get_nonce(&client, wallet.inner.address()).await,
            chain_id,
            Bytes::from_static(CLOAD_WARM_LEAK_TEST_BYTECODE),
        )
        .await
        .into(),
    )
    .await
    .unwrap();
    node.advance_block().await?;

    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(&client, tx_hash)
    .await
    .unwrap()
    .unwrap();
    assert!(receipt.status());
    let contract_addr = receipt.contract_address.unwrap();

    // Both probes carry the same calldata shape (selector + reader address + one
    // non-zero word), and `cload` is charged a flat rate regardless of `k`. So any
    // difference in the receipt's `gas_used` can only come from `cload` mutating the
    // EIP-2929 access set. If `cload` is side-effect free, the two calls cost exactly
    // the same.
    let warm = send_plain_cload_probe(
        &mut node,
        &client,
        chain_id,
        &wallet,
        contract_addr,
        reader_addr,
        5,
    )
    .await?;
    let cold = send_plain_cload_probe(
        &mut node,
        &client,
        chain_id,
        &wallet,
        contract_addr,
        reader_addr,
        6,
    )
    .await?;
    println!("CLOAD probe gas_used: probe(5)={warm}, probe(6)={cold}");

    assert_eq!(cold, warm, "CLOAD must not warm the access set: probe(5)={warm}, probe(6)={cold}");

    Ok(())
}

const fn get_encryption_precompiles_contracts() -> Bytes {
    Bytes::from_static(&hex!("6080604052348015600e575f5ffd5b50335f5f6101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff160217905550610dce8061005b5f395ff3fe608060405234801561000f575f5ffd5b506004361061004a575f3560e01c806328696e361461004e5780638da5cb5b1461006a578063a061904014610088578063ce75255b146100a4575b5f5ffd5b61006860048036038101906100639190610687565b6100d4565b005b61007261019a565b60405161007f9190610711565b60405180910390f35b6100a2600480360381019061009d919061075d565b6101be565b005b6100be60048036038101906100b991906107c9565b610256565b6040516100cb9190610896565b60405180910390f35b5f6100dd610412565b90505f61012d8285858080601f0160208091040260200160405190810160405280939291908181526020018383808284375f81840152601f19601f820116905080830192505050505050506104f5565b9050816bffffffffffffffffffffffff167f093a34a48cc07b4bf1355d9c15ec71077c85342d872753188302f99341f961008260405160200161017091906108f0565b60405160208183030381529060405260405161018c9190610896565b60405180910390a250505050565b5f5f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff1681565b5f5f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff163373ffffffffffffffffffffffffffffffffffffffff161461024c576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161024390610986565b60405180910390fd5b8060018190b15050565b60605f5f9054906101000a900473ffffffffffffffffffffffffffffffffffffffff1673ffffffffffffffffffffffffffffffffffffffff163373ffffffffffffffffffffffffffffffffffffffff16146102e6576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016102dd90610986565b60405180910390fd5b5f838390501161032b576040517f08c379a0000000000000000000000000000000000000000000000000000000008152600401610322906109ee565b60405180910390fd5b5f606790505f6001b086868660405160200161034a9493929190610a92565b60405160208183030381529060405290505f5f8373ffffffffffffffffffffffffffffffffffffffff168360405161038291906108f0565b5f60405180830381855afa9150503d805f81146103ba576040519150601f19603f3d011682016040523d82523d5f602084013e6103bf565b606091505b509150915081610404576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016103fb90610b3c565b60405180910390fd5b809450505050509392505050565b5f5f606490505f5f8273ffffffffffffffffffffffffffffffffffffffff1660206040516020016104439190610b9d565b60405160208183030381529060405260405161045f91906108f0565b5f60405180830381855afa9150503d805f8114610497576040519150601f19603f3d011682016040523d82523d5f602084013e61049c565b606091505b5091509150816104e1576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016104d890610c01565b60405180910390fd5b5f60208201519050805f1c94505050505090565b60605f606690505f6001b0858560405160200161051493929190610c1f565b60405160208183030381529060405290505f5f8373ffffffffffffffffffffffffffffffffffffffff168360405161054c91906108f0565b5f60405180830381855afa9150503d805f8114610584576040519150601f19603f3d011682016040523d82523d5f602084013e610589565b606091505b5091509150816105ce576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016105c590610cc7565b60405180910390fd5b5f815111610611576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161060890610d55565b60405180910390fd5b8094505050505092915050565b5f5ffd5b5f5ffd5b5f5ffd5b5f5ffd5b5f5ffd5b5f5f83601f84011261064757610646610626565b5b8235905067ffffffffffffffff8111156106645761066361062a565b5b6020830191508360018202830111156106805761067f61062e565b5b9250929050565b5f5f6020838503121561069d5761069c61061e565b5b5f83013567ffffffffffffffff8111156106ba576106b9610622565b5b6106c685828601610632565b92509250509250929050565b5f73ffffffffffffffffffffffffffffffffffffffff82169050919050565b5f6106fb826106d2565b9050919050565b61070b816106f1565b82525050565b5f6020820190506107245f830184610702565b92915050565b5f819050919050565b61073c8161072a565b8114610746575f5ffd5b50565b5f8135905061075781610733565b92915050565b5f602082840312156107725761077161061e565b5b5f61077f84828501610749565b91505092915050565b5f6bffffffffffffffffffffffff82169050919050565b6107a881610788565b81146107b2575f5ffd5b50565b5f813590506107c38161079f565b92915050565b5f5f5f604084860312156107e0576107df61061e565b5b5f6107ed868287016107b5565b935050602084013567ffffffffffffffff81111561080e5761080d610622565b5b61081a86828701610632565b92509250509250925092565b5f81519050919050565b5f82825260208201905092915050565b8281835e5f83830152505050565b5f601f19601f8301169050919050565b5f61086882610826565b6108728185610830565b9350610882818560208601610840565b61088b8161084e565b840191505092915050565b5f6020820190508181035f8301526108ae818461085e565b905092915050565b5f81905092915050565b5f6108ca82610826565b6108d481856108b6565b93506108e4818560208601610840565b80840191505092915050565b5f6108fb82846108c0565b915081905092915050565b5f82825260208201905092915050565b7f4f6e6c79206f776e65722063616e2063616c6c20746869732066756e6374696f5f8201527f6e00000000000000000000000000000000000000000000000000000000000000602082015250565b5f610970602183610906565b915061097b82610916565b604082019050919050565b5f6020820190508181035f83015261099d81610964565b9050919050565b7f436970686572746578742063616e6e6f7420626520656d7074790000000000005f82015250565b5f6109d8601a83610906565b91506109e3826109a4565b602082019050919050565b5f6020820190508181035f830152610a05816109cc565b9050919050565b5f819050919050565b610a26610a218261072a565b610a0c565b82525050565b5f8160a01b9050919050565b5f610a4282610a2c565b9050919050565b610a5a610a5582610788565b610a38565b82525050565b828183375f83830152505050565b5f610a7983856108b6565b9350610a86838584610a60565b82840190509392505050565b5f610a9d8287610a15565b602082019150610aad8286610a49565b600c82019150610abe828486610a6e565b915081905095945050505050565b7f414553206465637279707420707265636f6d70696c652063616c6c206661696c5f8201527f6564000000000000000000000000000000000000000000000000000000000000602082015250565b5f610b26602283610906565b9150610b3182610acc565b604082019050919050565b5f6020820190508181035f830152610b5381610b1a565b9050919050565b5f63ffffffff82169050919050565b5f8160e01b9050919050565b5f610b7f82610b69565b9050919050565b610b97610b9282610b5a565b610b75565b82525050565b5f610ba88284610b86565b60048201915081905092915050565b7f524e4720507265636f6d70696c652063616c6c206661696c65640000000000005f82015250565b5f610beb601a83610906565b9150610bf682610bb7565b602082019050919050565b5f6020820190508181035f830152610c1881610bdf565b9050919050565b5f610c2a8286610a15565b602082019150610c3a8285610a49565b600c82019150610c4a82846108c0565b9150819050949350505050565b7f41455320656e637279707420707265636f6d70696c652063616c6c206661696c5f8201527f6564000000000000000000000000000000000000000000000000000000000000602082015250565b5f610cb1602283610906565b9150610cbc82610c57565b604082019050919050565b5f6020820190508181035f830152610cde81610ca5565b9050919050565b7f456e6372797074696f6e2063616c6c2072657475726e6564206e6f206f7574705f8201527f7574000000000000000000000000000000000000000000000000000000000000602082015250565b5f610d3f602283610906565b9150610d4a82610ce5565b604082019050919050565b5f6020820190508181035f830152610d6c81610d33565b905091905056fea2646970667358221220cdc3edd7891930a1ad58becbe2b3f7679ecfc78a3b1f8a803d4c381c8318287864736f6c637827302e382e32382d63692e323032342e31312e342b636f6d6d69742e32306261666332392e6d6f640058"))
}

fn get_input_data(selector: &str, value: B256) -> Bytes {
    let selector_bytes: Vec<u8> = hex::decode(&selector[0..8]).expect("Invalid selector");
    let value_bytes: Bytes = value.into();
    let mut input_data = Vec::new();
    input_data.extend_from_slice(&selector_bytes);
    input_data.extend_from_slice(&value_bytes);
    input_data.into()
}

fn concat_input_data(selector: &str, value: Bytes) -> Bytes {
    let selector_bytes: Vec<u8> = hex::decode(&selector[0..8]).expect("Invalid selector");
    let value_bytes: Bytes = value;
    let mut input_data = Vec::new();
    input_data.extend_from_slice(&selector_bytes);
    input_data.extend_from_slice(&value_bytes);
    input_data.into()
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_rejects_code_override() -> eyre::Result<()> {
    let (_node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let victim_addr = Address::from_hex("0x0000000000000000000000000000000000001234").unwrap();

    let mut state_overrides = StateOverride::default();
    state_overrides.insert(
        victim_addr,
        AccountOverride {
            code: Some(Bytes::from_static(&hex!(
                "7f0000000000000000000000000000000000000000000000000000000000000001b060005260206000f3"
            ))),
            ..Default::default()
        },
    );

    let result = EthApiOverrideClient::<Block>::call(
        &client,
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(victim_addr)),
                gas: Some(1_000_000),
                chain_id: Some(chain_id),
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }
        .into(),
        None,
        Some(state_overrides),
        None,
    )
    .await;

    match &result {
        Ok(output) => panic!(
            "eth_call with code override should be rejected, but got Ok: 0x{}",
            hex::encode(output)
        ),
        Err(e) => {
            let err_msg = e.to_string();
            assert!(
                err_msg.to_lowercase().contains("code overrides are not permitted"),
                "Expected code override rejection error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_estimate_gas_rejects_code_override() -> eyre::Result<()> {
    let (_node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let victim_addr = Address::from_hex("0x0000000000000000000000000000000000001234").unwrap();

    let mut state_overrides = StateOverride::default();
    state_overrides.insert(
        victim_addr,
        AccountOverride {
            code: Some(Bytes::from_static(&hex!("6001b060005260206000f3"))),
            ..Default::default()
        },
    );

    let result = EthApiOverrideClient::<Block>::estimate_gas(
        &client,
        SeismicCallRequest::TransactionRequest(SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(victim_addr)),
                gas: Some(1_000_000),
                chain_id: Some(chain_id),
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }),
        None,
        Some(state_overrides),
    )
    .await;

    match &result {
        Ok(gas) => {
            panic!("eth_estimateGas with code override should be rejected, but got Ok: {gas}")
        }
        Err(e) => {
            let err_msg = e.to_string();
            assert!(
                err_msg.to_lowercase().contains("code overrides are not permitted"),
                "Expected code override rejection error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_simulate_v1_rejects_code_override() -> eyre::Result<()> {
    let (_node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let victim_addr = Address::from_hex("0x0000000000000000000000000000000000001234").unwrap();

    let mut state_overrides = StateOverride::default();
    state_overrides.insert(
        victim_addr,
        AccountOverride {
            code: Some(Bytes::from_static(&hex!("6001b060005260206000f3"))),
            ..Default::default()
        },
    );

    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        get_nonce(&client, wallet.inner.address()).await,
        TxKind::Call(victim_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
        get_recent_block_hash(&client).await,
    )
    .await;

    let block_with_code_override = SimBlock {
        block_overrides: None,
        state_overrides: Some(state_overrides),
        calls: vec![SeismicCallRequest::Bytes(tx_bytes)],
    };

    let simulate_payload = SimulatePayload::<SeismicCallRequest> {
        block_state_calls: vec![block_with_code_override],
        trace_transfers: false,
        validation: false,
        return_full_transactions: false,
    };

    let result = EthApiOverrideClient::<Block>::simulate_v1(&client, simulate_payload, None).await;

    match &result {
        Ok(_) => panic!("eth_simulateV1 with code override should be rejected"),
        Err(e) => {
            let err_msg = e.to_string();
            assert!(
                err_msg.to_lowercase().contains("code overrides are not permitted"),
                "Expected code override rejection error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

/// The account seeded with Anvil key #6 has zero native balance and is funded with SUSDC by
/// explicit bootstrap.
pub(super) fn token_only_signer() -> PqSigner {
    PqSigner::from_seed(&hex!("92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e"))
        .expect("test key or signature")
}

/// `gas_price` is not part of the seismic-encrypted envelope, so mutating it post-encryption is
/// safe.
async fn get_signed_seismic_tx_bytes_with_gas_price(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
    gas_price: u128,
) -> Bytes {
    let mut tx = get_unsigned_seismic_call_request(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
    )
    .await;
    tx.inner.gas_price = Some(gas_price);
    let signed = sign_tx(sk_wallet.clone(), tx).await;
    <SeismicTxEnvelope as Encodable2718>::encoded_2718(&signed).into()
}

#[tokio::test(flavor = "multi_thread")]
async fn test_registered_susdc_only_eth_call_signed_bytes() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks, token) = setup_susdc_test_node().await?;
    let (contract_addr, recent_block_hash) =
        rpc_test_deploy_contract(&mut node, &client, chain_id, &wallet).await?;

    let signer = token_only_signer();
    let nonce = get_nonce(&client, signer.address()).await;
    let output = EthApiOverrideClient::<Block>::call(
        &client,
        get_signed_seismic_call_bytes(
            &signer,
            get_nonce(&client, signer.address()).await,
            TxKind::Call(contract_addr),
            chain_id,
            ContractTestContext::get_is_odd_input_plaintext(),
            recent_block_hash,
        )
        .await
        .into(),
        None,
        None,
        None,
    )
    .await
    .expect("eth_call must honor USDC balance for caller_gas_allowance");

    let metadata = get_signed_read_seismic_metadata(
        signer.address(),
        chain_id,
        nonce,
        TxKind::Call(contract_addr),
        U256::ZERO,
        recent_block_hash,
    );
    assert_eq!(
        U256::from_be_slice(
            &client_decrypt(metadata, &output).expect("authenticated call response decrypts")
        ),
        U256::ZERO
    );
    assert_eq!(token.balance_at(&node, signer.address())?, (token.funded_amount, true));
    Ok(())
}

/// Simulate a token-funded authenticated call against the real registry and minted balances;
/// simulation must not persist any fee debits to the canonical token state.
#[tokio::test(flavor = "multi_thread")]
async fn test_registered_susdc_only_eth_simulate_v1() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks, token) = setup_susdc_test_node().await?;
    let (contract_addr, recent_block_hash) =
        rpc_test_deploy_contract(&mut node, &client, chain_id, &wallet).await?;

    let signer = token_only_signer();
    let tx_bytes = get_signed_seismic_call_bytes(
        &signer,
        get_nonce(&client, signer.address()).await,
        TxKind::Call(contract_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
        recent_block_hash,
    )
    .await;

    let payload = SimulatePayload::<SeismicCallRequest> {
        block_state_calls: vec![SimBlock {
            block_overrides: None,
            state_overrides: None,
            calls: vec![SeismicCallRequest::Bytes(tx_bytes)],
        }],
        trace_transfers: false,
        validation: false,
        return_full_transactions: false,
    };

    let result = EthApiOverrideClient::<Block>::simulate_v1(&client, payload, None)
        .await
        .expect("simulate_v1 must succeed for a registered SUSDC-only wallet");
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].calls.len(), 1);
    assert!(result[0].calls[0].status, "the actual simulated call must succeed");
    assert_eq!(token.balance_at(&node, signer.address())?, (token.funded_amount, true));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_simulate_v1_full_transactions_keep_signed_read_calldata_encrypted() -> eyre::Result<()>
{
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let block_hash = get_recent_block_hash(&client).await;
    let set_private_calldata =
        get_input_data(FLAGGED_STORAGE_SET_PRIVATE, B256::from(U256::from(99)));
    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        get_nonce(&client, wallet.inner.address()).await,
        TxKind::Call(contract_addr),
        chain_id,
        set_private_calldata.clone(),
        block_hash,
    )
    .await;

    let payload = SimulatePayload::<SeismicCallRequest> {
        block_state_calls: vec![SimBlock {
            block_overrides: None,
            state_overrides: None,
            calls: vec![SeismicCallRequest::Bytes(tx_bytes)],
        }],
        trace_transfers: false,
        validation: false,
        return_full_transactions: true,
    };

    // Simulated signed reads keep their Seismic envelope (type 0x4a, seismic elements and
    // the signed gas-payment selector), so full transactions must be decoded with the Seismic
    // block response type rather than the Ethereum-only one.
    type SeismicRpcBlock = alloy_rpc_types::Block<alloy_rpc_types::Transaction<SeismicTxEnvelope>>;
    let mut result = EthApiOverrideClient::<SeismicRpcBlock>::simulate_v1(&client, payload, None)
        .await
        .expect("simulate_v1 must succeed for signed encrypted calldata");
    assert_eq!(result.len(), 1, "expected one simulated block");

    let simulated_block = result.remove(0);
    assert_eq!(simulated_block.calls.len(), 1, "expected one simulated call result");

    let returned_transactions_root = simulated_block.inner.header.transactions_root;
    let mut transactions = simulated_block.inner.into_transactions_vec();
    assert_eq!(transactions.len(), 1, "return_full_transactions should return full tx objects");

    let returned_tx = transactions.remove(0);
    let SeismicTxEnvelope::Seismic(seismic_tx) = returned_tx.inner.inner() else {
        panic!("simulateV1 must return the signed read as a Seismic transaction");
    };
    assert!(seismic_tx.tx().seismic_elements.signed_read, "signed-read flag must be preserved");
    assert_eq!(
        seismic_tx.tx().gas_payment,
        seismic_alloy_consensus::GasPayment::Auto,
        "the signed gas-payment selector must reach the simulated transaction"
    );
    let returned_input = returned_tx.input();
    assert_ne!(
        returned_input, &set_private_calldata,
        "simulateV1 full transaction input leaked decrypted signed-read calldata"
    );
    // The wallet signs with ML-DSA-65, so the simulated transaction carries a placeholder
    // ML-DSA-65 signature, which the response redacts to the zero sentinels like every other
    // transaction object. Its hash and the block's transaction root are those of the
    // transaction with that placeholder, over the restored ciphertext input.
    let simulated_tx = SeismicTransactionSigned::new_unhashed(
        SeismicTypedTransaction::Seismic(seismic_tx.tx().clone()),
        SeismicSignature::dummy_ml_dsa65(),
    );
    let returned_hash = TransactionResponse::tx_hash(&returned_tx);
    assert_eq!(
        returned_hash,
        *simulated_tx.tx_hash(),
        "simulateV1 full transaction hash should match the restored ciphertext input"
    );
    let recomputed_transactions_root =
        calculate_transaction_root(std::slice::from_ref(&simulated_tx));
    assert_eq!(
        returned_transactions_root, recomputed_transactions_root,
        "simulateV1 transaction root should match the restored ciphertext transaction"
    );

    Ok(())
}

// RevertLeak test contract: reverts with a decimal-formatted private (`suint256`) value baked
// into the revert reason string, simulating a contract author accidentally leaking a private
// value via a custom revert (e.g. `revert InsufficientBalance(actualBalance)`).
//
// Solidity source (compiled with seismic solc, evm-version=mercury):
//
//   contract RevertLeak {
//       suint256 private secret;
//       function setSecret(suint256 value) public { secret = value; }
//       function revertWithSecret() public view {
//           uint256 revealed = uint256(secret);
//           revert(string(abi.encodePacked("secret=", toString(revealed))));
//       }
//       function toString(uint256 value) internal pure returns (string memory) { ... }
//   }
const REVERT_LEAK_DEPLOY_BYTECODE: &[u8] = &hex!("6080604052348015600e575f5ffd5b506105e78061001c5f395ff3fe608060405234801561000f575f5ffd5b5060043610610034575f3560e01c80638987b12814610038578063e0f7bec414610054575b5f5ffd5b610052600480360381019061004d9190610260565b61005e565b005b61005c610067565b005b805f8190b15050565b5f5fb09050610075816100d0565b6040516020016100859190610327565b6040516020818303038152906040526040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016100c791906103a0565b60405180910390fd5b60605f8203610116576040518060400160405280600181526020017f30000000000000000000000000000000000000000000000000000000000000008152509050610224565b5f8290505f5b5f821461014557808061012e906103f6565b915050600a8261013e919061046a565b915061011c565b5f8167ffffffffffffffff8111156101605761015f61049a565b5b6040519080825280601f01601f1916602001820160405280156101925781602001600182028036833780820191505090505b5090505b5f851461021d576001826101aa91906104c7565b9150600a856101b991906104fa565b60306101c5919061052a565b60f81b8183815181106101db576101da61055d565b5b60200101907effffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff191690815f1a905350600a85610216919061046a565b9450610196565b8093505050505b919050565b5f5ffd5b5f819050919050565b61023f8161022d565b8114610249575f5ffd5b50565b5f8135905061025a81610236565b92915050565b5f6020828403121561027557610274610229565b5b5f6102828482850161024c565b91505092915050565b5f81905092915050565b7f7365637265743d000000000000000000000000000000000000000000000000005f82015250565b5f6102c960078361028b565b91506102d482610295565b600782019050919050565b5f81519050919050565b8281835e5f83830152505050565b5f610301826102df565b61030b818561028b565b935061031b8185602086016102e9565b80840191505092915050565b5f610331826102bd565b915061033d82846102f7565b915081905092915050565b5f82825260208201905092915050565b5f601f19601f8301169050919050565b5f610372826102df565b61037c8185610348565b935061038c8185602086016102e9565b61039581610358565b840191505092915050565b5f6020820190508181035f8301526103b88184610368565b905092915050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601160045260245ffd5b5f819050919050565b5f610400826103ed565b91507fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8203610432576104316103c0565b5b600182019050919050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601260045260245ffd5b5f610474826103ed565b915061047f836103ed565b92508261048f5761048e61043d565b5b828204905092915050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52604160045260245ffd5b5f6104d1826103ed565b91506104dc836103ed565b92508282039050818111156104f4576104f36103c0565b5b92915050565b5f610504826103ed565b915061050f836103ed565b92508261051f5761051e61043d565b5b828206905092915050565b5f610534826103ed565b915061053f836103ed565b9250828201905080821115610557576105566103c0565b5b92915050565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52603260045260245ffdfea2646970667358221220efc2a5dedbd6d373c0639d2ee3f210d4206d14702d22025bd9da8b583389b2f664736f6c637829302e382e33312d646576656c6f702e323032352e31312e31322b636f6d6d69742e3464313362633133005a");
const REVERT_LEAK_SET_SECRET: &str = "8987b128"; // setSecret(suint256)
const REVERT_LEAK_REVERT_WITH_SECRET: &str = "e0f7bec4"; // revertWithSecret()

/// Deploy the `RevertLeak` test contract and set its private `secret` field via a signed
/// (encrypted) seismic write transaction, returning the contract address.
async fn revert_leak_deploy_and_set_secret(
    node: &mut SeismicTestNode,
    client: &jsonrpsee::http_client::HttpClient,
    chain_id: u64,
    wallet: &Wallet,
    secret: U256,
) -> eyre::Result<Address> {
    let tx_hash = EthApiOverrideClient::<Block>::send_raw_transaction(
        client,
        get_signed_deploy_tx_bytes(
            wallet.inner.clone(),
            get_nonce(client, wallet.inner.address()).await,
            chain_id,
            Bytes::from_static(REVERT_LEAK_DEPLOY_BYTECODE),
        )
        .await
        .into(),
    )
    .await
    .unwrap();
    node.advance_block().await?;

    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(client, tx_hash)
    .await
    .unwrap()
    .unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    assert!(receipt.status());

    let block_hash = get_recent_block_hash(client).await;
    let set_data = get_input_data(REVERT_LEAK_SET_SECRET, B256::from(secret));
    EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::send_raw_transaction(
        client,
        get_signed_seismic_tx_bytes(
            &wallet.inner,
            get_nonce(client, wallet.inner.address()).await,
            TxKind::Call(contract_addr),
            chain_id,
            set_data,
            block_hash,
        )
        .await,
    )
    .await
    .unwrap();
    node.advance_block().await?;

    Ok(contract_addr)
}

/// `eth_call`: a signed (encrypted) read that reverts must not leak the private value embedded
/// in the revert reason in cleartext. The signer proved possession of the decryption key by
/// submitting a signed request, so revert output deserves the same encryption guarantee as a
/// successful return value.
///
/// Regression test for an audit finding: `eth_call` needs to encrypt revert data if it exists.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_signed_read_revert_leaks_private_data() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let secret = U256::from(1337);
    let contract_addr =
        revert_leak_deploy_and_set_secret(&mut node, &client, chain_id, &wallet, secret).await?;

    let block_hash = get_recent_block_hash(&client).await;
    let revert_calldata: Bytes = hex::decode(REVERT_LEAK_REVERT_WITH_SECRET).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        TxKind::Call(contract_addr),
        chain_id,
        revert_calldata,
        block_hash,
    )
    .await;

    let result =
        EthApiOverrideClient::<Block>::call(&client, tx_bytes.into(), None, None, None).await;

    let err = result.expect_err("revertWithSecret() must revert");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains(&secret.to_string()),
        "eth_call leaked private value {secret} in signed-read revert message: {err_msg}"
    );
    Ok(())
}

/// `eth_callMany`: same leak as `eth_call`, but via the bundled path — the per-call `error`
/// string in `EthCallResponse` embeds the decoded revert reason in cleartext for signed reads.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_many_signed_read_revert_leaks_private_data() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let secret = U256::from(2024);
    let contract_addr =
        revert_leak_deploy_and_set_secret(&mut node, &client, chain_id, &wallet, secret).await?;

    let block_hash = get_recent_block_hash(&client).await;
    let revert_calldata: Bytes = hex::decode(REVERT_LEAK_REVERT_WITH_SECRET).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        TxKind::Call(contract_addr),
        chain_id,
        revert_calldata,
        block_hash,
    )
    .await;

    let bundle = Bundle::from(vec![SeismicCallRequest::Bytes(tx_bytes)]);
    let mut results = EthApiOverrideClient::<Block>::call_many(&client, vec![bundle], None, None)
        .await
        .expect("callMany RPC call should return per-call results, not a top-level error");

    assert_eq!(results.len(), 1, "expected one bundle result");
    let mut bundle_results = results.remove(0);
    assert_eq!(bundle_results.len(), 1, "expected one call result");
    let call_result = bundle_results.remove(0);

    let err_msg =
        call_result.error.expect("revertWithSecret() must produce a per-call error via callMany");
    assert!(
        !err_msg.contains(&secret.to_string()),
        "eth_callMany leaked private value {secret} in signed-read revert message: {err_msg}"
    );

    // The error string carries the encrypted revert output as hex; the signer must be able to
    // decrypt it and recover the plaintext revert reason.
    let ciphertext_hex = err_msg
        .strip_prefix("execution reverted: 0x")
        .expect("signed-read revert error should embed the encrypted revert output");
    let ciphertext: Bytes = hex::decode(ciphertext_hex).unwrap().into();
    let metadata = get_signed_read_seismic_metadata(
        wallet.inner.address(),
        chain_id,
        nonce,
        TxKind::Call(contract_addr),
        U256::ZERO,
        block_hash,
    );
    let decrypted = client_decrypt(metadata, &ciphertext).unwrap();
    let reason = alloy_sol_types::RevertReason::decode(&decrypted)
        .expect("decrypted revert output should decode")
        .to_string();
    assert!(
        reason.contains(&format!("secret={secret}")),
        "decrypted revert reason should contain the secret, got: {reason}"
    );
    Ok(())
}

/// `eth_estimateGas`: same leak — a signed read that would revert on execution surfaces the
/// decoded revert reason (with the private value embedded) in cleartext.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_estimate_gas_signed_read_revert_leaks_private_data() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let secret = U256::from(5551234);
    let contract_addr =
        revert_leak_deploy_and_set_secret(&mut node, &client, chain_id, &wallet, secret).await?;

    let block_hash = get_recent_block_hash(&client).await;
    let revert_calldata: Bytes = hex::decode(REVERT_LEAK_REVERT_WITH_SECRET).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        TxKind::Call(contract_addr),
        chain_id,
        revert_calldata,
        block_hash,
    )
    .await;

    let result =
        EthApiOverrideClient::<Block>::estimate_gas(&client, tx_bytes.into(), None, None).await;

    let err = result.expect_err("revertWithSecret() must revert during gas estimation");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains(&secret.to_string()),
        "eth_estimateGas leaked private value {secret} in signed-read revert message: {err_msg}"
    );
    Ok(())
}

/// `eth_simulateV1`: the per-call `error.message` for a signed-read revert embeds the decoded
/// revert reason in cleartext, independent of `return_data` (which is already re-encrypted).
#[tokio::test(flavor = "multi_thread")]
async fn test_simulate_v1_signed_read_revert_message_leaks_private_data() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let secret = U256::from(9988776);
    let contract_addr =
        revert_leak_deploy_and_set_secret(&mut node, &client, chain_id, &wallet, secret).await?;

    let block_hash = get_recent_block_hash(&client).await;
    let revert_calldata: Bytes = hex::decode(REVERT_LEAK_REVERT_WITH_SECRET).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        TxKind::Call(contract_addr),
        chain_id,
        revert_calldata,
        block_hash,
    )
    .await;

    let payload = SimulatePayload::<SeismicCallRequest> {
        block_state_calls: vec![SimBlock {
            block_overrides: None,
            state_overrides: None,
            calls: vec![SeismicCallRequest::Bytes(tx_bytes)],
        }],
        trace_transfers: false,
        validation: false,
        return_full_transactions: false,
    };

    let mut result = EthApiOverrideClient::<Block>::simulate_v1(&client, payload, None)
        .await
        .expect("simulate_v1 must succeed at the top level even if the call reverts");
    assert_eq!(result.len(), 1, "expected one simulated block");

    let simulated_block = result.remove(0);
    assert_eq!(simulated_block.calls.len(), 1, "expected one simulated call result");
    let call_result = &simulated_block.calls[0];

    assert!(!call_result.status, "revertWithSecret() call should not succeed");
    let err_msg = call_result
        .error
        .as_ref()
        .expect("revertWithSecret() must produce a SimulateError")
        .message
        .clone();
    assert!(
        !err_msg.contains(&secret.to_string()),
        "eth_simulateV1 leaked private value {secret} in signed-read revert message: {err_msg}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_registered_susdc_only_eth_estimate_gas_typed_data() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks, token) = setup_susdc_test_node().await?;
    let (contract_addr, recent_block_hash) =
        rpc_test_deploy_contract(&mut node, &client, chain_id, &wallet).await?;

    let signer = token_only_signer();
    let typed = get_signed_seismic_call_typed_data(
        &signer,
        get_nonce(&client, signer.address()).await,
        TxKind::Call(contract_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
        recent_block_hash,
    )
    .await;

    let gas = EthApiOverrideClient::<Block>::estimate_gas(&client, typed.into(), None, None)
        .await
        .expect("estimate_gas via typed-data must honor registered SUSDC balance");
    assert!(gas > U256::ZERO);
    assert_eq!(token.balance_at(&node, signer.address())?, (token.funded_amount, true));
    Ok(())
}

/// 1000 USDC × 10^12 = 10^21 wei cap; `gas_price` = 10^18 → allowance 1000 gas, below 21000 floor.
#[tokio::test(flavor = "multi_thread")]
async fn test_registered_susdc_only_insufficient_balance_high_gas_price() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks, token) = setup_susdc_test_node().await?;
    let (contract_addr, recent_block_hash) =
        rpc_test_deploy_contract(&mut node, &client, chain_id, &wallet).await?;

    let signer = token_only_signer();
    let bytes = get_signed_seismic_tx_bytes_with_gas_price(
        &signer,
        get_nonce(&client, signer.address()).await,
        TxKind::Call(contract_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
        recent_block_hash,
        1_000_000_000_000_000_000u128,
    )
    .await;

    let result =
        EthApiOverrideClient::<Block>::estimate_gas(&client, bytes.into(), None, None).await;
    assert!(result.is_err(), "got {result:?}");
    assert_eq!(token.balance_at(&node, signer.address())?, (token.funded_amount, true));
    Ok(())
}

/// Estimate, sign and mine a real SUSDC transfer, including actual Shielded balance movement
/// and token gas charging from a native-zero holder. The old empty-code fixture is gone.
#[tokio::test(flavor = "multi_thread")]
async fn test_registered_susdc_only_transfer_e2e() -> eyre::Result<()> {
    let (mut node, client, chain_id, _wallet, _tasks, token) = setup_susdc_test_node().await?;
    let signer = token_only_signer();
    let recipient = Address::from_hex("0xaFD9e07a4955cB2E27a6DB7E2b55b05B4D928BD8").unwrap();
    let amount = U256::from(1_000_000u64);
    let plaintext: Bytes =
        super::common::gas_tokens::transferCall { to: recipient, amount }.abi_encode().into();
    let before = token.balance_at(&node, signer.address())?;
    assert_eq!(before, (token.funded_amount, true));
    assert_eq!(token.balance_at(&node, recipient)?.0, U256::ZERO);
    let recent = get_recent_block_hash(&client).await;
    let nonce = get_nonce(&client, signer.address()).await;
    let estimate_bytes = get_signed_seismic_call_bytes(
        &signer,
        nonce,
        TxKind::Call(token.token),
        chain_id,
        plaintext.clone(),
        recent,
    )
    .await;
    let signed_bytes = get_signed_seismic_tx_bytes(
        &signer,
        nonce,
        TxKind::Call(token.token),
        chain_id,
        plaintext,
        recent,
    )
    .await;
    let estimate =
        EthApiOverrideClient::<Block>::estimate_gas(&client, estimate_bytes.into(), None, None)
            .await?;
    assert!(estimate > U256::from(21_000 + TX_SIGNATURE_GAS), "real transfer code must execute");
    assert_eq!(
        token.balance_at(&node, signer.address())?,
        before,
        "estimation must not persist changes"
    );
    let tx_hash =
        EthApiOverrideClient::<Block>::send_raw_transaction(&client, signed_bytes.into()).await?;
    node.advance_block().await?;
    let receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(&client, tx_hash)
    .await?
    .unwrap();
    assert!(receipt.status());
    let fee = token.fee_units(&FixtureReceipt {
        gas_used: U256::from(receipt.gas_used()),
        effective_gas_price: U256::from(receipt.effective_gas_price()),
        contract_address: receipt.contract_address,
    });
    assert_eq!(token.balance_at(&node, signer.address())?, (before.0 - amount - fee, true));
    assert_eq!(token.balance_at(&node, recipient)?, (amount, true));
    assert_eq!(
        EthApiOverrideClient::<Block>::get_balance(&client, signer.address(), None, Some(true))
            .await?,
        U256::ZERO
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_rejects_storage_override() -> eyre::Result<()> {
    let (_node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let victim_addr = Address::from_hex("0x0000000000000000000000000000000000001234").unwrap();

    let storage: alloy_primitives::map::B256HashMap<B256> =
        std::iter::once((B256::ZERO, B256::from(U256::from(1)))).collect();

    let mut state_overrides = StateOverride::default();
    state_overrides
        .insert(victim_addr, AccountOverride { state_diff: Some(storage), ..Default::default() });

    let result = EthApiOverrideClient::<Block>::call(
        &client,
        SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(victim_addr)),
                gas: Some(1_000_000),
                chain_id: Some(chain_id),
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }
        .into(),
        None,
        Some(state_overrides),
        None,
    )
    .await;

    match &result {
        Ok(output) => panic!(
            "eth_call with storage override should be rejected, but got Ok: 0x{}",
            hex::encode(output)
        ),
        Err(e) => {
            let err_msg = e.to_string();
            assert!(
                err_msg.to_lowercase().contains("storage overrides are not permitted"),
                "Expected storage override rejection error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_estimate_gas_rejects_storage_override() -> eyre::Result<()> {
    let (_node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let victim_addr = Address::from_hex("0x0000000000000000000000000000000000001234").unwrap();

    let storage: alloy_primitives::map::B256HashMap<B256> =
        std::iter::once((B256::ZERO, B256::from(U256::from(1)))).collect();

    let mut state_overrides = StateOverride::default();
    state_overrides
        .insert(victim_addr, AccountOverride { state_diff: Some(storage), ..Default::default() });

    let result = EthApiOverrideClient::<Block>::estimate_gas(
        &client,
        SeismicCallRequest::TransactionRequest(SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(victim_addr)),
                gas: Some(1_000_000),
                chain_id: Some(chain_id),
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        }),
        None,
        Some(state_overrides),
    )
    .await;

    match &result {
        Ok(gas) => {
            panic!("eth_estimateGas with storage override should be rejected, but got Ok: {gas}")
        }
        Err(e) => {
            let err_msg = e.to_string();
            assert!(
                err_msg.to_lowercase().contains("storage overrides are not permitted"),
                "Expected storage override rejection error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_eth_simulate_v1_rejects_storage_override() -> eyre::Result<()> {
    let (_node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let victim_addr = Address::from_hex("0x0000000000000000000000000000000000001234").unwrap();

    let storage: alloy_primitives::map::B256HashMap<B256> =
        std::iter::once((B256::ZERO, B256::from(U256::from(1)))).collect();

    let mut state_overrides = StateOverride::default();
    state_overrides
        .insert(victim_addr, AccountOverride { state_diff: Some(storage), ..Default::default() });

    let tx_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        get_nonce(&client, wallet.inner.address()).await,
        TxKind::Call(victim_addr),
        chain_id,
        ContractTestContext::get_is_odd_input_plaintext(),
        get_recent_block_hash(&client).await,
    )
    .await;

    let block_with_storage_override = SimBlock {
        block_overrides: None,
        state_overrides: Some(state_overrides),
        calls: vec![SeismicCallRequest::Bytes(tx_bytes)],
    };

    let simulate_payload = SimulatePayload::<SeismicCallRequest> {
        block_state_calls: vec![block_with_storage_override],
        trace_transfers: false,
        validation: false,
        return_full_transactions: false,
    };

    let result = EthApiOverrideClient::<Block>::simulate_v1(&client, simulate_payload, None).await;

    match &result {
        Ok(_) => panic!("eth_simulateV1 with storage override should be rejected"),
        Err(e) => {
            let err_msg = e.to_string();
            assert!(
                err_msg.to_lowercase().contains("storage overrides are not permitted"),
                "Expected storage override rejection error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

/// A partial-block call must see the same contract that block execution deployed from
/// encrypted initcode. A second mined transaction forces index 1 through prefix replay.
#[tokio::test(flavor = "multi_thread")]
async fn test_call_many_replays_shielded_create_at_transaction_index() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;
    let from = wallet.inner.address();
    let nonce = get_nonce(&client, from).await;
    let contract = from.create(nonce);
    // Initcode copies a runtime that returns the single byte 0x2a.
    let deploy = get_signed_seismic_tx_bytes(
        &wallet.inner,
        nonce,
        TxKind::Create,
        chain_id,
        Bytes::from_static(&hex!("600a600c600039600a6000f3602a60005360016000f3")),
        get_recent_block_hash(&client).await,
    )
    .await;
    let next =
        get_signed_call_tx_bytes(wallet.inner, nonce + 1, chain_id, from, Bytes::new()).await;
    for tx in [deploy, next] {
        EthApiOverrideClient::<Block>::send_raw_transaction(&client, tx.into()).await?;
    }
    node.advance_block().await?;
    let block: serde_json::Value =
        client.request("eth_getBlockByNumber", rpc_params!["latest", false]).await?;
    assert_eq!(block["transactions"].as_array().unwrap().len(), 2);
    let block_hash: B256 = serde_json::from_value(block["hash"].clone())?;
    for (index, expected) in
        [(0usize, Bytes::new()), (1, Bytes::from_static(&[42])), (2, Bytes::from_static(&[42]))]
    {
        let bundle = Bundle {
            transactions: vec![SeismicCallRequest::TransactionRequest(
                TransactionRequest::default().to(contract).into(),
            )],
            block_override: None,
        };
        let context = StateContext {
            block_number: Some(block_hash.into()),
            transaction_index: Some(index.into()),
        };
        let results =
            EthApiOverrideClient::<Block>::call_many(&client, vec![bundle], Some(context), None)
                .await?;
        assert_eq!(
            results[0][0].value.as_ref(),
            Some(&expected),
            "index {index}: {:?}",
            results[0][0]
        );
    }
    Ok(())
}

/// `eth_callMany` with an unsigned bundled call must apply the same `from`/fee/value/seismic
/// sanitization as `eth_call`. Mirrors `test_eth_call_rejects_sload_on_private_storage`: a raw
/// SLOAD on private storage must revert because the unsigned override clears `from`, leaving
/// the EVM with no caller authority for the private-storage access.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_many_rejects_unsigned_sload_on_private_storage() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_SLOAD_RAW).unwrap().into();
    let bundle =
        Bundle::from(vec![SeismicCallRequest::TransactionRequest(SeismicTransactionRequest {
            inner: TransactionRequest {
                from: Some(wallet.inner.address()),
                to: Some(TxKind::Call(contract_addr)),
                input: TransactionInput { data: Some(read_calldata), ..Default::default() },
                ..Default::default()
            },
            seismic_elements: None,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        })]);

    let mut results = EthApiOverrideClient::<Block>::call_many(&client, vec![bundle], None, None)
        .await
        .expect("callMany RPC call should return per-call results, not a top-level error");

    assert_eq!(results.len(), 1, "expected one bundle result");
    let mut bundle_results = results.remove(0);
    assert_eq!(bundle_results.len(), 1, "expected one call result");
    let call_result = bundle_results.remove(0);

    assert!(
        call_result.value.is_none(),
        "private SLOAD via callMany should not return a value, got {:?}",
        call_result.value
    );
    let err_msg = call_result
        .error
        .expect("private SLOAD via callMany should produce a per-call error")
        .to_lowercase();
    assert!(
        err_msg.contains("invalidprivatestorageaccess"),
        "expected 'InvalidPrivateStorageAccess' revert, got: {err_msg}"
    );
    Ok(())
}

/// `eth_callMany` with a signed Bytes request must run the full signed-read pipeline:
/// signature recovery, freshness validation, calldata decryption, execution, and response
/// encryption. Mirrors `test_eth_call_allows_cload_on_private_storage` but through the bundled
/// path.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_many_allows_signed_cload_on_private_storage() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let block_hash = get_recent_block_hash(&client).await;
    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_CLOAD).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let to = TxKind::Call(contract_addr);

    let signed_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        to,
        chain_id,
        read_calldata,
        block_hash,
    )
    .await;

    let bundle = Bundle::from(vec![SeismicCallRequest::Bytes(signed_bytes)]);
    let mut results = EthApiOverrideClient::<Block>::call_many(&client, vec![bundle], None, None)
        .await
        .expect("CLOAD on private storage via callMany should succeed");

    assert_eq!(results.len(), 1, "expected one bundle result");
    let mut bundle_results = results.remove(0);
    assert_eq!(bundle_results.len(), 1, "expected one call result");
    let call_result = bundle_results.remove(0);
    let value = call_result.value.expect("call should have produced a value");

    let metadata = get_signed_read_seismic_metadata(
        wallet.inner.address(),
        chain_id,
        nonce,
        to,
        U256::ZERO,
        block_hash,
    );
    let decrypted = client_decrypt(metadata, &value).unwrap();
    assert_eq!(U256::from_be_slice(&decrypted), U256::from(42));
    Ok(())
}

/// `eth_callMany` must preserve later bundle results even when an earlier bundle is empty.
///
/// Upstream skips empty bundles entirely, so the non-empty bundle below should still produce the
/// same single successful signed-read result as
/// `test_eth_call_many_allows_signed_cload_on_private_storage`.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_many_skips_empty_bundle_without_dropping_later_results() -> eyre::Result<()>
{
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    let block_hash = get_recent_block_hash(&client).await;
    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_CLOAD).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let to = TxKind::Call(contract_addr);

    let signed_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        to,
        chain_id,
        read_calldata,
        block_hash,
    )
    .await;

    let empty_bundle = Bundle::<SeismicCallRequest>::default();
    let value_bundle = Bundle::from(vec![SeismicCallRequest::Bytes(signed_bytes)]);
    let mut results = EthApiOverrideClient::<Block>::call_many(
        &client,
        vec![empty_bundle, value_bundle],
        None,
        None,
    )
    .await
    .expect("callMany should ignore empty bundles without dropping later bundle results");

    assert_eq!(
        results.len(),
        1,
        "empty bundles should be skipped rather than consuming later bundle results"
    );
    let mut bundle_results = results.remove(0);
    assert_eq!(bundle_results.len(), 1, "expected one call result from the non-empty bundle");
    let call_result = bundle_results.remove(0);
    let value = call_result.value.expect("call should have produced a value");

    let metadata = get_signed_read_seismic_metadata(
        wallet.inner.address(),
        chain_id,
        nonce,
        to,
        U256::ZERO,
        block_hash,
    );
    let decrypted = client_decrypt(metadata, &value).unwrap();
    assert_eq!(U256::from_be_slice(&decrypted), U256::from(42));
    Ok(())
}

/// Freshness validation (`recent_block_hash` lookback) must apply on the bundled signed-read
/// path too.`eth_callMany` shouldn't be a backdoor for replaying signed reads with stale
/// anchors.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_call_many_rejects_signed_read_with_stale_recent_block_hash() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;

    let contract_addr = flagged_storage_deploy_and_write(
        &mut node,
        &client,
        chain_id,
        &wallet,
        FLAGGED_STORAGE_SET_PRIVATE,
        U256::from(42),
    )
    .await?;

    // Deliberately use a hash that cannot be on the canonical chain.
    let stale_block_hash = B256::ZERO;
    let read_calldata: Bytes = hex::decode(FLAGGED_STORAGE_READ_PRIVATE_CLOAD).unwrap().into();
    let nonce = get_nonce(&client, wallet.inner.address()).await;
    let signed_bytes = get_signed_seismic_call_bytes(
        &wallet.inner,
        nonce,
        TxKind::Call(contract_addr),
        chain_id,
        read_calldata,
        stale_block_hash,
    )
    .await;

    let bundle = Bundle::from(vec![SeismicCallRequest::Bytes(signed_bytes)]);
    let result = EthApiOverrideClient::<Block>::call_many(&client, vec![bundle], None, None).await;

    match &result {
        Ok(output) => {
            panic!("callMany with stale recent_block_hash should be rejected, got Ok: {output:?}")
        }
        Err(e) => {
            let err_msg = e.to_string().to_lowercase();
            assert!(
                err_msg.contains("recent_block_hash"),
                "expected RecentBlockHashNotFound error, got: {err_msg}"
            );
        }
    }
    Ok(())
}

/// Trace-serving namespaces (`debug_*`, `trace_*`, `ots_*`) must be unreachable on a Seismic
/// node even when the operator enables them: trace metadata (gas usage, revert paths,
/// call-tree shape, touched addresses) is a side channel on private state, even after the
/// payload sanitizers strip calldata/returndata/memory/stack.
///
/// The e2e harness launches nodes with `RpcModuleSelection::All`, so every namespace is
/// configured at the RPC layer — only the launch-time removal in
/// `SeismicAddOns::launch_add_ons` makes these methods unregistered.
#[tokio::test(flavor = "multi_thread")]
async fn test_trace_debug_ots_namespaces_disabled() -> eyre::Result<()> {
    let (_node, client, _chain_id, _wallet, _tasks) = setup_test_node().await?;

    let disabled_methods = [
        "debug_traceCall",
        "debug_traceTransaction",
        "debug_traceBlockByNumber",
        "trace_call",
        "trace_callMany",
        "trace_transaction",
        "trace_block",
        "ots_traceTransaction",
        "ots_getInternalOperations",
    ];

    for method in disabled_methods {
        let result = client.request::<serde_json::Value, _>(method, rpc_params![]).await;
        match result {
            Err(jsonrpsee::core::client::Error::Call(err)) => {
                assert_eq!(
                    err.code(),
                    jsonrpsee::types::error::ErrorCode::MethodNotFound.code(),
                    "{method} must be unregistered, got error: {err}"
                );
            }
            other => panic!("{method} must return method-not-found, got: {other:?}"),
        }
    }

    // Control: the standard eth namespace is still served.
    let block_number: String = client.request("eth_blockNumber", rpc_params![]).await?;
    assert!(block_number.starts_with("0x"), "unexpected eth_blockNumber response: {block_number}");

    Ok(())
}

/// `eth_createAccessList` is disabled on Seismic: the returned access list (touched addresses +
/// storage slots + call-tree shape) is a side channel on private state, and there is no signed-read
/// path to encrypt it. It is removed from the otherwise-served Eth namespace; see `node.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn test_create_access_list_disabled() -> eyre::Result<()> {
    let (_node, client, _chain_id, _wallet, _tasks) = setup_test_node().await?;

    let result =
        client.request::<serde_json::Value, _>("eth_createAccessList", rpc_params![]).await;
    match result {
        Err(jsonrpsee::core::client::Error::Call(err)) => {
            assert_eq!(
                err.code(),
                jsonrpsee::types::error::ErrorCode::MethodNotFound.code(),
                "eth_createAccessList must be unregistered, got error: {err}"
            );
        }
        other => panic!("eth_createAccessList must return method-not-found, got: {other:?}"),
    }

    // Control: a sibling Eth method we do not remove is still served.
    let block_number: String = client.request("eth_blockNumber", rpc_params![]).await?;
    assert!(block_number.starts_with("0x"), "unexpected eth_blockNumber response: {block_number}");

    Ok(())
}

/// `eth_callBundle` is disabled on Seismic: the Flashbots bundle simulator executes transactions
/// through the EVM and returns raw success/revert output (including `CLOAD`-derived
/// shielded-storage bytes) in plaintext, bypassing the signed-read output-encryption applied to
/// `eth_call`/`callMany`. It is removed from the otherwise-served Eth namespace; see `node.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn test_call_bundle_disabled() -> eyre::Result<()> {
    let (_node, client, _chain_id, _wallet, _tasks) = setup_test_node().await?;

    let result = client.request::<serde_json::Value, _>("eth_callBundle", rpc_params![]).await;
    match result {
        Err(jsonrpsee::core::client::Error::Call(err)) => {
            assert_eq!(
                err.code(),
                jsonrpsee::types::error::ErrorCode::MethodNotFound.code(),
                "eth_callBundle must be unregistered, got error: {err}"
            );
        }
        other => panic!("eth_callBundle must return method-not-found, got: {other:?}"),
    }

    // Control: a sibling Eth method we do not remove is still served.
    let block_number: String = client.request("eth_blockNumber", rpc_params![]).await?;
    assert!(block_number.starts_with("0x"), "unexpected eth_blockNumber response: {block_number}");

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_get_proof_disabled() -> eyre::Result<()> {
    let (_node, client, _chain_id, _wallet, _tasks) = setup_test_node().await?;

    let result = client
        .request::<serde_json::Value, _>(
            "eth_getProof",
            rpc_params![Address::ZERO, Vec::<B256>::new(), "latest"],
        )
        .await;
    match result {
        Err(jsonrpsee::core::client::Error::Call(err)) => {
            assert_eq!(
                err.code(),
                jsonrpsee::types::error::ErrorCode::MethodNotFound.code(),
                "eth_getProof must be unregistered, got error: {err}"
            );
        }
        other => panic!("eth_getProof must return method-not-found, got: {other:?}"),
    }

    // Control: a sibling Eth method we do not remove is still served.
    let block_number: String = client.request("eth_blockNumber", rpc_params![]).await?;
    assert!(block_number.starts_with("0x"), "unexpected eth_blockNumber response: {block_number}");

    Ok(())
}

/// Get the latest block number via `eth_blockNumber`.
async fn get_block_number(client: &jsonrpsee::http_client::HttpClient) -> u64 {
    let result: serde_json::Value =
        client.request("eth_blockNumber", rpc_params![]).await.expect("eth_blockNumber failed");
    let hex = result.as_str().expect("block number not a string");
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).expect("failed to parse block number")
}

/// Build a signed Seismic tx fresh now but carrying a near-future `expires_at_block`, so it goes
/// stale after a couple of blocks. Calldata stays encrypted — freshness is checked before
/// decryption.
async fn get_expiring_seismic_tx_bytes(
    wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    recent_block_hash: B256,
    expires_at_block: u64,
) -> Bytes {
    let mut request = get_unsigned_seismic_tx_request(
        wallet,
        nonce,
        to,
        chain_id,
        get_plaintext(),
        recent_block_hash,
    )
    .await;
    request.seismic_elements.as_mut().expect("seismic request has elements").expires_at_block =
        expires_at_block;
    let signed = sign_tx(wallet.clone(), request).await;
    <SeismicTxEnvelope as Encodable2718>::encoded_2718(&signed).into()
}

/// Build a plain value-transfer tx, used to fill a nonce gap.
async fn get_plain_transfer_bytes(wallet: &PqSigner, nonce: u64, chain_id: u64) -> Bytes {
    let tx = TransactionRequest {
        from: None,
        to: Some(TxKind::Call(Address::random())),
        gas: Some(21_000 + TX_SIGNATURE_GAS),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(1e9 as u128),
        value: Some(U256::from(1)),
        nonce: Some(nonce),
        chain_id: Some(chain_id),
        ..Default::default()
    };
    sign_tx(wallet.clone(), tx.into()).await.encoded_2718().into()
}

/// Returns whether `eth_getTransactionByHash` knows `hash` (pool or chain). Inspects the raw JSON
/// (null vs object) to avoid typed deserialization of queued seismic txs.
async fn tx_known(client: &jsonrpsee::http_client::HttpClient, hash: B256) -> bool {
    let result: serde_json::Value = client
        .request("eth_getTransactionByHash", rpc_params![hash])
        .await
        .expect("eth_getTransactionByHash failed");
    !result.is_null()
}

/// Regression test: a stale parked Seismic tx must be skipped by the payload builder, not abort
/// the build. Parks a nonce-gapped tx, lets it expire, fills the gap, then asserts the build still
/// produces a block (gap-filler mined, stale tx skipped).
#[tokio::test(flavor = "multi_thread")]
async fn test_stale_seismic_tx_is_skipped_not_fatal() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;
    let signer = &wallet.inner;
    let address = signer.address();

    node.advance_block().await?;
    let recent_block_hash = get_recent_block_hash(&client).await;
    let head = get_block_number(&client).await;

    let expires_at_block = head + 2;
    let stale_tx = get_expiring_seismic_tx_bytes(
        signer,
        1,
        TxKind::Call(Address::random()),
        chain_id,
        recent_block_hash,
        expires_at_block,
    )
    .await;
    let stale_hash = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::send_raw_transaction(&client, stale_tx)
    .await
    .expect("nonce-gapped seismic tx should be accepted into the pool as queued");

    while get_block_number(&client).await <= expires_at_block {
        node.advance_block().await?;
    }

    // Fill the nonce gap (nonce 0), making the now-stale Seismic tx executable.
    let fill_tx = get_plain_transfer_bytes(signer, 0, chain_id).await;
    let fill_hash = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::send_raw_transaction(&client, fill_tx)
    .await
    .expect("gap-filler tx should be accepted");

    node.advance_block().await?;
    node.advance_block().await?;

    let fill_receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(&client, fill_hash)
    .await
    .unwrap();
    assert!(fill_receipt.is_some(), "gap-filler tx should be mined; payload build must not abort");

    let stale_receipt = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::transaction_receipt(&client, stale_hash)
    .await
    .unwrap();
    assert!(stale_receipt.is_none(), "stale seismic tx must be skipped, not included in a block");

    assert_eq!(
        get_nonce(&client, address).await,
        1,
        "only the gap-filler (nonce 0) should be mined; the stale tx (nonce 1) was skipped"
    );

    Ok(())
}

/// Regression test: a parked Seismic tx that goes stale is evicted from the mempool. The nonce gap
/// is never filled — the tx stays queued, expires, and must be removed by the eviction task.
#[tokio::test(flavor = "multi_thread")]
async fn test_stale_seismic_tx_is_evicted_from_pool() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;
    let signer = &wallet.inner;

    node.advance_block().await?;
    let recent_block_hash = get_recent_block_hash(&client).await;
    let head = get_block_number(&client).await;

    let expires_at_block = head + 2;
    let stale_tx = get_expiring_seismic_tx_bytes(
        signer,
        1,
        TxKind::Call(Address::random()),
        chain_id,
        recent_block_hash,
        expires_at_block,
    )
    .await;
    let stale_hash = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::send_raw_transaction(&client, stale_tx)
    .await
    .expect("nonce-gapped seismic tx should be accepted into the pool as queued");

    assert!(
        tx_known(&client, stale_hash).await,
        "parked seismic tx should be in the pool before expiry"
    );

    while get_block_number(&client).await <= expires_at_block {
        node.advance_block().await?;
    }

    // Eviction runs async on canonical-head notifications and is throttled, so advance several
    // heads and poll.
    let mut evicted = false;
    for _ in 0..20 {
        if !tx_known(&client, stale_hash).await {
            evicted = true;
            break;
        }
        node.advance_block().await?;
    }
    assert!(evicted, "stale parked seismic tx should be evicted from the mempool");

    Ok(())
}

/// Standard balance clients receive the compatibility placeholder; explicit native mode and
/// both generated account-info clients retain the actual public native balance.
#[tokio::test(flavor = "multi_thread")]
async fn test_eth_get_balance_compatibility_default() -> eyre::Result<()> {
    let (_node, client, _chain_id, wallet, _tasks) = setup_test_node().await?;
    let addr = wallet.inner.address();

    // Standard 2-arg clients must also route through the compatibility override.
    let compatibility = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::balance(&client, addr, None)
    .await
    .unwrap();
    assert_eq!(compatibility, COMPATIBILITY_BALANCE);
    let opt_out =
        EthApiOverrideClient::<Block>::get_balance(&client, addr, None, Some(false)).await.unwrap();
    assert_eq!(opt_out, compatibility);
    let native =
        EthApiOverrideClient::<Block>::get_balance(&client, addr, None, Some(true)).await.unwrap();
    assert!(native > U256::ZERO, "dev wallet should hold a native balance");
    assert_ne!(native, compatibility);
    let info = EthApiOverrideClient::<Block>::get_account_info(
        &client,
        addr,
        alloy_eips::BlockId::latest(),
    )
    .await
    .unwrap();
    assert_eq!(info.balance, native);

    // Standard account-info clients keep working with exactly two arguments.
    let info_2arg = EthApiClient::<
        SeismicTransactionRequest,
        SeismicTransactionSigned,
        SeismicBlock,
        SeismicTransactionReceipt,
        Header,
    >::get_account_info(&client, addr, alloy_eips::BlockId::latest())
    .await
    .unwrap();
    assert_eq!(info_2arg.balance, native, "2-arg eth_getAccountInfo defaults to native");

    Ok(())
}

/// Signs `tx` with `signer` using ML-DSA-65 and returns the raw EIP-2718 bytes.
fn pq_signed_bytes<T>(signer: &PqSigner, tx: T) -> Bytes
where
    T: SignableTransaction<SeismicSignature> + Into<SeismicTypedTransaction>,
{
    let signature =
        SeismicSignature::MlDsa65(signer.sign_hash(&tx.signature_hash()).expect("test signature"));
    reth_seismic_primitives::SeismicTransactionSigned::new_unhashed(tx.into(), signature)
        .encoded_2718()
        .into()
}

/// `eth_sendRawTransaction` rejects post-quantum signatures on ECDSA-only transaction types
/// (legacy, EIP-4844, and EIP-7702), while accepting PQ-signed EIP-1559 transactions.
#[tokio::test(flavor = "multi_thread")]
async fn test_send_raw_transaction_rejects_pq_on_ecdsa_only_types() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;
    let signer = &wallet.inner;
    let gas_limit = 21_000 + TX_SIGNATURE_GAS;
    let (max_fee_per_gas, max_priority_fee_per_gas) = (20e9 as u128, 1e9 as u128);
    let to = Address::random();

    let transfer = TxEip1559 {
        chain_id,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: TxKind::Call(to),
        ..Default::default()
    };
    let legacy = TxLegacy {
        chain_id: Some(chain_id),
        gas_limit,
        gas_price: max_fee_per_gas,
        to: TxKind::Call(to),
        ..Default::default()
    };
    let blob = TxEip4844 {
        chain_id,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to,
        blob_versioned_hashes: vec![B256::with_last_byte(1)],
        max_fee_per_blob_gas: 1,
        ..Default::default()
    };
    let set_code = TxEip7702 {
        chain_id,
        gas_limit: gas_limit + 25_000,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to,
        authorization_list: vec![SignedAuthorization::new_unchecked(
            Authorization { chain_id: U256::from(chain_id), address: to, nonce: 0 },
            0,
            U256::from(1),
            U256::from(1),
        )],
        ..Default::default()
    };

    for (name, raw) in [
        ("legacy", pq_signed_bytes(signer, legacy)),
        ("EIP-4844", pq_signed_bytes(signer, blob)),
        ("EIP-7702", pq_signed_bytes(signer, set_code)),
    ] {
        let error = EthApiOverrideClient::<Block>::send_raw_transaction(&client, raw.into())
            .await
            .expect_err(name);
        assert!(
            error.to_string().contains("failed to decode signed transaction"),
            "{name}: {error}"
        );
    }

    // The same transfer under a post-quantum signature is mined.
    let tx_hash = EthApiOverrideClient::<Block>::send_raw_transaction(
        &client,
        pq_signed_bytes(signer, transfer).into(),
    )
    .await?;
    node.advance_block().await?;
    let receipt: serde_json::Value =
        client.request("eth_getTransactionReceipt", rpc_params![tx_hash]).await?;
    assert_eq!(receipt["status"], "0x1");
    assert_eq!(receipt["from"], serde_json::json!(signer.address()));
    Ok(())
}
