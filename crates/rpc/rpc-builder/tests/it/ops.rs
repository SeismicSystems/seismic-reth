//! Ops signature-auth server tests

use crate::utils::test_address;
use alloy_primitives::{Address, FlaggedStorage, B256, U256};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_rpc::OpsApi;
use reth_rpc_api::OpsApiServer;
use reth_rpc_builder::body_auth::{BodyAuthRpcModule, BodyAuthServerConfig, BodyAuthServerHandle};
use reth_rpc_layer::{eip712_signing_hash, CurrentBlockFn, SignatureAuthConfig, Whitelist};
use reth_tasks::TokioTaskExecutor;
use seismic_alloy_consensus::PqSignature;
use seismic_alloy_network::wallet::PqSigner;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Fixed contract address, slot, and chain ID for tests.
const CONTRACT_ADDRESS: Address = Address::ZERO;
const STORAGE_SLOT: B256 = B256::ZERO;
const TEST_CHAIN_ID: u64 = 1;

/// Create a mock provider with a specific admin address stored at the contract slot.
fn mock_provider_with_admin(admin_address: Address) -> Arc<MockEthProvider> {
    let provider = MockEthProvider::default();
    let mut value = [0u8; 32];
    value[12..].copy_from_slice(admin_address.as_slice());
    let storage_value = FlaggedStorage::public(U256::from_be_bytes(value));
    let account =
        ExtendedAccount::new(0, U256::ZERO).extend_storage([(STORAGE_SLOT, storage_value)]);
    provider.add_account(CONTRACT_ADDRESS, account);
    Arc::new(provider)
}

/// Launch an ops server with the given admin address and an explicit
/// `current_block_fn`. Lets individual tests inject a closure that simulates a
/// broken or stalled provider (returning `None`).
async fn launch_ops_with_block_fn(
    admin_address: Address,
    current_block_fn: CurrentBlockFn,
) -> (BodyAuthServerHandle, Whitelist) {
    let provider = mock_provider_with_admin(admin_address);
    let whitelist = Whitelist::new();
    let nonces = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    let mut auth_config =
        SignatureAuthConfig::new(whitelist.clone(), TEST_CHAIN_ID, current_block_fn);
    auth_config.nonces = nonces.clone();

    let ops_api =
        OpsApi::new(provider, Box::new(TokioTaskExecutor::default()), nonces, whitelist.clone());

    let mut module = BodyAuthRpcModule::empty();
    module.merge_methods(ops_api.into_rpc()).unwrap();

    let server_config =
        BodyAuthServerConfig::builder(auth_config).socket_addr(test_address()).build();

    let handle = server_config.start(module).await.unwrap();
    (handle, whitelist)
}

/// Launch an ops server with the given admin address. Returns the handle, the
/// whitelist, and a shared `current_block` counter the test can bump to drive
/// block-based whitelist-entry expiry (no real chain runs in these tests).
async fn launch_ops_with_admin(
    admin_address: Address,
) -> (BodyAuthServerHandle, Whitelist, Arc<AtomicU64>) {
    let current_block = Arc::new(AtomicU64::new(0));
    let current_block_fn: CurrentBlockFn = {
        let current_block = current_block.clone();
        Arc::new(move || Some(current_block.load(Ordering::Relaxed)))
    };
    let (handle, whitelist) = launch_ops_with_block_fn(admin_address, current_block_fn).await;
    (handle, whitelist, current_block)
}

fn get_storage_request(address: Address, index: B256, id: u64) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "ops_getStorageAt",
        "params": [format!("{address:?}"), format!("{index:?}"), "latest"],
        "id": id
    })
    .to_string()
}

fn get_nonce_request(address: Address, id: u64) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "ops_getNonce",
        "params": [format!("{address:?}")],
        "id": id
    })
    .to_string()
}

fn random_signer() -> PqSigner {
    PqSigner::from_seed(&B256::random().0).expect("test key or signature")
}

/// The `X-Signature` header value: hex of `public_key ‖ signature`.
fn signature_header(signature: &PqSignature) -> String {
    alloy_primitives::hex::encode(
        [signature.public_key().as_ref(), signature.signature().as_ref()].concat(),
    )
}

async fn send_signed_request(
    url: &str,
    body: &str,
    signer: &PqSigner,
    nonce: Option<&str>,
) -> reqwest::Response {
    let signing_nonce = nonce.unwrap_or("");
    let hash = eip712_signing_hash(body.as_bytes(), signing_nonce, TEST_CHAIN_ID);

    let sig_hex = signature_header(&signer.sign_hash(&hash).expect("test signature"));

    let mut req = reqwest::Client::new()
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Signature", &sig_hex);
    if let Some(nonce) = nonce {
        req = req.header("X-Nonce", nonce);
    }
    req.body(body.to_string()).send().await.unwrap()
}

/// Block number used for "valid for the rest of the test" whitelist entries.
/// Current block stays at 0 in these tests unless explicitly bumped.
const FAR_FUTURE_BLOCK: u64 = 1_000_000;

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_request_without_signature_is_rejected() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let (handle, _, _) = launch_ops_with_admin(admin.address()).await;

    let body = get_storage_request(Address::ZERO, B256::ZERO, 1);
    let resp = reqwest::Client::new()
        .post(handle.http_url())
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// The signer is the address of the public key in the header, so the signature must verify
/// under that key: a whitelisted key next to someone else's signature is rejected.
#[tokio::test(flavor = "multi_thread")]
async fn test_ops_whitelisted_public_key_with_foreign_signature_is_rejected() {
    reth_tracing::init_test_tracing();
    let reader = random_signer();
    let (handle, whitelist, _) = launch_ops_with_admin(random_signer().address()).await;
    whitelist.add(reader.address(), FAR_FUTURE_BLOCK);

    let body = get_storage_request(CONTRACT_ADDRESS, STORAGE_SLOT, 1);
    let hash = eip712_signing_hash(body.as_bytes(), "0", TEST_CHAIN_ID);
    let forged = PqSignature::new(
        reader.sign_hash(&hash).expect("test signature").public_key().clone(),
        random_signer().sign_hash(&hash).expect("test signature").signature().clone(),
    );
    for (sig_hex, status) in [
        (signature_header(&forged), reqwest::StatusCode::UNAUTHORIZED),
        // A 65-byte ECDSA signature is shorter than a public key.
        (alloy_primitives::hex::encode([0x1b; 65]), reqwest::StatusCode::BAD_REQUEST),
    ] {
        let resp = reqwest::Client::new()
            .post(handle.http_url())
            .header("Content-Type", "application/json")
            .header("X-Signature", sig_hex)
            .header("X-Nonce", "0")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), status);
    }

    // The same request under the reader's own signature is served.
    let resp = send_signed_request(&handle.http_url(), &body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_get_storage_at_requires_whitelisted_key() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let (handle, _, _) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    // Admin key should NOT be able to call getStorageAt
    let body = get_storage_request(Address::ZERO, B256::ZERO, 1);
    let resp = send_signed_request(&url, &body, &admin, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Random key should NOT be able to call getStorageAt
    let random = random_signer();
    let resp = send_signed_request(&url, &body, &random, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_whitelisted_key_can_read_storage() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let reader = random_signer();
    let (handle, whitelist, _current_block) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    // Reader can't read yet
    let read_body = get_storage_request(CONTRACT_ADDRESS, STORAGE_SLOT, 1);
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Whitelist the reader directly (valid for the rest of the test).
    whitelist.add(reader.address(), FAR_FUTURE_BLOCK);

    // Now reader can read
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert!(json["result"].is_string());

    // Reusing the same nonce should fail
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // The next nonce should succeed
    let resp = send_signed_request(&url, &read_body, &reader, Some("1")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_whitelist_expires() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let reader = random_signer();
    let (handle, whitelist, current_block) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    // Whitelist reader until block 5; current head is at 0.
    whitelist.add(reader.address(), 5);

    // Reader can read immediately (current_block = 0 < 5).
    let read_body = get_storage_request(CONTRACT_ADDRESS, STORAGE_SLOT, 2);
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Advance the head past the expiry block.
    current_block.store(5, Ordering::Relaxed);

    // Reader can no longer read (5 < 5 is false).
    let resp = send_signed_request(&url, &read_body, &reader, Some("1")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_expired_whitelist_cannot_read_storage() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let reader = random_signer();
    let (handle, whitelist, current_block) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    // Whitelist reader until block 5.
    whitelist.add(reader.address(), 5);

    // Advance the head past the expiry block before any request.
    current_block.store(10, Ordering::Relaxed);

    // Reader should be rejected — whitelist expired.
    let read_body = get_storage_request(CONTRACT_ADDRESS, STORAGE_SLOT, 2);
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Re-whitelist with a far-future expiry.
    whitelist.add(reader.address(), FAR_FUTURE_BLOCK);

    // Reader can read again.
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_get_nonce_for_whitelisted_key() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let reader = random_signer();
    let (handle, whitelist, _current_block) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    whitelist.add(reader.address(), FAR_FUTURE_BLOCK);

    let nonce_body = get_nonce_request(reader.address(), 2);
    let resp = send_signed_request(&url, &nonce_body, &reader, None).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["result"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_get_nonce_rejects_other_address() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let reader = random_signer();
    let other = random_signer();
    let (handle, whitelist, _current_block) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    whitelist.add(reader.address(), FAR_FUTURE_BLOCK);

    let nonce_body = get_nonce_request(other.address(), 2);
    let resp = send_signed_request(&url, &nonce_body, &reader, None).await;
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_fails_closed_when_current_block_unavailable() {
    // If the provider can't return a head, we cannot evaluate block-based
    // whitelist expiry. The middleware must fail closed (503) rather than
    // substituting a default that would silently authorize every entry.
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let reader = random_signer();

    // Closure simulates a broken provider read.
    let broken_block_fn: CurrentBlockFn = Arc::new(|| None);
    let (handle, whitelist) = launch_ops_with_block_fn(admin.address(), broken_block_fn).await;
    let url = handle.http_url();

    // Even an otherwise-valid whitelisted reader must be rejected because the
    // server cannot determine whether the entry is still inside its validity
    // window.
    whitelist.add(reader.address(), FAR_FUTURE_BLOCK);

    let read_body = get_storage_request(CONTRACT_ADDRESS, STORAGE_SLOT, 1);
    let resp = send_signed_request(&url, &read_body, &reader, Some("0")).await;
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "broken provider must produce 503, not silently authorize"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_ops_rejects_unknown_method_and_oversized_signature_before_verify() {
    reth_tracing::init_test_tracing();
    let admin = random_signer();
    let (handle, _, _) = launch_ops_with_admin(admin.address()).await;
    let url = handle.http_url();

    // Unknown method is rejected before requiring or verifying X-Signature.
    let unknown_body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "ops_unknownMethod",
        "params": [],
        "id": 1
    })
    .to_string();
    let resp = reqwest::Client::new()
        .post(&url)
        .header("Content-Type", "application/json")
        .body(unknown_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let text = resp.text().await.unwrap();
    assert!(text.contains("Unknown or unsupported ops method"), "{text}");

    // Oversized X-Signature is rejected as 400 Bad Request before decoding or verifying.
    let read_body = get_storage_request(CONTRACT_ADDRESS, STORAGE_SLOT, 2);
    let oversized_sig = alloy_primitives::hex::encode(vec![
        0xab;
        PqSignature::PUBLIC_KEY_LEN +
            PqSignature::SIGNATURE_LEN +
            1
    ]);
    let resp = reqwest::Client::new()
        .post(&url)
        .header("Content-Type", "application/json")
        .header("X-Signature", oversized_sig)
        .header("X-Nonce", "0")
        .body(read_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}
