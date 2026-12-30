use super::*;
use seismic_alloy_consensus::PqSignature;
use std::{
    convert::Infallible,
    future::{ready, Ready},
};

const CHAIN_ID: u64 = 1;

/// Inner service that answers every request the layer forwards with `200 OK`.
#[derive(Clone)]
struct Forwarded;

impl Service<HttpRequest> for Forwarded {
    type Response = HttpResponse;
    type Error = Infallible;
    type Future = Ready<Result<HttpResponse, Infallible>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: HttpRequest) -> Self::Future {
        ready(Ok(Response::new(HttpBody::from(b"forwarded".to_vec()))))
    }
}

fn auth_service(config: &SignatureAuthConfig) -> SignatureAuthService<Forwarded> {
    SignatureAuthLayer::new(config.clone()).layer(Forwarded)
}

fn auth_config(whitelist: &Whitelist) -> SignatureAuthConfig {
    SignatureAuthConfig::new(whitelist.clone(), CHAIN_ID, Arc::new(|| Some(0)))
}

fn storage_request() -> Vec<u8> {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "ops_getStorageAt",
        "params": [format!("{:?}", Address::ZERO), format!("{:?}", B256::ZERO), "latest"],
        "id": 1
    })
    .to_string()
    .into_bytes()
}

/// Signs `body` and `nonce` as an ops request with the key derived from `seed`.
fn sign(seed: u8, body: &[u8], nonce: &str) -> PqSignature {
    let key = MlDsa65::signing_key_from_seed(&[seed; 32]).expect("test key or signature");
    let digest = eip712_signing_hash(body, nonce, CHAIN_ID);
    PqSignature::new(
        MlDsa65::public_key(&key).into(),
        MlDsa65::sign(&key, digest.as_slice()).expect("test key or signature").into(),
    )
}

/// Sends `body` through the layer and returns the status and body of the response.
async fn send(
    config: &SignatureAuthConfig,
    body: Vec<u8>,
    signature: Option<&PqSignature>,
    nonce: &str,
) -> (StatusCode, String) {
    let mut request = http::Request::builder().method("POST").header(NONCE_HEADER, nonce);
    if let Some(signature) = signature {
        let header = [signature.public_key().as_ref(), signature.signature().as_ref()].concat();
        request = request.header(SIGNATURE_HEADER, alloy_primitives::hex::encode(header));
    }
    let response =
        auth_service(config).call(request.body(HttpBody::from(body)).unwrap()).await.unwrap();
    let status = response.status();
    let text = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&text).into_owned())
}

#[tokio::test]
async fn non_whitelisted_key_is_rejected_without_verifying_its_signature() {
    let config = auth_config(&Whitelist::new());
    let body = storage_request();

    // A garbage signature under an unknown key is turned away on the whitelist check: the
    // response is the whitelist rejection, not a signature failure.
    let garbage = PqSignature::new(
        sign(1, &body, "0").public_key().clone(),
        vec![0; PqSignature::SIGNATURE_LEN].into(),
    );
    let (status, text) = send(&config, body.clone(), Some(&garbage), "0").await;
    assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, "Key not whitelisted"));

    // A valid signature under an unknown key gets the same answer.
    let (status, text) = send(&config, body.clone(), Some(&sign(1, &body, "0")), "0").await;
    assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, "Key not whitelisted"));
    assert!(read_unpoisoned(&config.nonces).is_empty());
}

#[tokio::test]
async fn whitelisted_key_needs_a_valid_signature_and_keeps_its_nonce_until_then() {
    let whitelist = Whitelist::new();
    let config = auth_config(&whitelist);
    let body = storage_request();
    let valid = sign(1, &body, "0");
    whitelist.add(valid.signer(), 1);

    // The whitelisted public key next to another key's signature fails verification and
    // does not consume the signer's nonce.
    let forged =
        PqSignature::new(valid.public_key().clone(), sign(2, &body, "0").signature().clone());
    let (status, text) = send(&config, body.clone(), Some(&forged), "0").await;
    assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, "Signature recovery failed"));
    assert!(read_unpoisoned(&config.nonces).is_empty());

    // The signer's own signature is forwarded and advances the nonce, so a replay fails.
    let (status, text) = send(&config, body.clone(), Some(&valid), "0").await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "forwarded"));
    assert_eq!(read_unpoisoned(&config.nonces).get(&valid.signer()), Some(&1));
    let (status, _) = send(&config, body, Some(&valid), "0").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oversized_body_is_rejected_before_authentication() {
    let config = auth_config(&Whitelist::new());

    let (status, _) = send(&config, vec![b' '; MAX_OPS_BODY_BYTES + 1], None, "0").await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // A body exactly at the limit is read in full and fails on its content instead.
    let (status, text) = send(&config, vec![b' '; MAX_OPS_BODY_BYTES], None, "0").await;
    assert_eq!(
        (status, text.as_str()),
        (StatusCode::BAD_REQUEST, "Unknown or unsupported ops method")
    );
}
