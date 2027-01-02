//! Test helpers for building, encrypting, and signing Seismic transactions.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/SeismicSystems/seismic-reth/issues/"
)]
#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]
#![warn(unused_crate_dependencies)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // Test utilities - panics are acceptable

use alloy_consensus::SignableTransaction;
use alloy_dyn_abi::TypedData;
use alloy_eips::eip2718::Encodable2718;
use alloy_network::TransactionBuilder;
use alloy_primitives::{aliases::U96, hex_literal, Address, Bytes, TxKind, B256, U256};
use alloy_rpc_types::{TransactionInput, TransactionRequest};
use core::str::FromStr;
use reth_seismic_primitives::SeismicTransactionSigned;
use seismic_alloy_consensus::{
    address_from_public_key, InputDecryptionElements, SeismicSignature, SeismicTxEnvelope,
    SeismicTypedTransaction, TxLegacyFields, TxSeismic, TxSeismicElements, TxSeismicMetadata,
    TypedDataRequest,
};
use seismic_alloy_network::wallet::{PqSigner, SeismicWallet};
use seismic_alloy_rpc_types::SeismicTransactionRequest;
use seismic_crypto::pq::{
    Kem, SharedSecret, SignatureScheme, TxIoKeypair, TxKem, TxSignatureScheme, TxSigningKey,
};

/// Seed of the client's signing key
pub const SIGNING_KEY_SEED: [u8; 32] =
    hex_literal::hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");

/// Get the network public key
pub fn get_network_public_key() -> Vec<u8> {
    TxIoKeypair::well_known().expect("test key or signature").public_key().to_vec()
}

/// The client's encapsulation to the network public key: the ciphertext that goes in the
/// transaction and the secret that encrypts its calldata. The same pair on every call.
pub fn get_client_encapsulation() -> (Bytes, SharedSecret) {
    static PAIR: std::sync::LazyLock<(Bytes, SharedSecret)> = std::sync::LazyLock::new(|| {
        let (ciphertext, secret) = TxKem::encapsulate(&get_network_public_key()).unwrap();
        (ciphertext.into(), secret)
    });
    PAIR.clone()
}

/// Get the client's signing private key
pub fn get_signing_private_key() -> TxSigningKey {
    TxSignatureScheme::signing_key_from_seed(&SIGNING_KEY_SEED).expect("test key or signature")
}

/// The address of [`get_signing_private_key`]
pub fn get_signing_address() -> Address {
    address_from_public_key(&TxSignatureScheme::public_key(&get_signing_private_key()))
}

/// Get the encryption nonce
pub const fn get_encryption_nonce() -> U96 {
    U96::MAX
}

/// Get the seismic elements
pub fn get_seismic_elements(recent_block_hash: B256) -> TxSeismicElements {
    TxSeismicElements {
        encapsulated_key: get_client_encapsulation().0,
        encryption_nonce: get_encryption_nonce(),
        message_version: 0,
        recent_block_hash,
        expires_at_block: 1000000,
        signed_read: false,
    }
}

/// Encrypt plaintext using the client's shared secret
pub fn client_encrypt(
    metadata: &TxSeismicMetadata,
    plaintext: &Bytes,
) -> Result<Bytes, anyhow::Error> {
    metadata.client_encrypt(plaintext, &get_client_encapsulation().1)
}

/// Decrypt ciphertext using the client's shared secret
pub fn client_decrypt(
    metadata: TxSeismicMetadata,
    ciphertext: &Bytes,
) -> Result<Bytes, anyhow::Error> {
    metadata.client_decrypt(ciphertext, &get_client_encapsulation().1)
}

/// Get the plaintext for a seismic transaction
pub fn get_plaintext() -> Bytes {
    Bytes::from_str("24a7f0b7000000000000000000000000000000000000000000000000000000000000000b")
        .unwrap()
}

/// Encrypt the test plaintext using the client's shared secret
pub fn get_ciphertext(metadata: &TxSeismicMetadata) -> Bytes {
    client_encrypt(metadata, &get_plaintext()).unwrap()
}

/// Get a seismic transaction
pub fn get_seismic_tx(sender: Address, recent_block_hash: B256) -> TxSeismic {
    let mut tx = TxSeismic {
        chain_id: 5123, // seismic chain id
        nonce: 1,
        gas_price: 20000000000,
        gas_limit: 210000,
        gas_payment: seismic_alloy_consensus::GasPayment::Auto,
        to: alloy_primitives::TxKind::Call(
            Address::from_str("0x5fbdb2315678afecb367f032d93f642f64180aa3").unwrap(),
        ),
        value: U256::ZERO,
        input: Bytes::new(),
        seismic_elements: get_seismic_elements(recent_block_hash),
        authorization_list: vec![],
    };
    let ciphertext = get_ciphertext(&tx.metadata(sender).unwrap());
    tx.input = ciphertext;
    tx
}

/// Sign a seismic transaction
pub fn sign_seismic_tx(tx: &TxSeismic, signing_sk: &TxSigningKey) -> SeismicSignature {
    SeismicSignature::ml_dsa65_sign(signing_sk, &tx.signature_hash())
        .expect("test key or signature")
}

/// signes a [`SeismicTypedTransaction`] using the provided signing key
pub fn sign_seismic_typed_tx(
    typed_data: &SeismicTypedTransaction,
    signing_sk: &TxSigningKey,
) -> SeismicSignature {
    SeismicSignature::ml_dsa65_sign(signing_sk, &typed_data.signature_hash())
        .expect("test key or signature")
}

/// Get a signed seismic transaction
pub fn get_signed_seismic_tx(recent_block_hash: B256) -> SeismicTransactionSigned {
    let signing_sk = get_signing_private_key();
    let sender = get_signing_address();
    let tx = get_seismic_tx(sender, recent_block_hash);
    let signature = sign_seismic_tx(&tx, &signing_sk);
    SignableTransaction::<SeismicSignature>::into_signed(tx, signature).try_into().unwrap()
}

/// Get the encoding of a signed seismic transaction
pub fn get_signed_seismic_tx_encoding(recent_block_hash: B256) -> Vec<u8> {
    let signed_tx = get_signed_seismic_tx(recent_block_hash);
    let mut encoding = Vec::new();

    signed_tx.encode_2718(&mut encoding);
    encoding
}

fn get_plaintext_tx_request(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: &Bytes,
) -> TransactionRequest {
    TransactionRequest {
        from: Some(sk_wallet.address()),
        nonce: Some(nonce),
        value: Some(U256::from(0)),
        to: Some(to),
        gas: Some(6000000),
        gas_price: Some(20e9 as u128),
        chain_id: Some(chain_id),
        input: TransactionInput { input: Some(plaintext.clone()), data: None },
        transaction_type: Some(TxSeismic::TX_TYPE),
        ..Default::default()
    }
}

fn get_metadata(plaintext_req: &TransactionRequest, recent_block_hash: B256) -> TxSeismicMetadata {
    TxSeismicMetadata {
        sender: plaintext_req.from.unwrap(),
        legacy_fields: TxLegacyFields {
            chain_id: plaintext_req.chain_id.unwrap(),
            nonce: plaintext_req.nonce.unwrap(),
            to: plaintext_req.to.unwrap(),
            value: plaintext_req.value.unwrap(),
        },
        seismic_elements: get_seismic_elements(recent_block_hash),
    }
}

/// Get seismic transaction metadata for testing
pub fn get_seismic_metadata(
    sender: Address,
    chain_id: u64,
    nonce: u64,
    to: TxKind,
    value: U256,
    recent_block_hash: B256,
) -> TxSeismicMetadata {
    TxSeismicMetadata {
        sender,
        legacy_fields: TxLegacyFields { chain_id, nonce, to, value },
        seismic_elements: get_seismic_elements(recent_block_hash),
    }
}

/// Get signed-read seismic transaction metadata for testing.
pub fn get_signed_read_seismic_metadata(
    sender: Address,
    chain_id: u64,
    nonce: u64,
    to: TxKind,
    value: U256,
    recent_block_hash: B256,
) -> TxSeismicMetadata {
    let mut metadata = get_seismic_metadata(sender, chain_id, nonce, to, value, recent_block_hash);
    metadata.seismic_elements.signed_read = true;
    metadata
}

#[allow(clippy::too_many_arguments)]
async fn get_unsigned_seismic_tx_request_with_options(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
    signed_read: bool,
    message_version: u8,
) -> SeismicTransactionRequest {
    let mut plaintext_req = get_plaintext_tx_request(sk_wallet, nonce, to, chain_id, &plaintext);
    let mut metadata = get_metadata(&plaintext_req, recent_block_hash);
    metadata.seismic_elements.signed_read = signed_read;
    metadata.seismic_elements.message_version = message_version;
    let ciphertext = client_encrypt(&metadata, &plaintext).unwrap();
    plaintext_req.input = TransactionInput { input: Some(ciphertext), data: None };
    SeismicTransactionRequest {
        inner: plaintext_req,
        seismic_elements: Some(metadata.seismic_elements),
        gas_payment: seismic_alloy_consensus::GasPayment::Auto,
    }
}

/// Get an unsigned seismic transaction request
pub async fn get_unsigned_seismic_tx_request(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
) -> SeismicTransactionRequest {
    get_unsigned_seismic_tx_request_with_options(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
        false,
        0,
    )
    .await
}

/// Get an unsigned call-only seismic transaction request.
pub async fn get_unsigned_seismic_call_request(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
) -> SeismicTransactionRequest {
    get_unsigned_seismic_tx_request_with_options(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
        true,
        0,
    )
    .await
}

/// Get an unsigned EIP-2930 transaction request: a plaintext transaction with a gas price
pub async fn get_unsigned_eip2930_tx_request(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
) -> SeismicTransactionRequest {
    let mut plaintext_req = get_plaintext_tx_request(sk_wallet, nonce, to, chain_id, &plaintext);
    plaintext_req.transaction_type = None;
    plaintext_req.access_list = Some(Default::default());
    plaintext_req.into()
}

/// Signs an arbitrary [`TransactionRequest`] using the provided wallet
pub async fn sign_tx(wallet: PqSigner, tx: SeismicTransactionRequest) -> SeismicTxEnvelope {
    let signer = SeismicWallet::<seismic_alloy_network::Seismic>::from(wallet);
    <SeismicTransactionRequest as TransactionBuilder<seismic_alloy_network::Seismic>>::build(
        tx, &signer,
    )
    .await
    .unwrap()
}

/// Create a seismic transaction
pub async fn get_signed_seismic_tx_bytes(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
) -> Bytes {
    let tx = get_unsigned_seismic_tx_request(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
    )
    .await;
    let signed_inner = sign_tx(sk_wallet.clone(), tx).await;
    <SeismicTxEnvelope as Encodable2718>::encoded_2718(&signed_inner).into()
}

/// Create a signed call-only seismic transaction.
pub async fn get_signed_seismic_call_bytes(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
) -> Bytes {
    let tx = get_unsigned_seismic_call_request(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
    )
    .await;
    let signed_inner = sign_tx(sk_wallet.clone(), tx).await;
    <SeismicTxEnvelope as Encodable2718>::encoded_2718(&signed_inner).into()
}

/// Get an unsigned seismic transaction typed data
#[allow(clippy::panic)] // Test util function - panic on failure is acceptable
pub async fn get_unsigned_seismic_tx_typed_data(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    decrypted_input: Bytes,
    recent_block_hash: B256,
) -> TypedData {
    let tx_request = get_unsigned_seismic_tx_request_with_options(
        sk_wallet,
        nonce,
        to,
        chain_id,
        decrypted_input,
        recent_block_hash,
        false,
        2,
    )
    .await;
    let typed_tx = tx_request.build_typed_tx().unwrap();
    match typed_tx {
        SeismicTypedTransaction::Seismic(seismic) => seismic.eip712_to_type_data(),
        _ => panic!("Typed transaction is not a seismic transaction"),
    }
}

/// Create a seismic transaction with typed data
#[allow(clippy::panic)] // Test util function - panic on failure is acceptable
pub async fn get_signed_seismic_tx_typed_data(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
) -> TypedDataRequest {
    let tx = get_unsigned_seismic_tx_request_with_options(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
        false,
        2,
    )
    .await;
    let signed = sign_tx(sk_wallet.clone(), tx).await;

    match signed {
        SeismicTxEnvelope::Seismic(tx) => tx.into(),
        _ => panic!("Signed transaction is not a seismic transaction"),
    }
}

/// Create a signed call-only seismic transaction with typed data.
#[allow(clippy::panic)] // Test util function - panic on failure is acceptable
pub async fn get_signed_seismic_call_typed_data(
    sk_wallet: &PqSigner,
    nonce: u64,
    to: TxKind,
    chain_id: u64,
    plaintext: Bytes,
    recent_block_hash: B256,
) -> TypedDataRequest {
    let tx = get_unsigned_seismic_tx_request_with_options(
        sk_wallet,
        nonce,
        to,
        chain_id,
        plaintext,
        recent_block_hash,
        true,
        2,
    )
    .await;
    let signed = sign_tx(sk_wallet.clone(), tx).await;

    match signed {
        SeismicTxEnvelope::Seismic(tx) => tx.into(),
        _ => panic!("Signed transaction is not a seismic transaction"),
    }
}
