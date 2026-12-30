//! Signed `eth_estimateGas`, `eth_call`, `eth_callMany` and `eth_simulateV1` meter the
//! ciphertext a request was signed over, as the transaction pool and block execution do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use super::{
    integration::setup_test_node,
    pq_rpc::{ecdsa_sign, get, raw, send, ECDSA_DEV_ACCOUNT},
};
use crate::common::rpc::get_nonce;
use alloy_consensus::SignableTransaction;
use alloy_primitives::{aliases::U96, Address, Bytes, TxKind, B256};
use alloy_rpc_types::Block;
use alloy_rpc_types_eth::Bundle;
use jsonrpsee::{core::ClientError, rpc_params};
use reth_seismic_rpc::ext::EthApiOverrideClient;
use reth_seismic_test_utils::{client_encrypt, get_seismic_elements};
use seismic_alloy_consensus::{
    InputDecryptionElements, SeismicSignature, TxSeismic, WireGas, ML_DSA_65_SIGNATURE_GAS,
};
use seismic_alloy_network::wallet::PqSigner;
use seismic_alloy_rpc_types::{SeismicCallRequest, SimBlock, SimulatePayload};
use serde_json::Value;

#[derive(Clone, Copy, Debug)]
enum Scheme {
    Ecdsa,
    MlDsa65,
}

struct Sender<'a> {
    scheme: Scheme,
    pq: &'a PqSigner,
}

impl Sender<'_> {
    const fn address(&self) -> Address {
        match self.scheme {
            Scheme::Ecdsa => ECDSA_DEV_ACCOUNT,
            Scheme::MlDsa65 => self.pq.address(),
        }
    }

    const fn signature_gas(&self) -> u64 {
        match self.scheme {
            Scheme::Ecdsa => 0,
            Scheme::MlDsa65 => ML_DSA_65_SIGNATURE_GAS,
        }
    }

    fn sign(&self, tx: &TxSeismic) -> Bytes {
        let hash = <TxSeismic as SignableTransaction<SeismicSignature>>::signature_hash(tx);
        let signature = match self.scheme {
            Scheme::Ecdsa => SeismicSignature::Ecdsa(ecdsa_sign(hash)),
            Scheme::MlDsa65 => {
                SeismicSignature::MlDsa65(self.pq.sign_hash(&hash).expect("test signature"))
            }
        };
        raw(tx.clone(), signature).0
    }
}

/// 1 KiB of calldata, 900 bytes of it zero. Encrypted, almost none of it is. Neither the call
/// target (an account without code) nor the calldata as initcode (it stops at once) executes
/// anything, so the gas charged is exactly what the input is metered at.
fn zero_heavy_plaintext() -> Bytes {
    let mut plaintext = vec![0u8; 900];
    plaintext.extend_from_slice(&[0xab; 124]);
    plaintext.into()
}

/// A shielded transaction encrypting [`zero_heavy_plaintext`] under `encryption_nonce`.
#[allow(clippy::too_many_arguments)]
fn shielded(
    sender: Address,
    chain_id: u64,
    nonce: u64,
    to: TxKind,
    recent_block_hash: B256,
    signed_read: bool,
    encryption_nonce: u64,
    gas_limit: u64,
) -> TxSeismic {
    let mut seismic_elements = get_seismic_elements(recent_block_hash);
    seismic_elements.signed_read = signed_read;
    seismic_elements.encryption_nonce = U96::from(encryption_nonce);
    let mut tx = TxSeismic {
        chain_id,
        nonce,
        gas_price: 20e9 as u128,
        gas_limit,
        to,
        seismic_elements,
        ..Default::default()
    };
    tx.input = client_encrypt(&tx.metadata(sender).unwrap(), &zero_heavy_plaintext()).unwrap();
    tx
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_requests_are_metered_on_their_ciphertext() -> eyre::Result<()> {
    let (mut node, client, chain_id, wallet, _tasks) = setup_test_node().await?;
    let recent_block_hash: B256 = serde_json::from_value(
        get(&client, "eth_getBlockByNumber", rpc_params!["latest", false]).await["hash"].clone(),
    )?;

    let mut encryption_nonce = 0;
    for scheme in [Scheme::Ecdsa, Scheme::MlDsa65] {
        let sender = Sender { scheme, pq: &wallet.inner };
        let from = sender.address();
        for to in [TxKind::Call(Address::repeat_byte(0xbb)), TxKind::Create] {
            let context = format!("{scheme:?} {to:?}");
            let nonce = get_nonce(&client, from).await;
            let mut build = |signed_read: bool, gas_limit: u64| {
                encryption_nonce += 1;
                shielded(
                    from,
                    chain_id,
                    nonce,
                    to,
                    recent_block_hash,
                    signed_read,
                    encryption_nonce,
                    gas_limit,
                )
            };

            // The estimate twin: the write as a signed read, under its own encryption nonce.
            let twin = build(true, 6_000_000);
            let twin_gas = WireGas::new(&twin.input, to.is_create(), sender.signature_gas());
            let plaintext_gas =
                WireGas::new(&zero_heavy_plaintext(), to.is_create(), sender.signature_gas());
            assert!(plaintext_gas.pool_minimum() < twin_gas.pool_minimum());
            let minimum = twin_gas.pool_minimum();

            // eth_estimateGas: at least what the pool and a block require of this request, and
            // no more than the estimator's search tolerance above it.
            let estimate: u64 = EthApiOverrideClient::<Block>::estimate_gas(
                &client,
                SeismicCallRequest::Bytes(sender.sign(&twin)),
                None,
                None,
            )
            .await?
            .to();
            assert!(estimate >= minimum, "{context}: estimate {estimate} < minimum {minimum}");
            assert!(estimate <= minimum + minimum / 50, "{context}: estimate {estimate}");

            // The gas limit is not part of the encryption metadata: the same ciphertext signed
            // with exactly the minimum runs, and with one gas less it does not.
            let mut exact = twin.clone();
            exact.gas_limit = minimum;
            let mut short = twin.clone();
            short.gas_limit = minimum - 1;
            assert_eq!(exact.input, twin.input);
            let exact = SeismicCallRequest::Bytes(sender.sign(&exact));
            let short = SeismicCallRequest::Bytes(sender.sign(&short));

            // eth_call
            EthApiOverrideClient::<Block>::call(&client, exact.clone(), None, None, None)
                .await
                .unwrap_or_else(|error| panic!("{context}: eth_call at the minimum: {error}"));
            let error =
                EthApiOverrideClient::<Block>::call(&client, short.clone(), None, None, None)
                    .await
                    .expect_err("eth_call below the ciphertext minimum");
            assert!(error.to_string().contains("intrinsic gas too low"), "{context}: {error}");

            // eth_callMany
            let results = EthApiOverrideClient::<Block>::call_many(
                &client,
                vec![Bundle { transactions: vec![exact.clone()], block_override: None }],
                None,
                None,
            )
            .await?;
            assert!(results[0][0].error.is_none(), "{context}: {:?}", results[0][0].error);
            let results = EthApiOverrideClient::<Block>::call_many(
                &client,
                vec![Bundle { transactions: vec![short.clone()], block_override: None }],
                None,
                None,
            )
            .await;
            let rejected = match results {
                Ok(results) => results[0][0].error.clone().unwrap_or_default(),
                Err(error) => error.to_string(),
            };
            assert!(rejected.contains("intrinsic gas too low"), "{context}: {rejected}");

            // eth_simulateV1 charges the simulated transaction exactly the minimum.
            let simulate = |call: SeismicCallRequest| {
                EthApiOverrideClient::<Block>::simulate_v1(
                    &client,
                    SimulatePayload::<SeismicCallRequest> {
                        block_state_calls: vec![SimBlock {
                            block_overrides: None,
                            state_overrides: None,
                            calls: vec![call],
                        }],
                        trace_transfers: false,
                        validation: false,
                        return_full_transactions: false,
                    },
                    None,
                )
            };
            let simulated = simulate(exact).await?;
            assert!(simulated[0].calls[0].status, "{context}: {:?}", simulated[0].calls[0].error);
            assert_eq!(simulated[0].calls[0].gas_used, minimum, "{context}");
            match simulate(short).await {
                Ok(simulated) => assert!(!simulated[0].calls[0].status, "{context}"),
                Err(error) => {
                    assert!(error.to_string().contains("intrinsic gas too low"), "{context}")
                }
            }

            // The write itself has other ciphertext bytes. The pool names the minimum it
            // requires of it, and a wallet reaches it from the twin's estimate without adding a
            // plaintext-to-ciphertext delta of its own.
            let write = build(false, 6_000_000);
            let write_gas = WireGas::new(&write.input, to.is_create(), sender.signature_gas());
            let mut below = write.clone();
            below.gas_limit = write_gas.pool_minimum() - 1;
            let ClientError::Call(error) =
                send(&client, &sender.sign(&below)).await.expect_err("below the pool minimum")
            else {
                panic!("{context}: expected a call error")
            };
            let data: Value = serde_json::from_str(error.data().unwrap().get())?;
            assert_eq!(
                data["minimumGasLimit"],
                format!("{:#x}", write_gas.pool_minimum()),
                "{context}: {data}"
            );

            let mut limited = write.clone();
            limited.gas_limit = (estimate + write_gas.intrinsic.saturating_sub(twin_gas.intrinsic))
                .max(write_gas.pool_minimum());
            let hash = send(&client, &sender.sign(&limited)).await?;
            node.advance_block().await?;
            let receipt: Value = get(&client, "eth_getTransactionReceipt", rpc_params![hash]).await;
            assert_eq!(receipt["status"], "0x1", "{context}");
            assert_eq!(
                receipt["gasUsed"],
                format!("{:#x}", write_gas.pool_minimum()),
                "{context}: block execution charges the ciphertext minimum"
            );
        }
    }
    Ok(())
}
