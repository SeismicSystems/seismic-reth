use super::*;
use alloy_consensus::{Transaction, Typed2718};
use alloy_eips::eip2718::Encodable2718;
use reth_seismic_chainspec::SEISMIC_DEV;
use seismic_alloy_consensus::ML_DSA_65_SIGNATURE_GAS;

const KINDS: [BenchmarkTxKind; 4] = [
    BenchmarkTxKind::PqEip1559,
    BenchmarkTxKind::EcdsaEip1559,
    BenchmarkTxKind::PqSeismic,
    BenchmarkTxKind::EcdsaSeismic,
];

fn parent(number: u64) -> ParentBlock {
    ParentBlock { chain_id: SEISMIC_DEV.chain().id(), number, hash: B256::repeat_byte(7) }
}

fn build(config: &BenchmarkConfig, number: u64) -> Vec<Recovered<SeismicTransactionSigned>> {
    benchmark_transactions(config, parent(number), |_| Ok::<_, core::convert::Infallible>(0))
        .unwrap()
}

#[test]
fn tx_kind_parses_every_documented_name() {
    for (name, kind) in
        ["pq-eip1559", "ecdsa-eip1559", "pq-seismic", "ecdsa-seismic"].into_iter().zip(KINDS)
    {
        assert_eq!(name.parse::<BenchmarkTxKind>().unwrap(), kind);
    }
    assert!("eip1559".parse::<BenchmarkTxKind>().is_err());
}

/// Every benchmark sender, of both schemes, is funded in the dev genesis, and the contract
/// the transactions call is deployed there. The genesis gas limit fits a default block.
#[test]
fn dev_genesis_funds_the_senders_and_holds_the_contract() {
    let alloc = &SEISMIC_DEV.genesis.alloc;
    let senders = pq_account_addresses().into_iter().chain(ecdsa_account_addresses().unwrap());
    for address in senders {
        let account = alloc.get(&address).unwrap_or_else(|| panic!("{address} is not funded"));
        assert!(!account.balance.is_zero(), "{address} has no balance");
    }
    let contract = alloc.get(&GAS_CONSUMER_ADDRESS).expect("GasConsumer is not in genesis");
    assert!(contract.code.as_ref().is_some_and(|code| !code.is_empty()));

    let config = BenchmarkConfig::default();
    let worst_case: u64 =
        build(&config, 0).iter().map(|tx| tx.gas_limit()).sum::<u64>() + 1_000_000;
    assert!(SEISMIC_DEV.genesis.gas_limit >= worst_case);
}

#[test]
fn generated_transactions_have_the_requested_shape() {
    for tx_kind in KINDS {
        let config = BenchmarkConfig { txn_count: 5, tx_kind, ..Default::default() };
        let transactions = build(&config, 3);
        assert_eq!(transactions.len(), 5);
        let targets = gas_targets(config.target_gas, config.std_dev, 5, 3);

        for (tx, target) in transactions.iter().zip(targets) {
            assert_eq!(tx.to(), Some(GAS_CONSUMER_ADDRESS));
            assert_eq!(tx.chain_id(), Some(SEISMIC_DEV.chain().id()));
            assert_eq!(tx.signature().as_ml_dsa65().is_some(), tx_kind.is_pq());
            assert_eq!(
                tx.ty() == seismic_alloy_consensus::SEISMIC_TX_TYPE_ID,
                tx_kind.is_shielded()
            );
            assert_eq!(tx.ty() == 2, !tx_kind.is_shielded());

            let signature_gas = if tx_kind.is_pq() { ML_DSA_65_SIGNATURE_GAS } else { 0 };
            let shielded = if tx_kind.is_shielded() { SHIELDED_GAS_HEADROOM } else { 0 };
            assert_eq!(tx.gas_limit(), target + GAS_HEADROOM + signature_gas + shielded);

            // The signature verifies and the transaction survives the strict wire decoder
            // that blocks and the pool use.
            let raw = tx.inner().encoded_2718();
            let decoded =
                <SeismicTransactionSigned as alloy_eips::eip2718::Decodable2718>::decode_2718(
                    &mut raw.as_slice(),
                )
                .unwrap();
            assert_eq!(decoded.try_into_recovered().unwrap().signer(), tx.signer());
        }
    }
}

/// A shielded transaction's input is the calldata encrypted to the node's dev key.
#[test]
fn shielded_calldata_decrypts_under_the_dev_network_key() {
    let config =
        BenchmarkConfig { txn_count: 1, tx_kind: BenchmarkTxKind::PqSeismic, ..Default::default() };
    let tx = build(&config, 0).remove(0);
    let target = gas_targets(config.target_gas, config.std_dev, 1, 0).remove(0);

    let metadata = tx.inner().metadata(tx.signer()).unwrap();
    let plaintext =
        metadata.decrypt_request(TxIoKeypair::well_known().secret_key(), tx.input()).unwrap();
    assert_eq!(plaintext, consume_gas_calldata(target).to_vec());
}

/// Transaction sizes, which are what the benchmark is for.
#[test]
fn post_quantum_transactions_are_larger_by_the_expected_amount() {
    let size = |tx_kind| {
        let config = BenchmarkConfig { txn_count: 1, tx_kind, ..Default::default() };
        build(&config, 0).remove(0).inner().encode_2718_len()
    };
    let (pq, ecdsa) = (size(BenchmarkTxKind::PqEip1559), size(BenchmarkTxKind::EcdsaEip1559));
    let (pq_shielded, ecdsa_shielded) =
        (size(BenchmarkTxKind::PqSeismic), size(BenchmarkTxKind::EcdsaSeismic));
    assert!(ecdsa < 200, "{ecdsa}");
    assert!((5_300..5_500).contains(&pq), "{pq}");
    assert!((1_250..1_400).contains(&ecdsa_shielded), "{ecdsa_shielded}");
    assert!((6_450..6_650).contains(&pq_shielded), "{pq_shielded}");
}

/// Senders advance with the parent block and a sender used twice in one block gets
/// consecutive nonces on top of its state nonce.
#[test]
fn senders_rotate_and_nonces_follow_state() {
    let config = BenchmarkConfig { txn_count: BENCHMARK_ACCOUNTS + 2, ..Default::default() };
    let transactions =
        benchmark_transactions(&config, parent(0), |_| Ok::<_, core::convert::Infallible>(9))
            .unwrap();
    let addresses = pq_account_addresses();
    assert_eq!(transactions[0].signer(), addresses[0]);
    assert_eq!(transactions[0].nonce(), 9);
    assert_eq!(transactions[1].signer(), addresses[1]);
    // The first sender comes round again after every account was used once.
    assert_eq!(transactions[BENCHMARK_ACCOUNTS].signer(), addresses[0]);
    assert_eq!(transactions[BENCHMARK_ACCOUNTS].nonce(), 10);

    let config = BenchmarkConfig { txn_count: 300, ..Default::default() };
    assert_eq!(build(&config, 1)[0].signer(), addresses[300]);
    assert_eq!(build(&config, 4)[0].signer(), addresses[200]);
}

#[test]
fn gas_targets_are_reproducible_and_follow_the_distribution() {
    assert_eq!(gas_targets(140_975, 49_436, 300, 7), gas_targets(140_975, 49_436, 300, 7));
    assert_ne!(gas_targets(140_975, 49_436, 300, 7), gas_targets(140_975, 49_436, 300, 8));
    assert_eq!(gas_targets(100, 0, 3, 0), vec![100; 3]);

    let samples = gas_targets(140_975, 49_436, 20_000, 1);
    let mean = samples.iter().sum::<u64>() as f64 / samples.len() as f64;
    assert!((mean - 140_975.0).abs() < 2_000.0, "{mean}");
}

/// Prints the genesis allocation of the benchmark senders. Run with
/// `cargo test -p reth-seismic-payload-builder print_benchmark_alloc -- --ignored --nocapture`
/// when [`BENCHMARK_ACCOUNTS`] or [`account_seed`] changes, then merge the output into
/// `crates/seismic/chainspec/res/genesis/dev.json`.
#[test]
#[ignore = "generator for the dev genesis allocation"]
fn print_benchmark_alloc() {
    for address in pq_account_addresses().into_iter().chain(ecdsa_account_addresses().unwrap()) {
        println!("BENCHMARK_ALLOC {address:?}");
    }
}
