use super::*;

#[test]
fn ecdsa_and_pq_signature_gas_enforcement() {
    let evm_config = test_evm_config();
    let chain_id = SEISMIC_MAINNET.chain().id();

    // A post-quantum signature is only admissible on EIP-2930, EIP-1559 and Seismic
    // transactions, so the signature-gas case runs as an EIP-1559 transaction.
    for (sig_gas, tx_type, expected_min) in
        [(0u64, 0u8, 21_000u64), (TX_SIGNATURE_GAS, 2, 21_000 + TX_SIGNATURE_GAS)]
    {
        // One gas short must fail intrinsic gas validation.
        let mut db = CacheDB::<EmptyDBTyped<ProviderError>>::default();
        let caller = funded_caller(&mut db);
        let mut evm = evm_config.evm_with_env(db, evm_config.evm_env(&exec_header()));
        let mut tx = transfer_tx(caller, Some(chain_id));
        tx.base.tx_type = tx_type;
        tx.signature_gas = sig_gas;
        tx.base.gas_limit = expected_min - 1;
        let res = evm.transact(tx);
        assert!(
            matches!(
                res,
                Err(EVMError::Transaction(InvalidTransaction::CallGasCostMoreThanGasLimit { .. }))
            ),
            "sig_gas={sig_gas}: expected gas limit rejection, got {res:?}"
        );

        // Exact minimum gas must succeed.
        let mut db = CacheDB::<EmptyDBTyped<ProviderError>>::default();
        let caller = funded_caller(&mut db);
        let mut evm = evm_config.evm_with_env(db, evm_config.evm_env(&exec_header()));
        let mut tx = transfer_tx(caller, Some(chain_id));
        tx.base.tx_type = tx_type;
        tx.signature_gas = sig_gas;
        tx.base.gas_limit = expected_min;
        let res = evm.transact(tx).expect("exact minimum gas must succeed");
        assert!(res.result.is_success());
        assert_eq!(res.result.gas_used(), expected_min);
    }
}

/// Block execution rejects post-quantum signature gas on a transaction shape that cannot
/// carry a post-quantum signature, whatever gas limit it offers. The same environment
/// without signature gas (an ECDSA transaction) still executes.
#[test]
fn pq_signature_gas_on_inadmissible_tx_is_rejected_at_execution() {
    let evm_config = test_evm_config();
    let chain_id = SEISMIC_MAINNET.chain().id();
    let transact = |tx_type: u8, sig_gas: u64| {
        let mut db = CacheDB::<EmptyDBTyped<ProviderError>>::default();
        let caller = funded_caller(&mut db);
        let mut evm = evm_config.evm_with_env(db, evm_config.evm_env(&exec_header()));
        let mut tx = transfer_tx(caller, Some(chain_id));
        tx.base.tx_type = tx_type;
        tx.signature_gas = sig_gas;
        tx.base.gas_limit = 21_000 + TX_SIGNATURE_GAS;
        evm.transact(tx)
    };

    let res = transact(0, TX_SIGNATURE_GAS);
    assert!(
        matches!(res, Err(EVMError::Transaction(InvalidTransaction::PqSignatureNotSupported))),
        "legacy env with signature gas must be rejected, got {res:?}"
    );
    assert!(transact(0, 0).is_ok(), "ECDSA legacy env must still execute");
    for admissible_type in [1, 2, seismic_alloy_consensus::SEISMIC_TX_TYPE_ID] {
        let res = transact(admissible_type, TX_SIGNATURE_GAS);
        assert!(res.is_ok(), "type {admissible_type:#x} must admit signature gas: {res:?}");
    }
}
