use alloy_consensus::{transaction::Recovered, BlobTransactionValidationError, Typed2718};
use alloy_eips::{
    eip2930::AccessList, eip7594::BlobTransactionSidecarVariant, eip7702::SignedAuthorization,
    Encodable2718,
};
use alloy_primitives::{Address, Bytes, TxHash, TxKind, B256, U256};
use c_kzg::KzgSettings;
use core::fmt::{self, Debug};
use reth_primitives_traits::{InMemorySize, SignedTransaction};
use reth_seismic_primitives::SeismicTransactionSigned;
use reth_transaction_pool::{
    EthBlobTransactionSidecar, EthPoolTransaction, EthPooledTransaction, PoolTransaction,
};
use seismic_alloy_consensus::SeismicTxEnvelope;
use std::sync::Arc;

/// Pool Transaction for Seismic.
#[derive(Clone, derive_more::Deref)]
pub struct SeismicPooledTransaction<Cons = SeismicTransactionSigned, Pooled = SeismicTxEnvelope> {
    #[deref]
    inner: EthPooledTransaction<Cons>,
    /// The pooled transaction type.
    _pd: core::marker::PhantomData<Pooled>,
}

// Keep pooled transaction payloads out of incidental `Debug` logging.
impl<Cons: SignedTransaction, Pooled> fmt::Debug for SeismicPooledTransaction<Cons, Pooled> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeismicPooledTransaction")
            .field("hash", self.inner.transaction.tx_hash())
            .field("transaction_type", &self.inner.transaction.ty())
            .field("transaction", &"<redacted>")
            .finish()
    }
}

impl<Cons: SignedTransaction, Pooled> SeismicPooledTransaction<Cons, Pooled> {
    /// Create a new [`SeismicPooledTransaction`].
    pub fn new(transaction: Recovered<Cons>, encoded_length: usize) -> Self {
        Self {
            inner: EthPooledTransaction::new(transaction, encoded_length),
            _pd: core::marker::PhantomData,
        }
    }
}

impl<Cons, Pooled> PoolTransaction for SeismicPooledTransaction<Cons, Pooled>
where
    Cons: SignedTransaction + From<Pooled>,
    Pooled: SignedTransaction + TryFrom<Cons, Error: core::error::Error>,
{
    type TryFromConsensusError = <Pooled as TryFrom<Cons>>::Error;
    type Consensus = Cons;
    type Pooled = Pooled;

    fn hash(&self) -> &TxHash {
        self.inner.transaction.tx_hash()
    }

    fn sender(&self) -> Address {
        self.inner.transaction.signer()
    }

    fn sender_ref(&self) -> &Address {
        self.inner.transaction.signer_ref()
    }

    fn cost(&self) -> &U256 {
        &self.inner.cost
    }

    fn encoded_length(&self) -> usize {
        self.inner.encoded_length
    }

    fn clone_into_consensus(&self) -> Recovered<Self::Consensus> {
        self.inner.transaction().clone()
    }

    fn into_consensus(self) -> Recovered<Self::Consensus> {
        self.inner.transaction
    }

    fn from_pooled(tx: Recovered<Self::Pooled>) -> Self {
        let encoded_len = tx.encode_2718_len();
        Self::new(tx.convert(), encoded_len)
    }
}

impl<Cons: Typed2718, Pooled> Typed2718 for SeismicPooledTransaction<Cons, Pooled> {
    fn ty(&self) -> u8 {
        self.inner.ty()
    }
}

impl<Cons: InMemorySize, Pooled> InMemorySize for SeismicPooledTransaction<Cons, Pooled> {
    fn size(&self) -> usize {
        self.inner.size()
    }
}

impl<Cons, Pooled> alloy_consensus::Transaction for SeismicPooledTransaction<Cons, Pooled>
where
    Cons: alloy_consensus::Transaction + SignedTransaction, // Ensure Cons has the methods
    Pooled: Debug + Send + Sync + 'static,                  /* From Optimism example, for
                                                             * completeness */
{
    fn chain_id(&self) -> Option<u64> {
        self.inner.chain_id()
    }
    fn nonce(&self) -> u64 {
        self.inner.nonce()
    }
    fn gas_limit(&self) -> u64 {
        self.inner.gas_limit()
    }
    fn gas_price(&self) -> Option<u128> {
        self.inner.gas_price()
    }
    fn max_fee_per_gas(&self) -> u128 {
        self.inner.max_fee_per_gas()
    }
    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.inner.max_priority_fee_per_gas()
    }
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.inner.max_fee_per_blob_gas()
    }
    fn value(&self) -> U256 {
        self.inner.value()
    }
    fn input(&self) -> &Bytes {
        self.inner.input()
    }
    fn access_list(&self) -> Option<&AccessList> {
        self.inner.access_list()
    }
    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.inner.blob_versioned_hashes()
    }
    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.inner.authorization_list()
    }
    fn priority_fee_or_price(&self) -> u128 {
        self.inner.priority_fee_or_price()
    }
    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.inner.effective_gas_price(base_fee)
    }
    fn is_dynamic_fee(&self) -> bool {
        self.inner.is_dynamic_fee()
    }
    fn kind(&self) -> TxKind {
        self.inner.kind()
    }
    fn is_create(&self) -> bool {
        self.inner.is_create()
    }
}

/// Returns per-transaction signature verification gas for pooled transactions.
pub trait SignatureIntrinsicGas {
    /// Additional intrinsic gas charged for this transaction's signature scheme.
    fn signature_intrinsic_gas(&self) -> u64;
}

impl SignatureIntrinsicGas for SeismicTransactionSigned {
    fn signature_intrinsic_gas(&self) -> u64 {
        self.signature().intrinsic_gas()
    }
}

impl<Cons, Pooled> EthPoolTransaction for SeismicPooledTransaction<Cons, Pooled>
where
    Cons: SignedTransaction + From<Pooled> + SignatureIntrinsicGas,
    Pooled: SignedTransaction + TryFrom<Cons>,
    <Pooled as TryFrom<Cons>>::Error: core::error::Error,
{
    fn take_blob(&mut self) -> EthBlobTransactionSidecar {
        EthBlobTransactionSidecar::None
    }

    fn try_into_pooled_eip4844(
        self,
        _sidecar: Arc<BlobTransactionSidecarVariant>,
    ) -> Option<Recovered<Self::Pooled>> {
        None
    }

    fn try_from_eip4844(
        _tx: Recovered<Self::Consensus>,
        _sidecar: BlobTransactionSidecarVariant,
    ) -> Option<Self> {
        None
    }

    fn validate_blob(
        &self,
        _sidecar: &BlobTransactionSidecarVariant,
        _settings: &KzgSettings,
    ) -> Result<(), BlobTransactionValidationError> {
        Err(BlobTransactionValidationError::NotBlobTransaction(self.ty()))
    }

    fn additional_intrinsic_gas(&self) -> u64 {
        self.inner.transaction.signature_intrinsic_gas()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)] // Test code - expect on failure is acceptable
#[allow(clippy::unwrap_used)] // Test code - unwrap on failure is acceptable
#[allow(clippy::panic)] // Test code - panic on failure is acceptable
mod tests {
    use crate::SeismicPooledTransaction;
    use alloy_consensus::{transaction::Recovered, SignableTransaction, Transaction as _};
    use alloy_eips::eip2718::{Decodable2718, Encodable2718};
    use alloy_primitives::{hex, Address, B256};
    use reth_primitives_traits::{transaction::error::InvalidTransactionError, SignedTransaction};
    use reth_provider::test_utils::MockEthProvider;
    use reth_seismic_chainspec::SEISMIC_MAINNET;
    use reth_seismic_primitives::SeismicTransactionSigned;
    use reth_seismic_test_utils::{
        get_seismic_tx, get_signed_seismic_tx, get_signing_address, get_signing_private_key,
        sign_seismic_tx,
    };
    use reth_transaction_pool::{
        blobstore::InMemoryBlobStore, error::InvalidPoolTransactionError,
        validate::EthTransactionValidatorBuilder, PoolTransaction, TransactionOrigin,
        TransactionValidationOutcome,
    };
    use seismic_alloy_consensus::{GasPayment, SeismicSignature, SeismicTxEnvelope};

    #[test]
    fn pooled_transaction_debug_redacts_transaction_input() {
        let signer = Default::default();
        let signed = get_signed_seismic_tx(B256::ZERO);
        let input = hex::encode(signed.input());
        let recovered = Recovered::new_unchecked(signed, signer);
        let encoded_length = recovered.encode_2718_len();
        let pooled: SeismicPooledTransaction =
            SeismicPooledTransaction::new(recovered, encoded_length);
        let debug = format!("{pooled:?}");

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&input), "pooled transaction input leaked: {debug}");
    }

    #[test]
    fn local_backup_wire_and_pooled_conversions_preserve_authenticated_selectors() {
        let key = get_signing_private_key();
        let sender = get_signing_address();
        for message_version in [0, 2] {
            for gas_payment in [
                GasPayment::Auto,
                GasPayment::Native,
                GasPayment::Token(Address::with_last_byte(0x43)),
            ] {
                let mut tx = get_seismic_tx(sender, B256::ZERO);
                tx.gas_payment = gas_payment;
                tx.seismic_elements.message_version = message_version;
                let signature = sign_seismic_tx(&tx, &key);
                let signed: SeismicTransactionSigned =
                    SignableTransaction::<SeismicSignature>::into_signed(tx, signature)
                        .try_into()
                        .unwrap();
                let original = signed.clone().try_into_recovered().unwrap();
                assert_eq!(original.signer(), sender);
                let pool_tx: SeismicPooledTransaction =
                    SeismicPooledTransaction::try_from_consensus(original.clone()).unwrap();
                let pooled = pool_tx.clone().try_into_pooled().unwrap();
                assert_eq!(
                    SeismicPooledTransaction::from_pooled(pooled).into_consensus(),
                    original
                );

                // The backup task persists the entire signed consensus wire bytes, not
                // a request whose omitted JSON selector might accidentally default to Auto.
                let backup = reth_transaction_pool::maintain::TxBackup {
                    rlp: pool_tx.clone_into_consensus().into_inner().encoded_2718().into(),
                    origin: TransactionOrigin::Local,
                };
                let mut wire = backup.rlp.as_ref();
                let restored = SeismicTransactionSigned::decode_2718(&mut wire).unwrap();
                assert!(wire.is_empty());
                assert_eq!(restored, signed);
                assert_eq!(
                    reth_primitives_traits::SignerRecoverable::recover_signer(&restored).unwrap(),
                    sender
                );
                let restored: SeismicPooledTransaction =
                    SeismicPooledTransaction::try_from_consensus(
                        restored.try_into_recovered().unwrap(),
                    )
                    .unwrap();
                assert_eq!(restored.into_consensus(), original);
            }
        }
    }

    #[test]
    fn pooled_wire_rejects_signed_reads_for_every_payment_selector() {
        let key = get_signing_private_key();
        let sender = get_signing_address();
        for gas_payment in
            [GasPayment::Auto, GasPayment::Native, GasPayment::Token(Address::with_last_byte(0x43))]
        {
            let mut tx = get_seismic_tx(sender, B256::ZERO);
            tx.gas_payment = gas_payment;
            tx.seismic_elements.signed_read = true;
            let signature = sign_seismic_tx(&tx, &key);
            let signed: SeismicTransactionSigned =
                SignableTransaction::<SeismicSignature>::into_signed(tx, signature)
                    .try_into()
                    .unwrap();
            let wire = signed.encoded_2718();
            assert!(SeismicTxEnvelope::<alloy_consensus::TxEip4844>::decode_2718(
                &mut wire.as_slice()
            )
            .is_err());
            assert!(SeismicTransactionSigned::decode_2718(&mut wire.as_slice()).is_err());
        }
    }

    #[tokio::test]
    async fn validate_seismic_transaction() {
        // setup validator
        let client = MockEthProvider::default().with_chain_spec(SEISMIC_MAINNET.clone());
        let validator = EthTransactionValidatorBuilder::new(client)
            .no_shanghai()
            .no_cancun()
            .build(InMemoryBlobStore::default());

        // check that a SeismicTypedTransaction::Seismic is valid
        let origin = TransactionOrigin::External;
        let signer = Default::default();
        let signed_seismic_tx = get_signed_seismic_tx(B256::ZERO);
        let signed_recovered = Recovered::new_unchecked(signed_seismic_tx, signer);
        let len = signed_recovered.encode_2718_len();
        let pooled_tx: SeismicPooledTransaction =
            SeismicPooledTransaction::new(signed_recovered, len);

        let outcome = validator.validate_one(origin, pooled_tx);

        match outcome {
            TransactionValidationOutcome::Invalid(
                _,
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::InsufficientFunds(
                    _,
                )),
            ) => {
                // expected since the client (MockEthProvider) state does not have funds for any
                // accounts account balance is one of the last things checked in
                // validate_one, so getting that far good news
            }
            _ => panic!("Did not get expected outcome, got: {outcome:?}"),
        }
    }
}
