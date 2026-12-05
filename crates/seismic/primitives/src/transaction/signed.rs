//! A signed Seismic transaction.

use alloc::vec::Vec;
use alloy_consensus::{
    Signed, Transaction, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy, Typed2718,
};
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Result, Encodable2718},
    eip2930::AccessList,
    eip7702::SignedAuthorization,
};
use alloy_evm::FromRecoveredTx;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxHash, TxKind, Uint, B256};
use alloy_rlp::Header;
use core::{
    hash::{Hash, Hasher},
    mem,
    ops::Deref,
};
use derive_more::{AsRef, Deref};
#[cfg(any(test, feature = "reth-codec"))]
use proptest as _;
#[cfg(feature = "reth-codec")]
use reth_codecs::Compact;
use reth_primitives_traits::{
    sync::OnceLock, transaction::signed::RecoveryError, InMemorySize, SignedTransaction,
    SignerRecoverable,
};
use revm_context::TxEnv;
use seismic_alloy_consensus::{
    seismic_eip2718_encode, seismic_eip2718_encoded_length, InputDecryptionElements,
    InputDecryptionElementsError, SeismicSignature, SeismicSigned, SeismicSignedTx,
    SeismicTxEnvelope, SeismicTypedTransaction, TxSeismic, TxSeismicElements, TxSeismicMetadata,
};
use seismic_revm::SeismicTransaction;

// Seismic imports, not used by upstream
use alloy_evm::FromTxWithEncoded;

/// Signed transaction.
///
/// [`SeismicTransactionSigned`] is a wrapper around a [`SeismicTypedTransaction`] enum,
/// which can be Seismic(TxSeismic) with additional fields, or Ethereum compatible transactions.
#[cfg_attr(any(test, feature = "reth-codec"), reth_codecs::add_arbitrary_tests(rlp))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "SignedFields"))]
#[derive(Clone, Eq, AsRef, Deref)]
pub struct SeismicTransactionSigned {
    /// Transaction hash
    #[cfg_attr(feature = "serde", serde(skip))]
    hash: OnceLock<TxHash>,
    /// The transaction signature values
    signature: SeismicSignature,
    /// Raw transaction info
    #[deref]
    #[as_ref]
    transaction: SeismicTypedTransaction,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct SignedFields {
    signature: SeismicSignature,
    transaction: SeismicTypedTransaction,
}

#[cfg(feature = "serde")]
impl TryFrom<SignedFields> for SeismicTransactionSigned {
    type Error = &'static str;

    fn try_from(fields: SignedFields) -> Result<Self, Self::Error> {
        Self::checked(Self::new_unhashed(fields.transaction, fields.signature))
    }
}

// Confidential transaction fields must never be exposed by incidental `Debug` logging.
impl core::fmt::Debug for SeismicTransactionSigned {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SeismicTransactionSigned")
            .field("hash", &self.hash.get())
            .field("transaction_type", &Typed2718::ty(self))
            .field("signature", &"<redacted>")
            .field("transaction", &"<redacted>")
            .finish()
    }
}

impl SeismicTransactionSigned {
    fn checked(tx: Self) -> Result<Self, &'static str> {
        seismic_alloy_consensus::supports_signature(&tx.transaction, &tx.signature)
            .then_some(tx)
            .ok_or("unsupported transaction signature")
    }

    /// Creates a new signed transaction from the given transaction, signature and hash.
    pub fn new(
        transaction: SeismicTypedTransaction,
        signature: SeismicSignature,
        hash: B256,
    ) -> Self {
        Self { hash: hash.into(), signature, transaction }
    }

    /// Consumes the type and returns the transaction.
    #[inline]
    pub fn into_transaction(self) -> SeismicTypedTransaction {
        self.transaction
    }

    /// Returns the transaction.
    #[inline]
    pub const fn transaction(&self) -> &SeismicTypedTransaction {
        &self.transaction
    }

    /// Returns the transaction signature.
    #[inline]
    pub const fn signature(&self) -> &SeismicSignature {
        &self.signature
    }

    /// Splits the `SeismicTransactionSigned` into its transaction and signature.
    pub fn split(self) -> (SeismicTypedTransaction, SeismicSignature) {
        (self.transaction, self.signature)
    }

    /// Creates a new signed transaction from the given transaction and signature without the hash.
    ///
    /// Note: this only calculates the hash on the first [`SeismicTransactionSigned::hash`] call.
    pub fn new_unhashed(transaction: SeismicTypedTransaction, signature: SeismicSignature) -> Self {
        Self { hash: Default::default(), signature, transaction }
    }

    /// Splits the transaction into parts.
    pub fn into_parts(self) -> (SeismicTypedTransaction, SeismicSignature, B256) {
        let hash = *self.hash.get_or_init(|| self.recalculate_hash());
        (self.transaction, self.signature, hash)
    }
}

impl SignerRecoverable for SeismicTransactionSigned {
    fn recover_signer(&self) -> Result<Address, RecoveryError> {
        if !seismic_alloy_consensus::supports_signature(self, &self.signature) {
            return Err(alloy_consensus::crypto::RecoveryError::new());
        }
        self.signature.recover_signer(&self.transaction.signature_hash())
    }

    fn recover_signer_unchecked(&self) -> Result<Address, RecoveryError> {
        if !seismic_alloy_consensus::supports_signature(self, &self.signature) {
            return Err(alloy_consensus::crypto::RecoveryError::new());
        }
        self.signature.recover_signer_unchecked(&self.transaction.signature_hash())
    }
}

impl SignedTransaction for SeismicTransactionSigned {
    fn tx_hash(&self) -> &TxHash {
        self.hash.get_or_init(|| self.recalculate_hash())
    }

    fn recalculate_hash(&self) -> B256 {
        keccak256(self.encoded_2718())
    }
}

macro_rules! impl_from_ecdsa_signed {
    ($($tx:ident),*) => {
        $(
            impl From<Signed<$tx, Signature>> for SeismicTransactionSigned {
                fn from(value: Signed<$tx, Signature>) -> Self {
                    let (tx, sig, hash) = value.into_parts();
                    Self::new(tx.into(), SeismicSignature::Ecdsa(sig), hash)
                }
            }
        )*
    };
}

impl_from_ecdsa_signed!(TxLegacy, TxEip2930, TxEip1559, TxEip4844, TxEip7702);

// A generic signed value can carry any signature even when the transaction cannot.
macro_rules! impl_try_from_signed {
    ($sig:ty, $into_parts:path, $($tx:ty),+) => {$(
        impl TryFrom<Signed<$tx, $sig>> for SeismicTransactionSigned {
            type Error = alloy_rlp::Error;

            fn try_from(value: Signed<$tx, $sig>) -> Result<Self, Self::Error> {
                let (tx, signature, hash) = $into_parts(value);
                Self::checked(Self::new(tx.into(), signature.into(), hash))
                    .map_err(alloy_rlp::Error::Custom)
            }
        }
    )+};
}

impl_try_from_signed!(Signature, Signed::into_parts, TxSeismic, SeismicTypedTransaction);
impl_try_from_signed!(
    SeismicSignature,
    SeismicSignedTx::into_parts,
    TxEip2930,
    TxEip1559,
    TxSeismic,
    SeismicTypedTransaction
);

// PoolTransaction requires an infallible conversion from its already-recovered pooled envelope.
// Network ingress checks admissibility on decoding and verifies the sender before this conversion.
impl From<SeismicTxEnvelope> for SeismicTransactionSigned {
    fn from(value: SeismicTxEnvelope) -> Self {
        let signature = value.signature();
        let hash = value.tx_hash();
        Self::new(value.into(), signature, hash)
    }
}

impl TryFrom<SeismicTransactionSigned> for SeismicTxEnvelope {
    type Error = alloy_rlp::Error;

    fn try_from(value: SeismicTransactionSigned) -> Result<Self, Self::Error> {
        SeismicSigned::<SeismicTypedTransaction>::from(value).try_into()
    }
}

impl From<SeismicTransactionSigned> for SeismicSigned<SeismicTypedTransaction> {
    fn from(value: SeismicTransactionSigned) -> Self {
        let (tx, sig, hash) = value.into_parts();
        Self::new_unchecked(tx, sig, hash)
    }
}

// This function converts reth types (SeismicTransactionSigned) to revm types
// (SeismicTransaction<TxEnv>)
impl FromRecoveredTx<SeismicTransactionSigned> for SeismicTransaction<TxEnv> {
    fn from_recovered_tx(tx: &SeismicTransactionSigned, sender: Address) -> Self {
        let tx_hash = *tx.tx_hash();
        let signature_gas = tx.signature.intrinsic_gas();
        let base = match &tx.transaction {
            SeismicTypedTransaction::Legacy(tx) => TxEnv::from_recovered_tx(tx, sender),
            SeismicTypedTransaction::Eip2930(tx) => TxEnv::from_recovered_tx(tx, sender),
            SeismicTypedTransaction::Eip1559(tx) => TxEnv::from_recovered_tx(tx, sender),
            SeismicTypedTransaction::Eip4844(tx) => TxEnv::from_recovered_tx(tx, sender),
            SeismicTypedTransaction::Eip7702(tx) => TxEnv::from_recovered_tx(tx, sender),
            SeismicTypedTransaction::Seismic(tx) => TxEnv::from_recovered_tx(tx, sender),
        };
        let (gas_payment, signed_read) = match &tx.transaction {
            SeismicTypedTransaction::Seismic(tx) => {
                (alloy_evm::tx::gas_payment_to_env(tx.gas_payment), tx.seismic_elements.signed_read)
            }
            _ => (seismic_revm::GasPayment::Auto, false),
        };
        let tx = Self {
            base,
            tx_hash,
            decryption_failed: false,
            wire_input: None,
            signed_read,
            gas_payment,
            signature_gas,
        };
        tracing::debug!(%tx_hash, "converted recovered transaction");
        tx
    }
}

impl FromTxWithEncoded<SeismicTransactionSigned> for SeismicTransaction<TxEnv> {
    fn from_encoded_tx(tx: &SeismicTransactionSigned, sender: Address, _encoded: Bytes) -> Self {
        Self::from_recovered_tx(tx, sender)
    }
}

impl InMemorySize for SeismicTransactionSigned {
    #[inline]
    fn size(&self) -> usize {
        mem::size_of::<TxHash>() + self.transaction.size() + self.signature.size()
    }
}

impl alloy_rlp::Encodable for SeismicTransactionSigned {
    fn encode(&self, out: &mut dyn alloy_rlp::bytes::BufMut) {
        self.network_encode(out);
    }

    fn length(&self) -> usize {
        let mut payload_length = self.encode_2718_len();
        if !self.is_legacy() {
            payload_length += Header { list: false, payload_length }.length();
        }

        payload_length
    }
}

impl alloy_rlp::Decodable for SeismicTransactionSigned {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Self::network_decode(buf).map_err(Into::into)
    }
}

impl Encodable2718 for SeismicTransactionSigned {
    fn type_flag(&self) -> Option<u8> {
        if Typed2718::is_legacy(self) {
            None
        } else {
            Some(self.ty())
        }
    }

    fn encode_2718_len(&self) -> usize {
        match &self.transaction {
            SeismicTypedTransaction::Legacy(tx) => {
                seismic_eip2718_encoded_length(tx, &self.signature)
            }
            SeismicTypedTransaction::Eip2930(tx) => {
                seismic_eip2718_encoded_length(tx, &self.signature)
            }
            SeismicTypedTransaction::Eip1559(tx) => {
                seismic_eip2718_encoded_length(tx, &self.signature)
            }
            SeismicTypedTransaction::Eip4844(tx) => {
                seismic_eip2718_encoded_length(tx, &self.signature)
            }
            SeismicTypedTransaction::Eip7702(tx) => {
                seismic_eip2718_encoded_length(tx, &self.signature)
            }
            SeismicTypedTransaction::Seismic(tx) => {
                seismic_eip2718_encoded_length(tx, &self.signature)
            }
        }
    }

    fn encode_2718(&self, out: &mut dyn alloy_rlp::BufMut) {
        match &self.transaction {
            SeismicTypedTransaction::Legacy(tx) => seismic_eip2718_encode(tx, &self.signature, out),
            SeismicTypedTransaction::Eip2930(tx) => {
                seismic_eip2718_encode(tx, &self.signature, out)
            }
            SeismicTypedTransaction::Eip1559(tx) => {
                seismic_eip2718_encode(tx, &self.signature, out)
            }
            SeismicTypedTransaction::Eip4844(tx) => {
                seismic_eip2718_encode(tx, &self.signature, out)
            }
            SeismicTypedTransaction::Eip7702(tx) => {
                seismic_eip2718_encode(tx, &self.signature, out)
            }
            SeismicTypedTransaction::Seismic(tx) => {
                seismic_eip2718_encode(tx, &self.signature, out)
            }
        }
    }
}

// Decoding goes through `SeismicTxEnvelope`, so blocks and the pool accept exactly the same
// transactions. That decoder rejects signed reads (an RPC `eth_call` construct that must never
// execute as a state transition) and the transaction types Seismic does not support.
impl Decodable2718 for SeismicTransactionSigned {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        SeismicTxEnvelope::typed_decode(ty, buf).map(Into::into)
    }

    fn fallback_decode(buf: &mut &[u8]) -> Eip2718Result<Self> {
        SeismicTxEnvelope::fallback_decode(buf).map(Into::into)
    }
}

impl Transaction for SeismicTransactionSigned {
    fn chain_id(&self) -> Option<u64> {
        self.deref().chain_id()
    }

    fn nonce(&self) -> u64 {
        self.deref().nonce()
    }

    fn gas_limit(&self) -> u64 {
        self.deref().gas_limit()
    }

    fn gas_price(&self) -> Option<u128> {
        self.deref().gas_price()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.deref().max_fee_per_gas()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.deref().max_priority_fee_per_gas()
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.deref().max_fee_per_blob_gas()
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.deref().priority_fee_or_price()
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.deref().effective_gas_price(base_fee)
    }

    fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        self.deref().effective_tip_per_gas(base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        self.deref().is_dynamic_fee()
    }

    fn kind(&self) -> TxKind {
        self.deref().kind()
    }

    fn is_create(&self) -> bool {
        self.deref().is_create()
    }

    fn value(&self) -> Uint<256, 4> {
        self.deref().value()
    }

    fn input(&self) -> &Bytes {
        self.deref().input()
    }

    fn access_list(&self) -> Option<&AccessList> {
        self.deref().access_list()
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.deref().blob_versioned_hashes()
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.deref().authorization_list()
    }
}

impl InputDecryptionElements for SeismicTransactionSigned {
    fn get_decryption_elements(&self) -> Result<TxSeismicElements, InputDecryptionElementsError> {
        self.transaction.get_decryption_elements()
    }

    fn get_input(&self) -> Result<Bytes, InputDecryptionElementsError> {
        self.transaction.get_input()
    }

    fn set_input(&mut self, input: Bytes) -> Result<(), InputDecryptionElementsError> {
        self.transaction.set_input(input)
    }

    fn metadata(&self, sender: Address) -> Result<TxSeismicMetadata, InputDecryptionElementsError> {
        match &self.transaction {
            SeismicTypedTransaction::Seismic(tx) => tx.metadata(sender),
            _ => {
                Err(InputDecryptionElementsError::UnsupportedTxType(format!("{}", self.tx_type())))
            }
        }
    }
}

impl Typed2718 for SeismicTransactionSigned {
    fn ty(&self) -> u8 {
        self.deref().ty()
    }
}

impl PartialEq for SeismicTransactionSigned {
    fn eq(&self, other: &Self) -> bool {
        self.signature == other.signature &&
            self.transaction == other.transaction &&
            self.tx_hash() == other.tx_hash()
    }
}

impl Hash for SeismicTransactionSigned {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.signature.hash(state);
        self.transaction.hash(state);
    }
}

#[cfg(feature = "reth-codec")]
impl reth_codecs::Compact for SeismicTransactionSigned {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        let start = buf.as_mut().len();

        // Placeholder for bitflags.
        // The first byte uses 4 bits as flags: IsCompressed[1bit], TxType[2bits], Signature[1bit]
        buf.put_u8(0);

        let sig_bit = self.signature.to_compact(buf) as u8;
        let zstd_bit = self.transaction.input().len() >= 32;

        // The `Compact` trait does not support fallible encoding.
        // Compression failure indicates a catastrophic system error like OOM/corruption.
        // Panicking here is intentional since silently corrupting data would be worse.
        #[allow(clippy::expect_used)]
        let tx_bits = if zstd_bit {
            let mut tmp = Vec::with_capacity(256);
            if cfg!(feature = "std") {
                reth_zstd_compressors::TRANSACTION_COMPRESSOR.with(|compressor| {
                    let mut compressor = compressor.borrow_mut();
                    let tx_bits = self.transaction.to_compact(&mut tmp);
                    buf.put_slice(&compressor.compress(&tmp).expect("Failed to compress"));
                    tx_bits as u8
                })
            } else {
                let mut compressor = reth_zstd_compressors::create_tx_compressor();
                let tx_bits = self.transaction.to_compact(&mut tmp);
                buf.put_slice(
                    &compressor
                        .compress(&tmp)
                        .expect("zstd compression with static dictionary should never fail"),
                );
                tx_bits as u8
            }
        } else {
            self.transaction.to_compact(buf) as u8
        };

        debug_assert!(
            start < buf.as_mut().len(),
            "buffer invariant violated: start index {start} >= buffer length {}",
            buf.as_mut().len()
        );

        // Replace bitflags with the actual values
        // SAFETY: debug_assert above verifies start < len, and we reserved space at line 583
        #[allow(clippy::indexing_slicing)]
        {
            buf.as_mut()[start] = sig_bit | (tx_bits << 1) | ((zstd_bit as u8) << 3);
        }

        buf.as_mut().len() - start
    }

    // `_len` is intentionally unused: the encoding is self-describing — the leading bitflags byte
    // carries the tx type, signature presence, and zstd bit, and each field decodes itself from
    // there, so the total byte length is never needed. This matches upstream reth's
    // `TransactionSigned::from_compact`, which likewise ignores the `len`/identifier arg rather
    // than treating it as a byte length.
    fn from_compact(mut buf: &[u8], _len: usize) -> (Self, &[u8]) {
        use bytes::Buf;

        // The first byte uses 4 bits as flags: IsCompressed[1], TxType[2], Signature[1]
        let bitflags = buf.get_u8() as usize;

        let sig_bit = bitflags & 1;
        let (signature, buf) = SeismicSignature::from_compact(buf, sig_bit);
        let (transaction, buf) = Self::compact_body(buf, bitflags);

        assert!(Self::is_storable(&transaction, &signature), "unsupported stored transaction");
        (Self { signature, transaction, hash: Default::default() }, buf)
    }

    /// Fallible decode for DB and static-file rows. A malformed signature (unknown scheme tag,
    /// truncation, wrong length prefix) or a signature the transaction type cannot carry returns
    /// `None` without panicking. Only the transaction body still goes through the panicking
    /// upstream decoders, so the unwind boundary is kept around that part alone.
    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], _len: usize) -> Option<(Self, &[u8])> {
        let (&bitflags, buf) = buf.split_first()?;
        let bitflags = bitflags as usize;

        let (signature, buf) = SeismicSignature::try_from_compact(buf, bitflags & 1)?;
        let (transaction, buf) =
            std::panic::catch_unwind(|| Self::compact_body(buf, bitflags)).ok()?;

        Self::is_storable(&transaction, &signature)
            .then(|| (Self { signature, transaction, hash: Default::default() }, buf))
    }
}

#[cfg(feature = "reth-codec")]
impl SeismicTransactionSigned {
    /// Decodes the transaction body that follows the signature in a compact row. `bitflags` is
    /// the row's leading flags byte.
    fn compact_body(buf: &[u8], bitflags: usize) -> (SeismicTypedTransaction, &[u8]) {
        let zstd_bit = bitflags >> 3;
        // zstd path: the tx body is decoded from a *separate* decompressed buffer, so we can't
        // cheaply tell how many bytes of the original (compressed) `buf` the frame occupied. We
        // therefore return `buf` un-advanced (as if nothing was consumed). This matches upstream
        // reth's `TransactionSigned`/`OpTypedTransaction` Compact impls, and is sound because a
        // compressed tx is always the terminal field of its enclosing record, so the returned
        // remainder is never read.
        if zstd_bit != 0 {
            if cfg!(feature = "std") {
                reth_zstd_compressors::TRANSACTION_DECOMPRESSOR.with(|decompressor| {
                    let mut decompressor = decompressor.borrow_mut();

                    // TODO: enforce that zstd is only present at a "top" level type
                    let transaction_type = (bitflags & 0b110) >> 1;
                    let (transaction, _) = SeismicTypedTransaction::from_compact(
                        decompressor.decompress(buf),
                        transaction_type,
                    );

                    (transaction, buf)
                })
            } else {
                let mut decompressor = reth_zstd_compressors::create_tx_decompressor();
                let transaction_type = (bitflags & 0b110) >> 1;
                let (transaction, _) = SeismicTypedTransaction::from_compact(
                    decompressor.decompress(buf),
                    transaction_type,
                );

                (transaction, buf)
            }
        } else {
            let transaction_type = bitflags >> 1;
            SeismicTypedTransaction::from_compact(buf, transaction_type)
        }
    }

    /// Whether a stored row may pair `transaction` with `signature`: the scheme must be
    /// admissible for the transaction type, and signed reads are never stored.
    fn is_storable(transaction: &SeismicTypedTransaction, signature: &SeismicSignature) -> bool {
        seismic_alloy_consensus::supports_signature(transaction, signature) &&
            !matches!(transaction, SeismicTypedTransaction::Seismic(tx) if tx.seismic_elements.signed_read)
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for SeismicTransactionSigned {
    #[allow(clippy::unwrap_used)] // Test/arbitrary code - panic on failure is acceptable
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        // A signed-read seismic tx is intentionally non-decodable from the wire (replay guard,
        // see `decode_2718_rejects_signed_read_write`), so it can't round-trip through RLP/2718.
        // `SeismicTransactionSigned` is the consensus type and never legitimately carries a
        // signed read, so keep the generator producing valid wire txs by clearing the flag.
        let mut transaction = SeismicTypedTransaction::arbitrary(u)?;
        if let SeismicTypedTransaction::Seismic(tx) = &mut transaction {
            tx.seismic_elements.signed_read = false;
        }
        let signature = if matches!(
            &transaction,
            SeismicTypedTransaction::Eip2930(_) |
                SeismicTypedTransaction::Eip1559(_) |
                SeismicTypedTransaction::Seismic(_)
        ) && bool::arbitrary(u)?
        {
            if let SeismicTypedTransaction::Seismic(tx) = &mut transaction {
                tx.authorization_list.clear();
            }
            SeismicSignature::MlDsa65(seismic_alloy_consensus::PqSignature::arbitrary(u)?)
        } else {
            SeismicSignature::Ecdsa(Signature::arbitrary(u)?)
        };

        Ok(Self::new_unhashed(transaction, signature))
    }
}

/// Bincode-compatible transaction type serde implementations.
#[cfg(feature = "serde-bincode-compat")]
pub mod serde_bincode_compat {
    use alloc::borrow::Cow;
    use alloy_consensus::{
        transaction::serde_bincode_compat::{TxEip1559, TxEip2930, TxEip7702, TxLegacy},
        TxEip4844,
    };
    use alloy_primitives::TxHash;
    use reth_primitives_traits::{serde_bincode_compat::SerdeBincodeCompat, SignedTransaction};
    use seismic_alloy_consensus::{serde_bincode_compat::TxSeismic, SeismicSignature};
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

    /// Bincode-compatible [`super::SeismicTypedTransaction`] serde implementation.
    #[derive(Debug, Serialize, Deserialize)]
    #[allow(missing_docs)]
    enum SeismicTypedTransaction<'a> {
        Legacy(TxLegacy<'a>),
        Eip2930(TxEip2930<'a>),
        Eip1559(TxEip1559<'a>),
        Eip7702(TxEip7702<'a>),
        Seismic(seismic_alloy_consensus::serde_bincode_compat::TxSeismic<'a>),
        Eip4844(TxEip4844),
    }

    impl<'a> From<&'a super::SeismicTypedTransaction> for SeismicTypedTransaction<'a> {
        fn from(value: &'a super::SeismicTypedTransaction) -> Self {
            match value {
                super::SeismicTypedTransaction::Legacy(tx) => Self::Legacy(TxLegacy::from(tx)),
                super::SeismicTypedTransaction::Eip2930(tx) => Self::Eip2930(TxEip2930::from(tx)),
                super::SeismicTypedTransaction::Eip1559(tx) => Self::Eip1559(TxEip1559::from(tx)),
                super::SeismicTypedTransaction::Eip4844(tx) => Self::Eip4844(tx.clone()),
                super::SeismicTypedTransaction::Eip7702(tx) => Self::Eip7702(TxEip7702::from(tx)),
                super::SeismicTypedTransaction::Seismic(tx) => Self::Seismic(TxSeismic::from(tx)),
            }
        }
    }

    impl<'a> From<SeismicTypedTransaction<'a>> for super::SeismicTypedTransaction {
        fn from(value: SeismicTypedTransaction<'a>) -> Self {
            match value {
                SeismicTypedTransaction::Legacy(tx) => Self::Legacy(tx.into()),
                SeismicTypedTransaction::Eip2930(tx) => Self::Eip2930(tx.into()),
                SeismicTypedTransaction::Eip1559(tx) => Self::Eip1559(tx.into()),
                SeismicTypedTransaction::Eip7702(tx) => Self::Eip7702(tx.into()),
                SeismicTypedTransaction::Seismic(tx) => Self::Seismic(tx.into()),
                SeismicTypedTransaction::Eip4844(tx) => Self::Eip4844(tx),
            }
        }
    }

    /// Bincode-compatible [`super::SeismicTransactionSigned`] serde implementation.
    #[derive(Debug)]
    pub struct SeismicTransactionSigned<'a>(Cow<'a, super::SeismicTransactionSigned>);

    #[derive(Serialize, Deserialize)]
    struct Fields<'a> {
        hash: TxHash,
        signature: Cow<'a, SeismicSignature>,
        transaction: SeismicTypedTransaction<'a>,
    }

    impl Serialize for SeismicTransactionSigned<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            Fields {
                hash: *self.0.tx_hash(),
                signature: Cow::Borrowed(self.0.signature()),
                transaction: self.0.transaction().into(),
            }
            .serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for SeismicTransactionSigned<'_> {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let fields = Fields::deserialize(deserializer)?;
            let tx = super::SeismicTransactionSigned::try_from(super::SignedFields {
                transaction: fields.transaction.into(),
                signature: fields.signature.into_owned(),
            })
            .map_err(D::Error::custom)?;
            if *tx.tx_hash() != fields.hash {
                return Err(D::Error::custom("transaction hash mismatch"));
            }
            Ok(Self(Cow::Owned(tx)))
        }
    }

    impl<'a> From<&'a super::SeismicTransactionSigned> for SeismicTransactionSigned<'a> {
        fn from(value: &'a super::SeismicTransactionSigned) -> Self {
            Self(Cow::Borrowed(value))
        }
    }

    impl From<SeismicTransactionSigned<'_>> for super::SeismicTransactionSigned {
        fn from(value: SeismicTransactionSigned<'_>) -> Self {
            value.0.into_owned()
        }
    }

    impl SerdeBincodeCompat for super::SeismicTransactionSigned {
        type BincodeRepr<'a> = SeismicTransactionSigned<'a>;

        fn as_repr(&self) -> Self::BincodeRepr<'_> {
            self.into()
        }

        fn from_repr(repr: Self::BincodeRepr<'_>) -> Self {
            repr.into()
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)] // Test code - expect on failure is acceptable
#[allow(clippy::unwrap_used)] // Test code - unwrap on failure is acceptable
#[allow(clippy::panic)] // Test code - panic on failure is acceptable
mod tests {
    use core::str::FromStr;

    use reth_seismic_test_utils::{
        get_signed_seismic_tx, get_signing_address, get_signing_private_key,
    };

    use super::*;
    use alloy_consensus::SignableTransaction;
    use alloy_primitives::{aliases::U96, hex, Signature, U256};
    use proptest::proptest;
    use proptest_arbitrary_interop::arb;
    use reth_codecs::Compact;
    use seismic_alloy_consensus::{
        address_from_public_key, GasPayment, PqSignature, ML_DSA_65_SIGNATURE_GAS,
    };
    use seismic_crypto::pq::{Kem, SignatureScheme, TxIoKeypair, TxKem, TxSignatureScheme};
    use seismic_revm::transaction::abstraction::SeismicTxTr;
    use std::{cell::Cell, sync::Once};

    #[cfg(feature = "serde-bincode-compat")]
    #[test]
    fn serde_checks_scheme_admissibility_and_stored_hash() {
        let valid = SeismicTransactionSigned::new_unhashed(
            TxEip1559::default().into(),
            dummy_pq_signature(),
        );
        let invalid = SeismicTransactionSigned::new(
            TxLegacy::default().into(),
            dummy_pq_signature(),
            B256::ZERO,
        );
        for (tx, supported) in [(valid, true), (invalid, false)] {
            let json = serde_json::to_vec(&tx).unwrap();
            assert_eq!(
                serde_json::from_slice::<SeismicTransactionSigned>(&json).is_ok(),
                supported
            );
            let repr = serde_bincode_compat::SeismicTransactionSigned::from(&tx);
            let bytes = bincode::serialize(&repr).unwrap();
            let decoded =
                bincode::deserialize::<serde_bincode_compat::SeismicTransactionSigned<'_>>(&bytes);
            if supported {
                assert_eq!(SeismicTransactionSigned::from(decoded.unwrap()), tx);
                let (body, sig) = tx.split();
                let bad_hash = SeismicTransactionSigned::new(body, sig, B256::ZERO);
                let bytes = bincode::serialize(
                    &serde_bincode_compat::SeismicTransactionSigned::from(&bad_hash),
                )
                .unwrap();
                assert!(
                    bincode::deserialize::<serde_bincode_compat::SeismicTransactionSigned<'_>>(
                        &bytes
                    )
                    .is_err()
                );
            } else {
                assert!(decoded.is_err());
            }
        }
    }

    #[test]
    fn typed_conversion_rejects_pq_on_legacy() {
        let generic = SeismicSigned::new_unchecked(
            SeismicTypedTransaction::Legacy(TxLegacy::default()),
            dummy_pq_signature(),
            B256::ZERO,
        );
        assert!(SeismicTransactionSigned::try_from(generic).is_err());
    }

    #[test]
    fn recover_signer_test() {
        let signed_tx = get_signed_seismic_tx(B256::ZERO);
        let recovered_signer = signed_tx.recover_signer().expect("Failed to recover signer");

        let expected_signer = get_signing_address();

        assert_eq!(recovered_signer, expected_signer);
    }

    /// A post-quantum signature of the right shape. It does not verify for the transactions it is
    /// put on: decoding checks lengths only.
    fn dummy_pq_signature() -> SeismicSignature {
        SeismicSignature::ml_dsa65_sign(&get_signing_private_key(), &B256::ZERO)
    }

    fn dummy_ecdsa_signature() -> SeismicSignature {
        SeismicSignature::Ecdsa(Signature::new(U256::from(1), U256::from(1), false))
    }

    fn seismic_signed_tx_with_sig(
        signed_read: bool,
        to: TxKind,
        input: Bytes,
        signature: SeismicSignature,
    ) -> SeismicTransactionSigned {
        let tx = TxSeismic {
            chain_id: 5124,
            nonce: 0,
            gas_price: 1,
            gas_limit: 21_000,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
            to,
            value: U256::ZERO,
            input,
            seismic_elements: TxSeismicElements {
                encapsulated_key: TxSeismicElements::default().encapsulated_key,
                encryption_nonce: U96::ZERO,
                message_version: 2,
                recent_block_hash: B256::ZERO,
                expires_at_block: 1,
                signed_read,
            },
            authorization_list: vec![],
        };
        SeismicTransactionSigned::new_unhashed(SeismicTypedTransaction::Seismic(tx), signature)
    }

    fn seismic_signed_tx(signed_read: bool, to: TxKind, input: Bytes) -> SeismicTransactionSigned {
        seismic_signed_tx_with_sig(signed_read, to, input, dummy_pq_signature())
    }

    #[test]
    fn payment_selector_survives_execution_conversions() {
        let sender = Address::with_last_byte(0x42);
        let token = Address::with_last_byte(0x43);
        for gas_payment in [
            seismic_alloy_consensus::GasPayment::Auto,
            seismic_alloy_consensus::GasPayment::Native,
            seismic_alloy_consensus::GasPayment::Token(token),
        ] {
            for signed_read in [false, true] {
                let mut signed = seismic_signed_tx(
                    signed_read,
                    TxKind::Call(token),
                    Bytes::from_static(b"selector conversion"),
                );
                let SeismicTypedTransaction::Seismic(tx) = &mut signed.transaction else {
                    panic!("expected seismic transaction")
                };
                tx.gas_payment = gas_payment;
                let expected = alloy_evm::tx::gas_payment_to_env(gas_payment);
                let encoded = signed.encoded_2718().into();
                let recovered = SeismicTransaction::<TxEnv>::from_recovered_tx(&signed, sender);
                let from_encoded =
                    SeismicTransaction::<TxEnv>::from_encoded_tx(&signed, sender, encoded);
                for env in [recovered, from_encoded] {
                    assert_eq!(env.gas_payment, expected);
                    assert_eq!(env.signed_read, signed_read);
                    assert_eq!(env.tx_hash, *signed.tx_hash());
                    assert_eq!(env.base.caller, sender);
                    assert_eq!(env.base.data, signed.input().clone());
                    assert_eq!(env.base.value, signed.value());
                    assert!(!env.decryption_failed);
                }
                // Preserving signed-read metadata must not make it admissible on the wire.
                let raw = signed.encoded_2718();
                assert_eq!(
                    SeismicTransactionSigned::decode_2718(&mut raw.as_slice()).is_err(),
                    signed_read,
                );
            }
        }
    }

    #[test]
    fn supported_standard_transactions_keep_hash_and_wire_encoding() {
        let pq_sig = dummy_pq_signature();
        let ecdsa_sig = Signature::new(U256::from(1), U256::from(1), false);
        let standard: [SeismicTxEnvelope; 7] = [
            SignableTransaction::<SeismicSignature>::into_signed(
                TxEip2930::default(),
                pq_sig.clone(),
            )
            .into(),
            SignableTransaction::<SeismicSignature>::into_signed(TxEip1559::default(), pq_sig)
                .into(),
            SignableTransaction::<Signature>::into_signed(TxLegacy::default(), ecdsa_sig).into(),
            SignableTransaction::<Signature>::into_signed(TxEip2930::default(), ecdsa_sig).into(),
            SignableTransaction::<Signature>::into_signed(TxEip1559::default(), ecdsa_sig).into(),
            SignableTransaction::<Signature>::into_signed(TxEip4844::default(), ecdsa_sig).into(),
            SignableTransaction::<Signature>::into_signed(TxEip7702::default(), ecdsa_sig).into(),
        ];
        for envelope in standard {
            let expected_wire = envelope.encoded_2718();
            let expected_hash = *envelope.tx_hash();
            let expected_sig = envelope.signature();
            let mut wire = expected_wire.as_slice();
            let signed = SeismicTransactionSigned::decode_2718(&mut wire).unwrap();
            assert!(wire.is_empty());
            assert_eq!(signed.signature, expected_sig);
            assert_eq!(*signed.tx_hash(), expected_hash);
            assert_eq!(signed.encoded_2718(), expected_wire);
            assert_eq!(
                SeismicTxEnvelope::try_from(signed.clone()).unwrap().encoded_2718(),
                expected_wire
            );
            assert_eq!(signed.signature_hash(), envelope.signature_hash());
        }
    }

    #[test]
    fn pq_on_ecdsa_only_transactions_does_not_decode() {
        let pq_sig = dummy_pq_signature();
        let unsupported: [SeismicTransactionSigned; 3] = [
            SeismicTransactionSigned::new_unhashed(TxLegacy::default().into(), pq_sig.clone()),
            SeismicTransactionSigned::new_unhashed(TxEip4844::default().into(), pq_sig.clone()),
            SeismicTransactionSigned::new_unhashed(TxEip7702::default().into(), pq_sig),
        ];
        for signed in unsupported {
            assert!(SeismicTxEnvelope::try_from(signed.clone()).is_err());
            let wire = signed.encoded_2718();
            assert!(SeismicTransactionSigned::decode_2718(&mut wire.as_slice()).is_err());
        }
    }

    #[test]
    fn ecdsa_signed_standard_transactions_decode_identically_to_ethereum() {
        let signature = Signature::new(U256::from(1), U256::from(1), false);
        let standard: [alloy_consensus::TxEnvelope; 5] = [
            TxLegacy::default().into_signed(signature).into(),
            TxEip2930::default().into_signed(signature).into(),
            TxEip1559::default().into_signed(signature).into(),
            TxEip4844::default().into_signed(signature).into(),
            TxEip7702::default().into_signed(signature).into(),
        ];
        for envelope in standard {
            let wire = envelope.encoded_2718();
            let decoded = SeismicTransactionSigned::decode_2718(&mut wire.as_slice()).unwrap();
            assert!(decoded.signature().is_ecdsa());
            assert_eq!(decoded.signature().intrinsic_gas(), 0);
            assert_eq!(*decoded.tx_hash(), *envelope.tx_hash());
            assert_eq!(decoded.encoded_2718(), wire);
        }
    }

    #[test]
    fn pq_seismic_transactions_with_authorizations_do_not_decode_but_ecdsa_do() {
        let auth = SignedAuthorization::new_unchecked(
            alloy_eips::eip7702::Authorization {
                chain_id: U256::from(1),
                address: Address::ZERO,
                nonce: 0,
            },
            0,
            U256::from(1),
            U256::from(1),
        );

        let mut pq_signed = seismic_signed_tx(false, TxKind::Call(Address::ZERO), Bytes::new());
        if let SeismicTypedTransaction::Seismic(tx) = &mut pq_signed.transaction {
            tx.authorization_list = vec![auth.clone()];
        }
        let pq_wire = pq_signed.encoded_2718();
        assert!(SeismicTransactionSigned::decode_2718(&mut pq_wire.as_slice()).is_err());

        let mut ecdsa_signed = seismic_signed_tx_with_sig(
            false,
            TxKind::Call(Address::ZERO),
            Bytes::new(),
            dummy_ecdsa_signature(),
        );
        if let SeismicTypedTransaction::Seismic(tx) = &mut ecdsa_signed.transaction {
            tx.authorization_list = vec![auth];
        }
        let ecdsa_wire = ecdsa_signed.encoded_2718();
        let decoded = SeismicTransactionSigned::decode_2718(&mut ecdsa_wire.as_slice()).unwrap();
        assert_eq!(decoded, ecdsa_signed);
    }

    #[test]
    fn standard_execution_conversions_use_auto_and_per_scheme_signature_gas() {
        let transactions: [SeismicTypedTransaction; 5] = [
            TxLegacy::default().into(),
            TxEip2930::default().into(),
            TxEip1559::default().into(),
            TxEip4844::default().into(),
            TxEip7702::default().into(),
        ];
        for transaction in transactions {
            for sig in [dummy_ecdsa_signature(), dummy_pq_signature()] {
                let expected_sig_gas = sig.intrinsic_gas();
                let signed = SeismicTransactionSigned::new_unhashed(transaction.clone(), sig);
                let env = SeismicTransaction::<TxEnv>::from_encoded_tx(
                    &signed,
                    Address::with_last_byte(0x42),
                    signed.encoded_2718().into(),
                );
                assert_eq!(env.gas_payment, seismic_revm::GasPayment::Auto);
                assert!(!env.signed_read);
                assert_eq!(env.tx_hash, *signed.tx_hash());
                assert_eq!(env.signature_gas, expected_sig_gas);
                assert_eq!(env.wire_input, None);
            }
        }
    }

    #[test]
    fn payment_selector_survives_signed_storage_and_wire_roundtrips() {
        for sig in [dummy_pq_signature(), dummy_ecdsa_signature()] {
            for gas_payment in [
                seismic_alloy_consensus::GasPayment::Auto,
                seismic_alloy_consensus::GasPayment::Native,
                seismic_alloy_consensus::GasPayment::Token(Address::with_last_byte(0x43)),
            ] {
                for input_len in [1, 64] {
                    let mut signed = seismic_signed_tx_with_sig(
                        false,
                        TxKind::Create,
                        Bytes::from(vec![0x24; input_len]),
                        sig.clone(),
                    );
                    let SeismicTypedTransaction::Seismic(tx) = &mut signed.transaction else {
                        panic!("expected seismic transaction")
                    };
                    tx.gas_payment = gas_payment;
                    let expected_hash = *signed.tx_hash();
                    let envelope = SeismicTxEnvelope::try_from(signed.clone()).unwrap();
                    assert_eq!(SeismicTransactionSigned::from(envelope.clone()), signed);
                    let mut compact = Vec::new();
                    let len = signed.to_compact(&mut compact);
                    let (decoded, _) = SeismicTransactionSigned::from_compact(&compact, len);
                    assert_eq!(decoded, signed);
                    assert_eq!(*decoded.tx_hash(), expected_hash);
                    let (decoded_envelope, _) = SeismicTxEnvelope::from_compact(&compact, len);
                    assert_eq!(decoded_envelope, envelope);
                    let raw = signed.encoded_2718();
                    let decoded =
                        SeismicTransactionSigned::decode_2718(&mut raw.as_slice()).unwrap();
                    assert_eq!(decoded, signed);
                    assert_eq!(*decoded.tx_hash(), expected_hash);
                }
            }
        }
    }

    thread_local! {
        static PANICS: Cell<usize> = const { Cell::new(0) };
    }

    /// Runs `f` and returns its result with the number of panics raised on this thread while it
    /// ran, including panics that a `catch_unwind` swallowed.
    fn count_panics<R>(f: impl FnOnce() -> R) -> (R, usize) {
        static HOOK: Once = Once::new();
        HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                PANICS.with(|panics| panics.set(panics.get() + 1));
                previous(info);
            }));
        });
        let before = PANICS.with(Cell::get);
        let out = f();
        (out, PANICS.with(Cell::get) - before)
    }

    fn compact_row(signed: &SeismicTransactionSigned) -> Vec<u8> {
        let mut row = Vec::new();
        signed.to_compact(&mut row);
        row
    }

    /// Bytes a stored ML-DSA-65 row spends on the flags byte, the scheme tag and the two
    /// length-prefixed signature parts, i.e. everything in front of the transaction body.
    const PQ_ROW_SIGNATURE_END: usize =
        2 + 4 + PqSignature::PUBLIC_KEY_LEN + 4 + PqSignature::SIGNATURE_LEN;

    /// A stored seismic transaction row whose ML-DSA-65 signature part is rebuilt with the given
    /// scheme tag and length prefixes; the flags byte and transaction body are valid.
    fn pq_compact_row(tag: u8, public_key_prefix: usize, signature_prefix: usize) -> Vec<u8> {
        let valid = compact_row(&seismic_signed_tx(false, TxKind::Create, Bytes::new()));
        let (head, body) = valid.split_at(PQ_ROW_SIGNATURE_END);
        let mut row = vec![*head.first().unwrap(), tag];
        row.extend((public_key_prefix as u32).to_be_bytes());
        row.extend(vec![1; PqSignature::PUBLIC_KEY_LEN]);
        row.extend((signature_prefix as u32).to_be_bytes());
        row.extend(vec![2; PqSignature::SIGNATURE_LEN]);
        row.extend(body);
        row
    }

    #[test]
    fn try_from_compact_roundtrips_both_schemes_without_panicking() {
        for sig in [dummy_pq_signature(), dummy_ecdsa_signature()] {
            // One input below and one above the zstd threshold.
            for input_len in [1, 64] {
                let signed = seismic_signed_tx_with_sig(
                    false,
                    TxKind::Create,
                    Bytes::from(vec![0x24; input_len]),
                    sig.clone(),
                );
                let row = compact_row(&signed);
                let (decoded, panics) =
                    count_panics(|| SeismicTransactionSigned::try_from_compact(&row, row.len()));
                assert_eq!(decoded.unwrap().0, signed);
                assert_eq!(panics, 0);
                assert_eq!(SeismicTransactionSigned::from_compact(&row, row.len()).0, signed);
            }
        }
    }

    #[test]
    fn try_from_compact_rejects_bad_signatures_without_panicking() {
        let (pk_len, sig_len) = (PqSignature::PUBLIC_KEY_LEN, PqSignature::SIGNATURE_LEN);
        let valid = pq_compact_row(0x01, pk_len, sig_len);
        assert!(
            SeismicTransactionSigned::try_from_compact(&valid, valid.len()).is_some(),
            "the row builder must produce a decodable row when nothing is corrupted"
        );

        let pq_on_legacy = compact_row(&SeismicTransactionSigned::new_unhashed(
            SeismicTypedTransaction::Legacy(TxLegacy::default()),
            dummy_pq_signature(),
        ));
        let rows = [
            ("empty row", Vec::new()),
            ("flags byte only", valid.iter().copied().take(1).collect()),
            ("unknown signature tag", pq_compact_row(0xff, pk_len, sig_len)),
            ("short public key length prefix", pq_compact_row(0x01, pk_len - 1, sig_len)),
            ("long public key length prefix", pq_compact_row(0x01, pk_len + 1, sig_len)),
            ("wrong signature length prefix", pq_compact_row(0x01, pk_len, sig_len + 1)),
            (
                "truncated inside the public key",
                valid.iter().copied().take(PQ_ROW_SIGNATURE_END - sig_len - 5).collect(),
            ),
            (
                "truncated inside the signature",
                valid.iter().copied().take(PQ_ROW_SIGNATURE_END - 1).collect(),
            ),
            ("ML-DSA-65 on a legacy transaction", pq_on_legacy),
        ];
        for (name, row) in rows {
            let (decoded, panics) =
                count_panics(|| SeismicTransactionSigned::try_from_compact(&row, row.len()));
            assert!(decoded.is_none(), "{name} must not decode");
            assert_eq!(panics, 0, "{name} must be rejected without unwinding");
        }
    }

    #[test]
    fn try_from_compact_contains_body_decoder_panics() {
        // A well-formed ECDSA signature in front of a zstd-flagged body that is not a zstd frame:
        // only the upstream body decoder is left to panic, and the row still decodes to `None`.
        let mut row = vec![0b1000, 0x00];
        row.extend([1; 64]);
        row.extend([0xff; 16]);
        let (decoded, panics) =
            count_panics(|| SeismicTransactionSigned::try_from_compact(&row, row.len()));
        assert!(decoded.is_none());
        assert_eq!(panics, 1);
    }

    /// Build the EIP-2718 bytes of a signed seismic tx with the given `signed_read`/`to`.
    /// The signature is arbitrary: the consensus decoder gates on `signed_read`/`to`
    /// before any recovery, so a dummy signature exercises the path we care about.
    fn encoded_seismic_tx(signed_read: bool, to: TxKind) -> Vec<u8> {
        let signed = seismic_signed_tx(signed_read, to, Bytes::new());
        let mut buf = Vec::new();
        signed.encode_2718(&mut buf);
        buf
    }

    /// Regression test for the signed-read replay-as-write gap (issue #383): the consensus
    /// decoder — used by engine `newPayload`, the block executor, and p2p block bodies — must
    /// reject a signed-read seismic call, so a block proposer can't smuggle one past the
    /// (pooled-type) mempool/RPC gate and replay it as a state-changing tx.
    #[test]
    fn decode_2718_rejects_signed_read_write() {
        let encoded = encoded_seismic_tx(true, TxKind::Call(Address::with_last_byte(1)));
        let result = SeismicTransactionSigned::decode_2718(&mut &encoded[..]);
        assert!(result.is_err(), "consensus decoder must reject signed-read call");
    }

    /// The gate is on `signed_read` alone, not `to`: a signed-read create is rejected just like
    /// a signed-read call.
    #[test]
    fn decode_2718_rejects_signed_read_create() {
        let encoded = encoded_seismic_tx(true, TxKind::Create);
        let result = SeismicTransactionSigned::decode_2718(&mut &encoded[..]);
        assert!(result.is_err(), "consensus decoder must reject signed-read create");
    }

    /// Ordinary (non-signed-read) seismic writes must still decode unaffected.
    #[test]
    fn decode_2718_accepts_non_signed_read_write() {
        let encoded = encoded_seismic_tx(false, TxKind::Call(Address::with_last_byte(1)));
        SeismicTransactionSigned::decode_2718(&mut &encoded[..])
            .expect("non-signed-read seismic write must decode");
    }

    proptest! {
        #[test]
        fn test_roundtrip_2718(reth_tx in arb::<SeismicTransactionSigned>()) {

            let mut signed_tx_bytes = Vec::<u8>::new();
            reth_tx.encode_2718(&mut signed_tx_bytes);
            let recovered_tx = SeismicTransactionSigned::decode_2718(&mut &signed_tx_bytes[..])
                .expect("Failed to decode transaction");
            assert_eq!(recovered_tx, reth_tx);

        }

        #[test]
        fn test_roundtrip_compact_encode_envelope(reth_tx in arb::<SeismicTransactionSigned>()) {
            let mut expected_buf = Vec::<u8>::new();
            let expected_len = reth_tx.to_compact(&mut expected_buf);

            let mut actual_but  = Vec::<u8>::new();
            let alloy_tx = SeismicTxEnvelope::<TxEip4844>::try_from(reth_tx).unwrap();
            let actual_len = alloy_tx.to_compact(&mut actual_but);

            assert_eq!(actual_but, expected_buf);
            assert_eq!(actual_len, expected_len);
        }

        #[test]
        fn test_roundtrip_compact_decode_envelope(reth_tx in arb::<SeismicTransactionSigned>()) {
            let mut buf = Vec::<u8>::new();
            let len = reth_tx.to_compact(&mut buf);

            let (actual_tx, _) = SeismicTxEnvelope::<TxEip4844>::from_compact(&buf, len);
            let expected_tx = SeismicTxEnvelope::<TxEip4844>::try_from(reth_tx).unwrap();

            assert_eq!(actual_tx, expected_tx);
        }
    }

    #[test]
    fn signed_transaction_debug_redacts_calldata() {
        const PRIVATE_INPUT: &[u8] = b"private-signed-transaction-input";

        let signed = seismic_signed_tx(
            false,
            TxKind::Call(Address::with_last_byte(1)),
            Bytes::from_static(PRIVATE_INPUT),
        );
        let debug = format!("{signed:?}");
        let marker = hex::encode(PRIVATE_INPUT);

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&marker), "private signed transaction input leaked: {debug}");
    }

    #[test]
    fn test_typed_data_signature() {
        let tx = TxSeismic {
            chain_id: 5124,
            nonce: 47,
            gas_price: 360000,
            gas_limit: 169477,
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
            to: TxKind::Call(
                Address::from_str("0x3ab946eec2553114040de82d2e18798a51cf1e14").unwrap(),
            ),
            value: U256::from_str("1000000000000000").unwrap(),
            input: Bytes::from_str("0xf05bb3655142e855b09496062e5bd8e54852857b4e1f6c771ca9a44fcb4ecbd5cba03a534367563204044bb9466b04ae770ab4f1").unwrap(),
            seismic_elements: TxSeismicElements {
                encapsulated_key: TxSeismicElements::default().encapsulated_key,
                encryption_nonce: U96::from_str("38883482092810179043846363626").unwrap(),
                message_version: 2,
                recent_block_hash: alloy_primitives::B256::from_slice(&hex::decode("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef").unwrap()),
                expires_at_block: 1000000,
                signed_read: false,
            },
            authorization_list: vec![],
        };

        let signed = SeismicTransactionSigned::new_unhashed(
            SeismicTypedTransaction::Seismic(tx),
            dummy_pq_signature(),
        );

        let sender = Address::from_str("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266").unwrap();
        let recovered = SeismicTransaction::<TxEnv>::from_recovered_tx(&signed, sender);

        assert_eq!(recovered.tx_hash(), signed.recalculate_hash());
    }

    #[test]
    fn cross_language_ts_wire_vectors_verify_and_decrypt() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/pq-vectors.json")).unwrap();

        let hex_bytes = |v: &serde_json::Value| -> Vec<u8> {
            hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
        };
        let hex_b256 = |v: &serde_json::Value| -> B256 { B256::from_slice(&hex_bytes(v)) };
        let hex_addr =
            |v: &serde_json::Value| -> Address { Address::from_str(v.as_str().unwrap()).unwrap() };

        let signing_seed: [u8; 32] = hex_bytes(&fixture["signer"]["seed"]).try_into().unwrap();
        let signing_key = TxSignatureScheme::signing_key_from_seed(&signing_seed);
        let public_key = TxSignatureScheme::public_key(&signing_key);
        assert_eq!(public_key, hex_bytes(&fixture["signer"]["publicKey"]));
        assert_eq!(address_from_public_key(&public_key), hex_addr(&fixture["signer"]["address"]));

        let tee_seed: [u8; 64] = hex_bytes(&fixture["tee"]["seed"]).try_into().unwrap();
        let tee_keypair = TxIoKeypair::from_seed(&tee_seed);
        assert_eq!(
            tee_keypair.public_key(),
            hex_bytes(&fixture["tee"]["encapsulationKey"]).as_slice()
        );

        let writes: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../testdata/pq-typed-writes.json")).unwrap();
        assert_eq!(writes.len(), 2);
        for v in &writes {
            let raw = hex_bytes(&v["raw"]);
            let mut remaining = raw.as_slice();
            let signed = SeismicTransactionSigned::decode_2718(&mut remaining).unwrap();
            assert!(remaining.is_empty());
            assert_eq!(signed.encoded_2718(), raw);
            assert_eq!(*signed.tx_hash(), hex_b256(&v["txHash"]));
            assert_eq!(signed.signature_hash(), hex_b256(&v["signingHash"]));
            let sender = signed.recover_signer().unwrap();
            assert_eq!(sender, hex_addr(&v["sender"]));
            let plaintext = signed
                .metadata(sender)
                .unwrap()
                .decrypt_request(tee_keypair.secret_key(), signed.input())
                .unwrap();
            assert_eq!(plaintext, hex_bytes(&v["plaintextCalldata"]));
            let SeismicTypedTransaction::Seismic(tx) = signed.transaction() else {
                panic!("expected a shielded write");
            };
            assert_eq!(tx.seismic_elements.message_version, 2);
            match v["name"].as_str().unwrap() {
                "pqCreateToken" => {
                    assert!(signed.signature().is_pq());
                    assert!(tx.to.is_create());
                    assert!(matches!(tx.gas_payment, GasPayment::Token(_)));
                    assert!(tx.authorization_list.is_empty());
                }
                "ecdsaAuthorization" => {
                    assert!(!signed.signature().is_pq());
                    assert!(tx.to.is_call());
                    assert_eq!(tx.authorization_list.len(), 1);
                    assert!(tx.authorization_list[0].recover_authority().is_ok());
                }
                name => panic!("unknown vector {name}"),
            }
        }

        // 1. shieldedWrite (PQ 0x4a)
        {
            let v = &fixture["shieldedWrite"];
            let raw = hex_bytes(&v["raw"]);
            let mut slice = raw.as_slice();
            let signed = SeismicTransactionSigned::decode_2718(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert!(signed.signature().is_pq());
            assert_eq!(signed.signature().intrinsic_gas(), ML_DSA_65_SIGNATURE_GAS);
            assert_eq!(*signed.tx_hash(), hex_b256(&v["txHash"]));
            assert_eq!(signed.signature_hash(), hex_b256(&v["signingHash"]));
            let sender = signed.recover_signer().unwrap();
            assert_eq!(sender, hex_addr(&v["sender"]));
            assert_eq!(signed.encoded_2718(), raw);

            let meta = signed.metadata(sender).unwrap();
            assert_eq!(meta.encode_as_aad(), hex_bytes(&v["aad"]));
            let ss = TxKem::decapsulate(
                tee_keypair.secret_key(),
                meta.seismic_elements.encapsulated_key.as_ref(),
            )
            .unwrap();
            assert_eq!(ss.as_bytes().as_slice(), hex_bytes(&v["sharedSecret"]).as_slice());
            let plaintext = meta.decrypt_request(tee_keypair.secret_key(), signed.input()).unwrap();
            assert_eq!(plaintext, hex_bytes(&v["plaintextCalldata"]));
        }

        // 2. signedRead (PQ 0x4a) — rejected by block/txpool decoder, accepted by call decoder
        {
            let v = &fixture["signedRead"];
            let raw = hex_bytes(&v["raw"]);
            assert!(
                SeismicTransactionSigned::decode_2718(&mut raw.as_slice()).is_err(),
                "signed read must be rejected by consensus decoder"
            );
            let mut slice = raw.as_slice();
            let env = SeismicTxEnvelope::decode_2718_permit_seismic_calls(&mut slice).unwrap();
            assert!(slice.is_empty());
            let signed = SeismicTransactionSigned::from(env);
            assert!(signed.signature().is_pq());
            assert_eq!(*signed.tx_hash(), hex_b256(&v["txHash"]));
            assert_eq!(signed.signature_hash(), hex_b256(&v["signingHash"]));
            let sender = signed.recover_signer().unwrap();
            assert_eq!(sender, hex_addr(&v["sender"]));

            let meta = signed.metadata(sender).unwrap();
            assert_eq!(meta.encode_as_aad(), hex_bytes(&v["aad"]));
            let ss = TxKem::decapsulate(
                tee_keypair.secret_key(),
                meta.seismic_elements.encapsulated_key.as_ref(),
            )
            .unwrap();
            assert_eq!(ss.as_bytes().as_slice(), hex_bytes(&v["sharedSecret"]).as_slice());
            let plaintext = meta.decrypt_request(tee_keypair.secret_key(), signed.input()).unwrap();
            assert_eq!(plaintext, hex_bytes(&v["plaintextCalldata"]));

            let resp_ciphertext = Bytes::from(hex_bytes(&v["encryptedResponse"]));
            let resp_plaintext = meta.client_decrypt(&resp_ciphertext, &ss).unwrap();
            assert_eq!(resp_plaintext.as_ref(), hex_bytes(&v["responsePlaintext"]).as_slice());
        }

        // 3. pqEip1559 (PQ 0x02)
        {
            let v = &fixture["pqEip1559"];
            let raw = hex_bytes(&v["raw"]);
            let mut slice = raw.as_slice();
            let signed = SeismicTransactionSigned::decode_2718(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert!(signed.signature().is_pq());
            assert_eq!(signed.signature().intrinsic_gas(), ML_DSA_65_SIGNATURE_GAS);
            assert_eq!(*signed.tx_hash(), hex_b256(&v["txHash"]));
            assert_eq!(signed.signature_hash(), hex_b256(&v["signingHash"]));
            assert_eq!(signed.recover_signer().unwrap(), hex_addr(&v["sender"]));
            assert_eq!(signed.encoded_2718(), raw);
        }

        // 4. ecdsaShieldedWrite (ECDSA 0x4a + ML-KEM-768)
        {
            let v = &fixture["ecdsaShieldedWrite"];
            let raw = hex_bytes(&v["raw"]);
            let mut slice = raw.as_slice();
            let signed = SeismicTransactionSigned::decode_2718(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert!(signed.signature().is_ecdsa());
            assert_eq!(signed.signature().intrinsic_gas(), 0);
            assert_eq!(*signed.tx_hash(), hex_b256(&v["txHash"]));
            assert_eq!(signed.signature_hash(), hex_b256(&v["signingHash"]));
            let sender = signed.recover_signer().unwrap();
            assert_eq!(sender, hex_addr(&v["sender"]));
            assert_eq!(signed.encoded_2718(), raw);

            let meta = signed.metadata(sender).unwrap();
            assert_eq!(meta.encode_as_aad(), hex_bytes(&v["aad"]));
            let ss = TxKem::decapsulate(
                tee_keypair.secret_key(),
                meta.seismic_elements.encapsulated_key.as_ref(),
            )
            .unwrap();
            assert_eq!(ss.as_bytes().as_slice(), hex_bytes(&v["sharedSecret"]).as_slice());
            let plaintext = meta.decrypt_request(tee_keypair.secret_key(), signed.input()).unwrap();
            assert_eq!(plaintext, hex_bytes(&v["plaintextCalldata"]));
        }

        // 5. ecdsaEip1559 (ECDSA 0x02)
        {
            let v = &fixture["ecdsaEip1559"];
            let raw = hex_bytes(&v["raw"]);
            let mut slice = raw.as_slice();
            let signed = SeismicTransactionSigned::decode_2718(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert!(signed.signature().is_ecdsa());
            assert_eq!(signed.signature().intrinsic_gas(), 0);
            assert_eq!(*signed.tx_hash(), hex_b256(&v["txHash"]));
            assert_eq!(signed.signature_hash(), hex_b256(&v["signingHash"]));
            assert_eq!(signed.recover_signer().unwrap(), hex_addr(&v["sender"]));
            assert_eq!(signed.encoded_2718(), raw);
        }
    }
}
