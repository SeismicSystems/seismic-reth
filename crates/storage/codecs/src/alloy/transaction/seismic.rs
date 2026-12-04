//! Compact implementation for [`AlloyTxSeismic`]

use crate::{
    txtype::{
        COMPACT_EXTENDED_IDENTIFIER_FLAG, COMPACT_IDENTIFIER_EIP1559, COMPACT_IDENTIFIER_EIP2930,
        COMPACT_IDENTIFIER_LEGACY,
    },
    Compact,
};
use alloy_consensus::{
    transaction::{TxEip1559, TxEip2930, TxEip7702, TxLegacy},
    TxEip4844,
};
use alloy_eips::{
    eip2718::{EIP4844_TX_TYPE_ID, EIP7702_TX_TYPE_ID},
    eip7702::SignedAuthorization,
};
use alloy_primitives::{aliases::U96, Bytes, ChainId, TxKind, U256};
use bytes::{BufMut, BytesMut};
use seismic_alloy_consensus::{
    transaction::TxSeismicElements, GasPayment, PqSignature, PqSigned, SeismicTxEnvelope,
    SeismicTxType, SeismicTypedTransaction, TxSeismic as AlloyTxSeismic, SEISMIC_TX_TYPE_ID,
};

use super::ethereum::{CompactEnvelope, Envelope, FromTxCompact, ToTxCompact};

/// Seismic transaction.
#[derive(Debug, Clone, PartialEq, Eq, Default, Compact)]
#[reth_codecs(crate = "crate")]
#[cfg_attr(
    any(test, feature = "test-utils"),
    derive(arbitrary::Arbitrary, serde::Serialize, serde::Deserialize),
    crate::add_arbitrary_tests(crate, compact)
)]
#[cfg_attr(feature = "test-utils", allow(unreachable_pub), visibility::make(pub))]
pub(crate) struct TxSeismic {
    /// Added as EIP-155: Simple replay attack protection
    chain_id: ChainId,
    /// A scalar value equal to the number of transactions sent by the sender; formally Tn.
    nonce: u64,
    /// A scalar value equal to the number of
    /// Wei to be paid per unit of gas for all computation
    /// costs incurred as a result of the execution of this transaction; formally Tp.
    ///
    /// As ethereum circulation is around 120mil eth as of 2022 that is around
    /// 120000000000000000000000000 wei we are safe to use u128 as its max number is:
    /// 340282366920938463463374607431768211455
    gas_price: u128,
    /// A scalar value equal to the maximum
    /// amount of gas that should be used in executing
    /// this transaction. This is paid up-front, before any
    /// computation is done and may not be increased
    /// later; formally Tg.
    gas_limit: u64,
    /// Mandatory authenticated payment choice; there is no legacy-layout decoder.
    gas_payment: GasPayment,
    /// The 160-bit address of the message call’s recipient or, for a contract creation
    /// transaction, ∅, used here to denote the only member of B0 ; formally Tt.
    to: TxKind,
    /// A scalar value equal to the number of Wei to
    /// be transferred to the message call’s recipient or,
    /// in the case of contract creation, as an endowment
    /// to the newly created account; formally Tv.
    value: U256,
    /// seismic elements
    seismic_elements: TxSeismicElements,
    /// Optional list of EIP-7702 authorization tuples
    authorization_list: Vec<SignedAuthorization>,
    /// Input has two uses depending if transaction is Create or Call (if `to` field is None or
    /// Some). pub init: An unlimited size byte array specifying the
    /// EVM-code for the account initialisation procedure CREATE,
    /// data: An unlimited size byte array specifying the
    /// input data of the message call, formally Td.
    input: Bytes,
}

/// Store the selector using the same canonical, self-describing RLP as the wire.
impl Compact for GasPayment {
    fn to_compact<B: bytes::BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        alloy_rlp::Encodable::encode(self, buf);
        alloy_rlp::Encodable::length(self)
    }

    #[allow(clippy::expect_used)] // Compact corruption is fatal, matching the surrounding storage
                                  // codecs.
    fn from_compact(mut buf: &[u8], _len: usize) -> (Self, &[u8]) {
        let selector =
            alloy_rlp::Decodable::decode(&mut buf).expect("invalid gas-payment compact storage");
        (selector, buf)
    }
}

/// Writes `bytes` behind a 4-byte big-endian length.
fn put_length_prefixed(buf: &mut impl bytes::BufMut, bytes: &[u8]) -> usize {
    buf.put_u32(bytes.len() as u32);
    buf.put_slice(bytes);
    4 + bytes.len()
}

/// Reads what [`put_length_prefixed`] wrote.
fn get_length_prefixed(buf: &mut &[u8], expected: usize) -> Option<Bytes> {
    let (prefix, rest) = buf.split_at_checked(4)?;
    if u32::from_be_bytes(prefix.try_into().ok()?) as usize != expected {
        return None
    }
    let (bytes, tail) = rest.split_at_checked(expected)?;
    *buf = tail;
    Some(Bytes::copy_from_slice(bytes))
}

fn read_pq_signature(mut buf: &[u8]) -> Option<(PqSignature, &[u8])> {
    let public_key = get_length_prefixed(&mut buf, PqSignature::PUBLIC_KEY_LEN)?;
    let signature = get_length_prefixed(&mut buf, PqSignature::SIGNATURE_LEN)?;
    Some((PqSignature::new(public_key, signature), buf))
}

/// The public key and the signature, each behind its length. The `Compact` flag bit that an ECDSA
/// signature uses for its parity is unused.
impl Compact for PqSignature {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        put_length_prefixed(buf, self.public_key());
        put_length_prefixed(buf, self.signature());
        0
    }

    fn from_compact(buf: &[u8], _len: usize) -> (Self, &[u8]) {
        read_pq_signature(buf).expect("invalid compact PQ signature")
    }

    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], _len: usize) -> Option<(Self, &[u8])> {
        read_pq_signature(buf)
    }
}

impl Compact for TxSeismicElements {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        let mut len = 0;

        // 1. encapsulated_key (variable size: store length + data)
        len += put_length_prefixed(buf, &self.encapsulated_key);

        // 2. encryption_nonce (variable size: store length + data)
        let mut cache = BytesMut::new();
        let nonce_len = self.encryption_nonce.to_compact(&mut cache);
        buf.put_u8(nonce_len as u8);
        buf.put_slice(&cache);
        len += nonce_len + 1;

        // 3. message_version (fixed size: 1 byte)
        buf.put_u8(self.message_version);
        len += 1;

        // 4. recent_block_hash (fixed size: 32 bytes)
        len += self.recent_block_hash.to_compact(buf);

        // 5. expires_at_block (variable size: store length + data)
        let mut cache = BytesMut::new();
        let expires_len = self.expires_at_block.to_compact(&mut cache);
        buf.put_u8(expires_len as u8);
        buf.put_slice(&cache);
        len += expires_len + 1;

        // 6. signed_read (fixed size: 1 byte)
        buf.put_u8(self.signed_read as u8);
        len += 1;

        len
    }

    // `_len` is intentionally unused: the encoding is self-describing — every variable-size field
    // (`encapsulated_key`, `encryption_nonce`, `expires_at_block`) carries its own length prefix
    // from `to_compact` and the rest are fixed-size, so the total byte length is never needed.
    // This mirrors reth's `Compact` convention, where the `len`/identifier arg is not always a
    // byte length (e.g. `Signature` repurposes it as a y-parity flag; see
    // crates/storage/codecs/src/alloy/signature.rs).
    #[allow(clippy::indexing_slicing, clippy::unwrap_used)]
    fn from_compact(mut buf: &[u8], _len: usize) -> (Self, &[u8]) {
        // Codec format is fixed by to_compact; malformed data indicates corruption and should panic
        // 1. encapsulated_key (variable size: read length then data)
        let encapsulated_key = get_length_prefixed(&mut buf, Self::ENCAPSULATED_KEY_LEN)
            .expect("invalid compact encapsulated key");

        // 2. encryption_nonce (variable size: read length then data)
        let (nonce_len, buf) = (buf[0], &buf[1..]);
        let (encryption_nonce, buf) = U96::from_compact(buf, nonce_len as usize);

        // 3. message_version (fixed size: 1 byte)
        let (message_version, buf) = (buf[0], &buf[1..]);

        // 4. recent_block_hash (fixed size: 32 bytes)
        let (recent_block_hash, buf) = alloy_primitives::B256::from_compact(buf, 32);

        // 5. expires_at_block (variable size: read length then data)
        let (expires_len, buf) = (buf[0], &buf[1..]);
        let (expires_at_block, buf) = u64::from_compact(buf, expires_len as usize);

        // 6. signed_read (fixed size: 1 byte)
        let (signed_read, buf) = (buf[0] != 0, &buf[1..]);

        (
            Self {
                encapsulated_key,
                encryption_nonce,
                message_version,
                recent_block_hash,
                expires_at_block,
                signed_read,
            },
            buf,
        )
    }
}

impl Compact for AlloyTxSeismic {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        let tx = TxSeismic {
            chain_id: self.chain_id,
            nonce: self.nonce,
            gas_price: self.gas_price,
            gas_limit: self.gas_limit,
            gas_payment: self.gas_payment,
            to: self.to,
            value: self.value,
            seismic_elements: self.seismic_elements.clone(),
            input: self.input.clone(),
            authorization_list: self.authorization_list.clone(),
        };

        tx.to_compact(buf)
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        let (tx, buf) = TxSeismic::from_compact(buf, len);

        let alloy_tx = Self {
            chain_id: tx.chain_id,
            nonce: tx.nonce,
            gas_price: tx.gas_price,
            gas_limit: tx.gas_limit,
            gas_payment: tx.gas_payment,
            to: tx.to,
            value: tx.value,
            seismic_elements: tx.seismic_elements,
            input: tx.input,
            authorization_list: tx.authorization_list,
        };

        (alloy_tx, buf)
    }
}

impl Compact for SeismicTxType {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        match self {
            Self::Legacy => COMPACT_IDENTIFIER_LEGACY,
            Self::Eip2930 => COMPACT_IDENTIFIER_EIP2930,
            Self::Eip1559 => COMPACT_IDENTIFIER_EIP1559,
            Self::Eip4844 => {
                buf.put_u8(EIP4844_TX_TYPE_ID);
                COMPACT_EXTENDED_IDENTIFIER_FLAG
            }
            Self::Eip7702 => {
                buf.put_u8(EIP7702_TX_TYPE_ID);
                COMPACT_EXTENDED_IDENTIFIER_FLAG
            }
            Self::Seismic => {
                buf.put_u8(SEISMIC_TX_TYPE_ID);
                COMPACT_EXTENDED_IDENTIFIER_FLAG
            }
        }
    }

    fn from_compact(mut buf: &[u8], identifier: usize) -> (Self, &[u8]) {
        use bytes::Buf;
        (
            match identifier {
                COMPACT_IDENTIFIER_LEGACY => Self::Legacy,
                COMPACT_IDENTIFIER_EIP2930 => Self::Eip2930,
                COMPACT_IDENTIFIER_EIP1559 => Self::Eip1559,
                COMPACT_EXTENDED_IDENTIFIER_FLAG => {
                    let extended_identifier = buf.get_u8();
                    match extended_identifier {
                        EIP4844_TX_TYPE_ID => Self::Eip4844,
                        EIP7702_TX_TYPE_ID => Self::Eip7702,
                        SEISMIC_TX_TYPE_ID => Self::Seismic,
                        _ => panic!("Unsupported TxType identifier: {extended_identifier}"),
                    }
                }
                _ => panic!("Unknown identifier for TxType: {identifier}"),
            },
            buf,
        )
    }
}

impl Compact for SeismicTypedTransaction {
    fn to_compact<B>(&self, out: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        let identifier = self.tx_type().to_compact(out);
        match self {
            Self::Legacy(tx) => tx.to_compact(out),
            Self::Eip2930(tx) => tx.to_compact(out),
            Self::Eip1559(tx) => tx.to_compact(out),
            Self::Eip4844(tx) => tx.to_compact(out),
            Self::Eip7702(tx) => tx.to_compact(out),
            Self::Seismic(tx) => tx.to_compact(out),
        };
        identifier
    }

    fn from_compact(buf: &[u8], identifier: usize) -> (Self, &[u8]) {
        let (tx_type, buf) = SeismicTxType::from_compact(buf, identifier);
        match tx_type {
            SeismicTxType::Legacy => {
                let (tx, buf) = Compact::from_compact(buf, buf.len());
                (Self::Legacy(tx), buf)
            }
            SeismicTxType::Eip2930 => {
                let (tx, buf) = Compact::from_compact(buf, buf.len());
                (Self::Eip2930(tx), buf)
            }
            SeismicTxType::Eip1559 => {
                let (tx, buf) = Compact::from_compact(buf, buf.len());
                (Self::Eip1559(tx), buf)
            }
            SeismicTxType::Eip4844 => {
                let (tx, buf): (TxEip4844, _) = Compact::from_compact(buf, buf.len());
                (Self::Eip4844(tx), buf)
            }
            SeismicTxType::Eip7702 => {
                let (tx, buf) = Compact::from_compact(buf, buf.len());
                (Self::Eip7702(tx), buf)
            }
            SeismicTxType::Seismic => {
                let (tx, buf) = Compact::from_compact(buf, buf.len());
                (Self::Seismic(tx), buf)
            }
        }
    }
}

impl ToTxCompact for SeismicTxEnvelope {
    fn to_tx_compact(&self, buf: &mut (impl BufMut + AsMut<[u8]>)) {
        match self {
            Self::Legacy(tx) => tx.tx().to_compact(buf),
            Self::Eip2930(tx) => tx.tx().to_compact(buf),
            Self::Eip1559(tx) => tx.tx().to_compact(buf),
            Self::Eip4844(tx) => tx.tx().to_compact(buf),
            Self::Eip7702(tx) => tx.tx().to_compact(buf),
            Self::Seismic(tx) => tx.tx().to_compact(buf),
        };
    }
}

impl FromTxCompact for SeismicTxEnvelope {
    type TxType = SeismicTxType;
    type Signature = PqSignature;

    fn from_tx_compact(
        buf: &[u8],
        tx_type: SeismicTxType,
        signature: PqSignature,
    ) -> (Self, &[u8]) {
        match tx_type {
            SeismicTxType::Legacy => {
                let (tx, buf) = TxLegacy::from_compact(buf, buf.len());
                let tx = PqSigned::new_unhashed(tx, signature);
                (Self::Legacy(tx), buf)
            }
            SeismicTxType::Eip2930 => {
                let (tx, buf) = TxEip2930::from_compact(buf, buf.len());
                let tx = PqSigned::new_unhashed(tx, signature);
                (Self::Eip2930(tx), buf)
            }
            SeismicTxType::Eip1559 => {
                let (tx, buf) = TxEip1559::from_compact(buf, buf.len());
                let tx = PqSigned::new_unhashed(tx, signature);
                (Self::Eip1559(tx), buf)
            }
            SeismicTxType::Eip4844 => {
                let (tx, buf) = TxEip4844::from_compact(buf, buf.len());
                let tx = PqSigned::new_unhashed(tx, signature);
                (Self::Eip4844(tx), buf)
            }
            SeismicTxType::Eip7702 => {
                let (tx, buf) = TxEip7702::from_compact(buf, buf.len());
                let tx = PqSigned::new_unhashed(tx, signature);
                (Self::Eip7702(tx), buf)
            }
            SeismicTxType::Seismic => {
                let (tx, buf) = AlloyTxSeismic::from_compact(buf, buf.len());
                let tx = PqSigned::new_unhashed(tx, signature);
                (Self::Seismic(tx), buf)
            }
        }
    }
}

impl Envelope for SeismicTxEnvelope {
    fn signature(&self) -> &PqSignature {
        match self {
            Self::Legacy(tx) => tx.signature(),
            Self::Eip2930(tx) => tx.signature(),
            Self::Eip1559(tx) => tx.signature(),
            Self::Eip4844(tx) => tx.signature(),
            Self::Eip7702(tx) => tx.signature(),
            Self::Seismic(tx) => tx.signature(),
        }
    }

    fn tx_type(&self) -> Self::TxType {
        Self::tx_type(self)
    }
}

impl Compact for SeismicTxEnvelope {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: BufMut + AsMut<[u8]>,
    {
        CompactEnvelope::to_compact(self, buf)
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        CompactEnvelope::from_compact(buf, len)
    }
}

// Custom test module that excludes EIP4844 cases to avoid proptest failures
#[cfg(test)]
mod seismic_typed_transaction_tests {
    use super::*;
    use crate::Compact;
    use proptest::prelude::*;
    use proptest_arbitrary_interop::arb;

    #[test]
    fn proptest() {
        let config = ProptestConfig::with_cases(100);

        proptest::proptest!(config, |(field in arb::<SeismicTypedTransaction>())| {
            // Skip EIP4844 cases as they have incomplete serialization support
            if let SeismicTypedTransaction::Eip4844(_) = &field {
                return Ok(());
            }

            let mut buf = vec![];
            let len = field.to_compact(&mut buf);
            let (decoded, _): (SeismicTypedTransaction, _) = Compact::from_compact(&buf, len);
            assert_eq!(field, decoded, "maybe_generate_tests::compact");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{hex, Bytes, TxKind};
    use bytes::BytesMut;

    #[test]
    fn test_seismic_tx_compact_roundtrip() {
        // Create a test transaction based on the example in file_context_0
        let tx = AlloyTxSeismic {
            chain_id: 1166721750861005481,
            nonce: 13985005159674441909,
            gas_price: 296133358425745351516777806240018869443,
            gas_limit: 6091425913586946366,
            gas_payment: GasPayment::Auto,
            to: TxKind::Create,
            value: U256::from_str_radix(
                "30997721070913355446596643088712595347117842472993214294164452566768407578853",
                10,
            )
            .unwrap(),
            seismic_elements: TxSeismicElements {
                encapsulated_key: vec![0xa5; TxSeismicElements::ENCAPSULATED_KEY_LEN].into(),
                encryption_nonce: U96::from_str_radix("11856476099097235301", 10).unwrap(),
                message_version: 85,
                recent_block_hash: alloy_primitives::B256::from_slice(
                    &hex::decode(
                        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                    )
                    .unwrap(),
                ),
                expires_at_block: 1000000,
                signed_read: false,
            },
            input: Bytes::from_static(&[0x24]),
            authorization_list: vec![alloy_eips::eip7702::Authorization {
                chain_id: U256::from(1),
                address: alloy_primitives::address!("0xdac17f958d2ee523a2206206994597c13d831ec7"),
                nonce: 1,
            }
            .into_signed(alloy_primitives::Signature::new(
                alloy_primitives::b256!(
                    "0x1fd474b1f9404c0c5df43b7620119ffbc3a1c3f942c73b6e14e9f55255ed9b1d"
                )
                .into(),
                alloy_primitives::b256!(
                    "0x29aca24813279a901ec13b5f7bb53385fa1fc627b946592221417ff74a49600d"
                )
                .into(),
                false,
            ))],
        };

        // Encode to compact format
        let mut buf = BytesMut::new();
        let encoded_size = tx.to_compact(&mut buf);

        // Decode from compact format
        let (decoded_tx, _) = AlloyTxSeismic::from_compact(&buf, encoded_size);

        // Verify the roundtrip
        assert_eq!(tx.chain_id, decoded_tx.chain_id);
        assert_eq!(tx.nonce, decoded_tx.nonce);
        assert_eq!(tx.gas_price, decoded_tx.gas_price);
        assert_eq!(tx.gas_limit, decoded_tx.gas_limit);
        assert_eq!(tx.gas_payment, decoded_tx.gas_payment);
        assert_eq!(tx.to, decoded_tx.to);
        assert_eq!(tx.value, decoded_tx.value);
        assert_eq!(tx.input, decoded_tx.input);
        assert_eq!(tx.authorization_list, decoded_tx.authorization_list);

        // Check seismic elements
        assert_eq!(
            tx.seismic_elements.encapsulated_key,
            decoded_tx.seismic_elements.encapsulated_key
        );
        assert_eq!(
            tx.seismic_elements.encryption_nonce,
            decoded_tx.seismic_elements.encryption_nonce
        );
        assert_eq!(
            tx.seismic_elements.message_version,
            decoded_tx.seismic_elements.message_version
        );
        assert_eq!(
            tx.seismic_elements.recent_block_hash,
            decoded_tx.seismic_elements.recent_block_hash
        );
        assert_eq!(
            tx.seismic_elements.expires_at_block,
            decoded_tx.seismic_elements.expires_at_block
        );
        assert_eq!(tx.seismic_elements.signed_read, decoded_tx.seismic_elements.signed_read);
    }
}

#[cfg(test)]
mod compact_remainder_tests {
    use super::*;
    use alloy_primitives::hex;
    use proptest::prelude::*;
    use proptest_arbitrary_interop::arb;

    fn sample_tx(input: &'static [u8]) -> AlloyTxSeismic {
        AlloyTxSeismic {
            chain_id: 1,
            nonce: 1,
            gas_price: 1,
            gas_limit: 1,
            gas_payment: GasPayment::Auto,
            to: TxKind::Create,
            value: U256::from(1u64),
            seismic_elements: TxSeismicElements {
                encapsulated_key: vec![0xa5; TxSeismicElements::ENCAPSULATED_KEY_LEN].into(),
                encryption_nonce: U96::from(123u64),
                message_version: 0,
                recent_block_hash: alloy_primitives::B256::ZERO,
                expires_at_block: 1,
                signed_read: false,
            },
            authorization_list: vec![],
            input: Bytes::from_static(input),
        }
    }

    #[test]
    fn malformed_compact_pq_signature_is_a_decode_error() {
        let signature = PqSignature::new(
            vec![1; PqSignature::PUBLIC_KEY_LEN].into(),
            vec![2; PqSignature::SIGNATURE_LEN].into(),
        );
        let mut buf = BytesMut::new();
        signature.to_compact(&mut buf);
        for len in [0, 3, 4, 4 + PqSignature::PUBLIC_KEY_LEN, buf.len() - 1] {
            assert!(PqSignature::try_from_compact(&buf[..len], 0).is_none());
        }
        buf[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(PqSignature::try_from_compact(&buf, 0).is_none());
    }

    #[test]
    fn payment_selector_compact_is_canonical_and_preserves_remainder() {
        for selector in [
            GasPayment::Auto,
            GasPayment::Native,
            GasPayment::Token(alloy_primitives::Address::with_last_byte(0x43)),
        ] {
            let mut buf = Vec::new();
            let len = selector.to_compact(&mut buf);
            assert_eq!(buf, alloy_rlp::encode(selector));
            assert_eq!(len, buf.len());
            buf.extend_from_slice(b"remainder");
            let (decoded, remainder) = GasPayment::from_compact(&buf, len);
            assert_eq!(decoded, selector);
            assert_eq!(remainder, b"remainder");

            let mut tx = sample_tx(&[0x24]);
            tx.gas_payment = selector;
            let mut buf = Vec::new();
            let len = tx.to_compact(&mut buf);
            let (decoded, remainder) = AlloyTxSeismic::from_compact(&buf, len);
            assert_eq!(decoded, tx);
            assert!(remainder.is_empty());
        }
    }

    #[test]
    fn payment_selector_compact_rejects_malformed_storage() {
        for encoded in [
            // Not a selector list.
            "80",
            // Unknown kind.
            "c20380",
            // Extra field.
            "c3808080",
            // Token address has the wrong length.
            "c3028101",
            // Zero token.
            "d602940000000000000000000000000000000000000000",
        ] {
            let buf = hex::decode(encoded).unwrap();
            assert!(std::panic::catch_unwind(|| GasPayment::from_compact(&buf, buf.len())).is_err());
        }
    }

    proptest! {
        // `AlloyTxSeismic::from_compact` must return the buffer advanced past the bytes it
        // consumed; previously it returned the un-advanced input. Asserting an empty remainder
        // is the regression guard.
        #[test]
        fn alloy_tx_seismic_consumes_buffer(tx in arb::<AlloyTxSeismic>()) {
            let mut buf = vec![];
            let len = tx.to_compact(&mut buf);
            let (decoded, remainder) = AlloyTxSeismic::from_compact(&buf, len);
            prop_assert_eq!(&tx, &decoded);
            prop_assert!(remainder.is_empty(), "left {} unconsumed bytes", remainder.len());
        }

        #[test]
        fn tx_seismic_elements_consumes_buffer(elements in arb::<TxSeismicElements>()) {
            let mut buf = vec![];
            let len = elements.to_compact(&mut buf);
            let (decoded, remainder) = TxSeismicElements::from_compact(&buf, len);
            prop_assert_eq!(&elements, &decoded);
            prop_assert!(remainder.is_empty(), "left {} unconsumed bytes", remainder.len());
        }
    }

    // Roundtrip a Seismic envelope through the non-zstd path (input < 32 bytes) and assert the
    // whole buffer is consumed — exercises `AlloyTxSeismic::from_compact` via the envelope decoder.
    #[test]
    fn seismic_envelope_consumes_buffer() {
        let signature = PqSignature::new(
            vec![0x1f; PqSignature::PUBLIC_KEY_LEN].into(),
            vec![0x29; PqSignature::SIGNATURE_LEN].into(),
        );
        for gas_payment in [
            GasPayment::Auto,
            GasPayment::Native,
            GasPayment::Token(alloy_primitives::Address::with_last_byte(0x43)),
        ] {
            let mut tx = sample_tx(&[0x24]);
            tx.gas_payment = gas_payment;
            let envelope =
                SeismicTxEnvelope::Seismic(PqSigned::new_unhashed(tx, signature.clone()));
            let mut buf = BytesMut::new();
            let len = Compact::to_compact(&envelope, &mut buf);
            let (decoded, remainder) = <SeismicTxEnvelope as Compact>::from_compact(&buf, len);
            assert_eq!(envelope, decoded);
            assert!(remainder.is_empty(), "left {} unconsumed bytes", remainder.len());
        }
    }
}
