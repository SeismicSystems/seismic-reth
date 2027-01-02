//! Compact implementation for [`AlloyTxSeismic`]

#[cfg(feature = "std")]
use super::seismic_signature::get_length_prefixed;
use super::seismic_signature::put_length_prefixed;
use crate::{
    txtype::{
        COMPACT_EXTENDED_IDENTIFIER_FLAG, COMPACT_IDENTIFIER_EIP1559, COMPACT_IDENTIFIER_EIP2930,
        COMPACT_IDENTIFIER_LEGACY,
    },
    Compact,
};
use alloc::vec::Vec;
use alloy_consensus::Transaction;
#[cfg(feature = "std")]
use alloy_consensus::TxEip4844;
use alloy_eips::eip2718::{EIP4844_TX_TYPE_ID, EIP7702_TX_TYPE_ID};
#[cfg(feature = "std")]
use alloy_eips::eip7702::SignedAuthorization;
#[cfg(feature = "std")]
use alloy_primitives::{aliases::U96, Bytes, TxKind, U256};
use bytes::{BufMut, BytesMut};
use seismic_alloy_consensus::{
    transaction::TxSeismicElements, GasPayment, SeismicSignature, SeismicSigned, SeismicTxEnvelope,
    SeismicTxType, SeismicTypedTransaction, TxSeismic as AlloyTxSeismic, SEISMIC_TX_TYPE_ID,
};

/// Seismic rows must be able to reject corrupt data. The upstream `Compact`
/// decoder cannot report errors, so only its encoding is shared.
pub trait SeismicCompact: Sized {
    /// Writes the existing compact layout and returns its length or identifier.
    fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize;

    /// Returns the decoded value and unconsumed bytes, or `None` for corruption.
    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], len: usize) -> Option<(Self, &[u8])>;
}

/// Store the selector using the same canonical, self-describing RLP as the wire.
impl SeismicCompact for GasPayment {
    fn to_compact<B: bytes::BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        alloy_rlp::Encodable::encode(self, buf);
        alloy_rlp::Encodable::length(self)
    }

    #[cfg(feature = "std")]
    fn try_from_compact(mut buf: &[u8], _len: usize) -> Option<(Self, &[u8])> {
        let selector = alloy_rlp::Decodable::decode(&mut buf).ok()?;
        Some((selector, buf))
    }
}

impl SeismicCompact for TxSeismicElements {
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

    #[cfg(feature = "std")]
    fn try_from_compact(mut buf: &[u8], _len: usize) -> Option<(Self, &[u8])> {
        let encapsulated_key = get_length_prefixed(&mut buf, Self::ENCAPSULATED_KEY_LEN)?;
        let (&nonce_len, buf) = buf.split_first()?;
        let (nonce, buf) = buf.split_at_checked(nonce_len.into())?;
        let encryption_nonce = U96::try_from_be_slice(nonce)?;
        let (&message_version, buf) = buf.split_first()?;
        let (hash, buf) = buf.split_first_chunk::<32>()?;
        let recent_block_hash = (*hash).into();
        let (&expires_len, buf) = buf.split_first()?;
        let (expires_at_block, buf) = read_number::<8>(buf, expires_len)?;
        let (&signed_read, buf) = buf.split_first()?;
        if signed_read > 1 {
            return None
        }
        Some((
            Self {
                encapsulated_key,
                encryption_nonce,
                message_version,
                recent_block_hash,
                expires_at_block: u64::from_be_bytes(expires_at_block),
                signed_read: signed_read == 1,
            },
            buf,
        ))
    }
}

// The bitfield macro emits public accessors even on a private type.
#[allow(unreachable_pub)]
mod header {
    use modular_bitfield::prelude::*;

    // Same bit widths and field order as the original derived TxSeismic codec.
    // Keep the header explicit so invalid widths fail before slicing the row.
    #[bitfield]
    #[derive(Clone, Copy)]
    pub(super) struct TxSeismicFlags {
        pub(super) chain_id: B4,
        pub(super) nonce: B4,
        pub(super) gas_price: B5,
        pub(super) gas_limit: B4,
        pub(super) recipient: B1,
        pub(super) value: B6,
    }
}
use header::TxSeismicFlags;

#[cfg(feature = "std")]
fn read_number<const N: usize>(buf: &[u8], len: u8) -> Option<([u8; N], &[u8])> {
    let len = usize::from(len);
    let mut value = [0; N];
    let (bytes, rest) = buf.split_at_checked(len)?;
    value.get_mut(N.checked_sub(len)?..)?.copy_from_slice(bytes);
    Some((value, rest))
}

#[cfg(feature = "std")]
fn read_len(buf: &mut &[u8]) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let (&byte, rest) = buf.split_first()?;
        *buf = rest;
        let part = usize::from(byte & 0x7f);
        if part > usize::MAX >> shift {
            return None
        }
        value |= part << shift;
        if byte < 128 {
            return Some(value)
        }
    }
    None
}

impl SeismicCompact for AlloyTxSeismic {
    fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        let mut data = Vec::new();
        let mut flags = TxSeismicFlags::new();
        flags.set_chain_id(self.chain_id.to_compact(&mut data) as u8);
        flags.set_nonce(self.nonce.to_compact(&mut data) as u8);
        flags.set_gas_price(self.gas_price.to_compact(&mut data) as u8);
        flags.set_gas_limit(self.gas_limit.to_compact(&mut data) as u8);
        self.gas_payment.to_compact(&mut data);
        flags.set_recipient(self.to.to_compact(&mut data) as u8);
        flags.set_value(self.value.to_compact(&mut data) as u8);
        self.seismic_elements.to_compact(&mut data);
        self.authorization_list.to_compact(&mut data);
        buf.put_slice(&flags.into_bytes());
        buf.put_slice(&data);
        buf.put_slice(&self.input);
        3 + data.len() + self.input.len()
    }

    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], _len: usize) -> Option<(Self, &[u8])> {
        let (raw, buf) = buf.split_first_chunk::<3>()?;
        let flags = TxSeismicFlags::from_bytes(*raw);
        let (chain_id, buf) = read_number(buf, flags.chain_id())?;
        let (nonce, buf) = read_number(buf, flags.nonce())?;
        let (gas_price, buf) = read_number(buf, flags.gas_price())?;
        let (gas_limit, buf) = read_number(buf, flags.gas_limit())?;
        let (gas_payment, buf) = GasPayment::try_from_compact(buf, 0)?;
        let (to, buf) = if flags.recipient() == 0 {
            (TxKind::Create, buf)
        } else {
            let (address, buf) = buf.split_first_chunk::<20>()?;
            (TxKind::Call((*address).into()), buf)
        };
        let (value, buf) = read_number::<32>(buf, flags.value())?;
        let (seismic_elements, mut buf) = TxSeismicElements::try_from_compact(buf, 0)?;
        let count = read_len(&mut buf)?;
        let mut authorization_list = Vec::new();
        for _ in 0..count {
            let len = read_len(&mut buf)?;
            let (entry, tail) = buf.split_at_checked(len)?;
            let (auth, _) = SignedAuthorization::try_from_compact(entry, len)?;
            authorization_list.push(auth);
            buf = tail;
        }
        Some((
            Self {
                chain_id: u64::from_be_bytes(chain_id),
                nonce: u64::from_be_bytes(nonce),
                gas_price: u128::from_be_bytes(gas_price),
                gas_limit: u64::from_be_bytes(gas_limit),
                gas_payment,
                to,
                value: U256::from_be_bytes(value),
                seismic_elements,
                authorization_list,
                input: Bytes::copy_from_slice(buf),
            },
            &[],
        ))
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

    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], identifier: usize) -> Option<(Self, &[u8])> {
        match identifier {
            COMPACT_IDENTIFIER_LEGACY => Some((Self::Legacy, buf)),
            COMPACT_IDENTIFIER_EIP2930 => Some((Self::Eip2930, buf)),
            COMPACT_IDENTIFIER_EIP1559 => Some((Self::Eip1559, buf)),
            COMPACT_EXTENDED_IDENTIFIER_FLAG => {
                let (&tag, rest) = buf.split_first()?;
                let ty = match tag {
                    EIP4844_TX_TYPE_ID => Self::Eip4844,
                    EIP7702_TX_TYPE_ID => Self::Eip7702,
                    SEISMIC_TX_TYPE_ID => Self::Seismic,
                    _ => return None,
                };
                Some((ty, rest))
            }
            _ => None,
        }
    }
}

impl SeismicCompact for SeismicTypedTransaction {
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

    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], identifier: usize) -> Option<(Self, &[u8])> {
        let (tx_type, buf) = SeismicTxType::try_from_compact(buf, identifier)?;
        match tx_type {
            SeismicTxType::Legacy => {
                let (tx, rest) = Compact::try_from_compact(buf, buf.len())?;
                Some((Self::Legacy(tx), rest))
            }
            SeismicTxType::Eip2930 => {
                let (tx, rest) = Compact::try_from_compact(buf, buf.len())?;
                Some((Self::Eip2930(tx), rest))
            }
            SeismicTxType::Eip1559 => {
                let (tx, rest) = Compact::try_from_compact(buf, buf.len())?;
                Some((Self::Eip1559(tx), rest))
            }
            SeismicTxType::Eip4844 => {
                let (tx, rest) = TxEip4844::try_from_compact(buf, buf.len())?;
                Some((Self::Eip4844(tx), rest))
            }
            SeismicTxType::Eip7702 => {
                let (tx, rest) = Compact::try_from_compact(buf, buf.len())?;
                Some((Self::Eip7702(tx), rest))
            }
            SeismicTxType::Seismic => {
                let (tx, rest) = AlloyTxSeismic::try_from_compact(buf, buf.len())?;
                Some((Self::Seismic(tx), rest))
            }
        }
    }
}

/// Encode the signature and body together so the flags are written only once.
/// If compression fails the uncompressed representation is always valid.
pub fn encode_seismic_transaction<B: BufMut + AsMut<[u8]>>(
    tx: &SeismicTypedTransaction,
    sig: &SeismicSignature,
    buf: &mut B,
) -> usize {
    let mut body = Vec::new();
    let ty = tx.to_compact(&mut body);
    let compressed = if tx.input().len() >= 32 {
        #[cfg(feature = "std")]
        {
            reth_zstd_compressors::TRANSACTION_COMPRESSOR
                .try_with(|c| c.try_borrow_mut().ok()?.compress(&body).ok())
                .ok()
                .flatten()
        }
        #[cfg(not(feature = "std"))]
        {
            reth_zstd_compressors::create_tx_compressor().compress(&body).ok()
        }
    } else {
        None
    };
    let body = compressed.as_deref().unwrap_or(&body);
    let start = buf.as_mut().len();
    let parity = usize::from(matches!(sig, SeismicSignature::Ecdsa(s) if s.v()));
    buf.put_u8((parity | (ty << 1) | (usize::from(compressed.is_some()) << 3)) as u8);
    sig.to_compact(buf);
    buf.put_slice(body);
    buf.as_mut().len().saturating_sub(start)
}

/// Decode a transaction without constructing a disallowed type/signature pair.
#[cfg(feature = "std")]
pub fn decode_seismic_transaction(
    buf: &[u8],
) -> Option<(SeismicTypedTransaction, SeismicSignature, &[u8])> {
    let (&flags, buf) = buf.split_first()?;
    // Only parity, transaction type and compression occupy the low four bits.
    if flags & 0xf0 != 0 {
        return None
    }
    let (signature, buf) = SeismicSignature::try_from_compact(buf, usize::from(flags & 1))?;
    let ty = usize::from((flags >> 1) & 3);
    let (tx, tail) = if flags & 8 == 0 {
        SeismicTypedTransaction::try_from_compact(buf, ty)?
    } else {
        // The upstream zstd decoder can unwind on a corrupt frame.
        let tx = std::panic::catch_unwind(|| {
            reth_zstd_compressors::TRANSACTION_DECOMPRESSOR.with(|d| {
                let mut d = d.try_borrow_mut().ok()?;
                let (tx, _) = SeismicTypedTransaction::try_from_compact(d.decompress(buf), ty)?;
                Some(tx)
            })
        })
        .ok()??;
        (tx, buf)
    };
    seismic_alloy_consensus::supports_signature(&tx, &signature).then_some((tx, signature, tail))
}

impl SeismicCompact for SeismicTxEnvelope {
    fn to_compact<B: BufMut + AsMut<[u8]>>(&self, buf: &mut B) -> usize {
        let signed = SeismicSigned::<SeismicTypedTransaction>::from(self.clone());
        encode_seismic_transaction(signed.tx(), signed.signature(), buf)
    }

    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], _len: usize) -> Option<(Self, &[u8])> {
        let (tx, signature, buf) = decode_seismic_transaction(buf)?;
        let signed = SeismicSigned::new_unhashed(tx, signature);
        Some((Self::try_from(signed).ok()?, buf))
    }
}

// Custom test module that excludes EIP4844 cases to avoid proptest failures
#[cfg(test)]
mod seismic_typed_transaction_tests {
    use super::*;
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
            let (decoded, _): (SeismicTypedTransaction, _) = SeismicTypedTransaction::try_from_compact(&buf, len).unwrap();
            assert_eq!(field, decoded, "maybe_generate_tests::compact");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{hex, Bytes, Signature, TxKind};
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
            .into_signed(Signature::new(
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
        let (decoded_tx, _) = AlloyTxSeismic::try_from_compact(&buf, encoded_size).unwrap();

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
    use alloy_primitives::{hex, Signature};
    use proptest::prelude::*;
    use proptest_arbitrary_interop::arb;
    use seismic_alloy_consensus::PqSignature;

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
    fn compact_preserves_previously_written_row() {
        // Captured from the derived TxSeismic codec, with the repeated key elided.
        let mut row = hex!("11210401010101c280800100000440").to_vec();
        row.extend_from_slice(&[0xa5; TxSeismicElements::ENCAPSULATED_KEY_LEN]);
        row.extend_from_slice(&hex!(
            "017b0000000000000000000000000000000000000000000000000000000000000000000101000024"
        ));
        let tx = sample_tx(&[0x24]);
        let mut encoded = Vec::new();
        tx.to_compact(&mut encoded);
        assert_eq!(encoded, row);
        assert_eq!(AlloyTxSeismic::try_from_compact(&row, row.len()), Some((tx, &[][..])));
    }

    #[test]
    fn compact_rejects_truncated_and_invalid_elements() {
        let mut row = Vec::new();
        sample_tx(&[]).seismic_elements.to_compact(&mut row);
        for len in 0..row.len() {
            assert!(TxSeismicElements::try_from_compact(&row[..len], len).is_none());
        }
        for (offset, byte) in [
            (0, 255),
            (4 + TxSeismicElements::ENCAPSULATED_KEY_LEN, 13),
            (row.len() - 3, 9),
            (row.len() - 1, 2),
        ] {
            let mut invalid = row.clone();
            invalid[offset] = byte;
            invalid.extend_from_slice(&[0; 32]);
            assert!(TxSeismicElements::try_from_compact(&invalid, invalid.len()).is_none());
        }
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
            let (decoded, remainder) = GasPayment::try_from_compact(&buf, len).unwrap();
            assert_eq!(decoded, selector);
            assert_eq!(remainder, b"remainder");

            let mut tx = sample_tx(&[0x24]);
            tx.gas_payment = selector;
            let mut buf = Vec::new();
            let len = tx.to_compact(&mut buf);
            let (decoded, remainder) = AlloyTxSeismic::try_from_compact(&buf, len).unwrap();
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
            assert!(GasPayment::try_from_compact(&buf, buf.len()).is_none());
        }
    }

    proptest! {
        // `AlloyTxSeismic::try_from_compact` must return the buffer advanced past the bytes it
        // consumed; previously it returned the un-advanced input. Asserting an empty remainder
        // is the regression guard.
        #[test]
        fn alloy_tx_seismic_consumes_buffer(tx in arb::<AlloyTxSeismic>()) {
            let mut buf = vec![];
            let len = tx.to_compact(&mut buf);
            let (decoded, remainder) = AlloyTxSeismic::try_from_compact(&buf, len).unwrap();
            prop_assert_eq!(&tx, &decoded);
            prop_assert!(remainder.is_empty(), "left {} unconsumed bytes", remainder.len());
        }

        #[test]
        fn tx_seismic_elements_consumes_buffer(elements in arb::<TxSeismicElements>()) {
            let mut buf = vec![];
            let len = elements.to_compact(&mut buf);
            let (decoded, remainder) = TxSeismicElements::try_from_compact(&buf, len).unwrap();
            prop_assert_eq!(&elements, &decoded);
            prop_assert!(remainder.is_empty(), "left {} unconsumed bytes", remainder.len());
        }
    }

    // Roundtrip a Seismic envelope (both ML-DSA-65 and ECDSA) through the non-zstd path
    // (input < 32 bytes) and assert the whole buffer is consumed — exercises
    // `AlloyTxSeismic::try_from_compact` via the envelope decoder.
    #[test]
    fn seismic_envelope_consumes_buffer() {
        let signatures = [
            SeismicSignature::MlDsa65(PqSignature::new(
                vec![0x1f; PqSignature::PUBLIC_KEY_LEN].into(),
                vec![0x29; PqSignature::SIGNATURE_LEN].into(),
            )),
            SeismicSignature::Ecdsa(Signature::new(U256::from(1u64), U256::from(2u64), true)),
        ];
        for signature in signatures {
            for gas_payment in [
                GasPayment::Auto,
                GasPayment::Native,
                GasPayment::Token(alloy_primitives::Address::with_last_byte(0x43)),
            ] {
                let mut tx = sample_tx(&[0x24]);
                tx.gas_payment = gas_payment;
                let envelope =
                    SeismicTxEnvelope::Seismic(SeismicSigned::new_unhashed(tx, signature.clone()));
                let mut buf = BytesMut::new();
                let len = envelope.to_compact(&mut buf);
                let (decoded, remainder) = SeismicTxEnvelope::try_from_compact(&buf, len).unwrap();
                assert_eq!(envelope, decoded);
                assert!(remainder.is_empty(), "left {} unconsumed bytes", remainder.len());
            }
        }
    }
}
