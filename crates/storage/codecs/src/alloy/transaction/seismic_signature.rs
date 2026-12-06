//! Compact codec for [`PqSignature`] and dual-scheme [`SeismicSignature`], plus length-prefixed
//! byte helpers shared with [`super::seismic`].

use crate::Compact;
use alloy_primitives::{Bytes, Signature};
use seismic_alloy_consensus::{PqSignature, SeismicSignature};

const COMPACT_SIG_TAG_ECDSA: u8 = 0x00;
const COMPACT_SIG_TAG_ML_DSA_65: u8 = 0x01;
const COMPACT_ECDSA_SIG_LEN: usize = 64;

/// Writes `bytes` behind a 4-byte big-endian length.
pub(super) fn put_length_prefixed(buf: &mut impl bytes::BufMut, bytes: &[u8]) -> usize {
    buf.put_u32(bytes.len() as u32);
    buf.put_slice(bytes);
    4 + bytes.len()
}

/// Reads what [`put_length_prefixed`] wrote.
pub(super) fn get_length_prefixed(buf: &mut &[u8], expected: usize) -> Option<Bytes> {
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

fn read_seismic_signature(buf: &[u8], sig_bit: usize) -> Option<(SeismicSignature, &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    match tag {
        COMPACT_SIG_TAG_ECDSA => {
            if rest.len() < COMPACT_ECDSA_SIG_LEN || sig_bit > 1 {
                return None
            }
            let (sig, tail) = Signature::from_compact(rest, sig_bit);
            Some((SeismicSignature::Ecdsa(sig), tail))
        }
        COMPACT_SIG_TAG_ML_DSA_65 => {
            let (pq, tail) = read_pq_signature(rest)?;
            Some((SeismicSignature::MlDsa65(pq), tail))
        }
        _ => None,
    }
}

/// Tagged compact encoding for dual-scheme [`SeismicSignature`]:
/// - `0x00 || r (32) || s (32)` with `sig_bit` carrying ECDSA y-parity (`0`/`1`)
/// - `0x01 || len(pk) || pk || len(sig) || sig` with `sig_bit = 0`
impl Compact for SeismicSignature {
    fn to_compact<B>(&self, buf: &mut B) -> usize
    where
        B: bytes::BufMut + AsMut<[u8]>,
    {
        match self {
            Self::Ecdsa(sig) => {
                buf.put_u8(COMPACT_SIG_TAG_ECDSA);
                sig.to_compact(buf)
            }
            Self::MlDsa65(pq) => {
                buf.put_u8(COMPACT_SIG_TAG_ML_DSA_65);
                pq.to_compact(buf)
            }
        }
    }

    fn from_compact(buf: &[u8], len: usize) -> (Self, &[u8]) {
        read_seismic_signature(buf, len).expect("invalid compact seismic signature")
    }

    #[cfg(feature = "std")]
    fn try_from_compact(buf: &[u8], len: usize) -> Option<(Self, &[u8])> {
        read_seismic_signature(buf, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloy_primitives::U256;
    use bytes::BytesMut;

    #[test]
    fn malformed_compact_seismic_signature_is_a_decode_error() {
        // ML-DSA-65 truncation and wrong length
        let pq_sig = SeismicSignature::MlDsa65(PqSignature::new(
            vec![1; PqSignature::PUBLIC_KEY_LEN].into(),
            vec![2; PqSignature::SIGNATURE_LEN].into(),
        ));
        let mut buf = BytesMut::new();
        let bit = pq_sig.to_compact(&mut buf);
        assert_eq!(bit, 0);
        assert_eq!(SeismicSignature::try_from_compact(&buf, bit), Some((pq_sig, &[][..])));
        for len in [0, 1, 4, 5, 5 + PqSignature::PUBLIC_KEY_LEN, buf.len() - 1] {
            assert!(SeismicSignature::try_from_compact(&buf[..len], bit).is_none());
        }
        buf[1..5].copy_from_slice(&0u32.to_be_bytes());
        assert!(SeismicSignature::try_from_compact(&buf, bit).is_none());

        // ECDSA roundtrip (both parities) and truncation / bad tag / bad sig_bit
        for parity in [false, true] {
            let ecdsa_sig = SeismicSignature::Ecdsa(Signature::new(
                U256::from(0x1122u64),
                U256::from(0x3344u64),
                parity,
            ));
            let mut ebuf = BytesMut::new();
            let ebit = ecdsa_sig.to_compact(&mut ebuf);
            assert_eq!(ebit, usize::from(parity));
            assert_eq!(SeismicSignature::try_from_compact(&ebuf, ebit), Some((ecdsa_sig, &[][..])));
            for len in [0, 1, 32, 64] {
                assert!(SeismicSignature::try_from_compact(&ebuf[..len], ebit).is_none());
            }
            assert!(SeismicSignature::try_from_compact(&ebuf, 2).is_none());
            ebuf[0] = 0x02;
            assert!(SeismicSignature::try_from_compact(&ebuf, ebit).is_none());
        }
    }
}
