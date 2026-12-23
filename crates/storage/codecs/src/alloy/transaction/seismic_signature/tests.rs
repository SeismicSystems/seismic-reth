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
