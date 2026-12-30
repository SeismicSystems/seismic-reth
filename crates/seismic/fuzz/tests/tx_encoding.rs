//! Fuzz tests for `SeismicTransactionSigned` encoding/decoding.
//!
//! DEPENDENCIES EXERCISED: [`seismic-alloy-consensus`, `seismic-alloy-core`]
//! CRASH CATEGORY: `encoding_decoding`
//!
//! Any panic here indicates a security bug — a malformed transaction from
//! the P2P network could crash a node.

use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use proptest::prelude::*;
use proptest_arbitrary_interop::arb;
use reth_codecs::CompactEncode;
use reth_seismic_primitives::SeismicTransactionSigned;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        .. ProptestConfig::default()
    })]

    /// Feed arbitrary bytes into `Decodable2718` — must never panic.
    #[test]
    fn tx_decode_arbitrary_bytes_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let result = std::panic::catch_unwind(|| {
            let _ = SeismicTransactionSigned::decode_2718(&mut &data[..]);
        });
        prop_assert!(result.is_ok(), "PANIC during decode — this is a security bug");
    }

    /// Roundtrip through EIP-2718 encoding: encode then decode must match.
    /// Covers every transaction type Seismic accepts.
    #[test]
    fn tx_roundtrip_2718(tx in arb::<SeismicTransactionSigned>()) {
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);

        let result = std::panic::catch_unwind(|| {
            SeismicTransactionSigned::decode_2718(&mut &encoded[..])
        });

        match result {
            Ok(Ok(decoded)) => {
                prop_assert_eq!(&decoded, &tx, "2718 roundtrip mismatch");
            }
            Ok(Err(e)) => {
                prop_assert!(false, "Failed to decode our own encoding: {e}");
            }
            Err(_) => {
                prop_assert!(false, "PANIC during decode — this is a security bug");
            }
        }
    }

    /// Roundtrip through `Compact` codec (exercises zstd compression).
    /// Covers every transaction type Seismic accepts.
    #[test]
    fn tx_roundtrip_compact(tx in arb::<SeismicTransactionSigned>()) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut buf = Vec::new();
            let len = tx.encode_compact(&mut buf);
            let (decoded, _) = SeismicTransactionSigned::try_from_compact(&buf, len).unwrap();
            decoded
        }));

        match result {
            Ok(decoded) => {
                prop_assert_eq!(&decoded, &tx, "Compact roundtrip mismatch");
            }
            Err(_) => {
                prop_assert!(false, "PANIC during compact encode/decode — this is a security bug");
            }
        }
    }

    /// Arbitrary database rows must not unwind through the fallible boundary.
    #[test]
    fn tx_compact_decode_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = SeismicTransactionSigned::try_from_compact(&data, data.len());
    }
}
