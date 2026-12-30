//! Post-quantum signature admissibility, compact decoding, and cross-language wire vector tests
//! for [`SeismicTransactionSigned`].

#![allow(clippy::expect_used)] // Test code - expect on failure is acceptable
#![allow(clippy::unwrap_used)] // Test code - unwrap on failure is acceptable
#![allow(clippy::panic)] // Test code - panic on failure is acceptable
#![allow(clippy::indexing_slicing)] // Test code - indexing into test vectors/fixtures is acceptable

use super::{
    tests::{
        dummy_ecdsa_signature, dummy_pq_signature, seismic_signed_tx, seismic_signed_tx_with_sig,
    },
    *,
};
use alloy_consensus::SignableTransaction;
use alloy_primitives::{hex, Signature, U256};
use core::str::FromStr;
use reth_codecs::CompactEncode;
use seismic_alloy_consensus::{
    address_from_public_key, GasPayment, PqSignature, ML_DSA_65_SIGNATURE_GAS,
};
use seismic_crypto::pq::{Kem, SignatureScheme, TxIoKeypair, TxKem, TxSignatureScheme};
use std::{cell::Cell, sync::Once};

#[cfg(feature = "serde-bincode-compat")]
#[test]
fn serde_checks_scheme_admissibility_and_stored_hash() {
    let valid =
        SeismicTransactionSigned::new_unhashed(TxEip1559::default().into(), dummy_pq_signature());
    let invalid =
        SeismicTransactionSigned::new(TxLegacy::default().into(), dummy_pq_signature(), B256::ZERO);
    for (tx, supported) in [(valid, true), (invalid, false)] {
        let json = serde_json::to_vec(&tx).unwrap();
        assert_eq!(serde_json::from_slice::<SeismicTransactionSigned>(&json).is_ok(), supported);
        let repr = serde_bincode_compat::SeismicTransactionSigned::from(&tx);
        let bytes = bincode::serialize(&repr).unwrap();
        let decoded =
            bincode::deserialize::<serde_bincode_compat::SeismicTransactionSigned<'_>>(&bytes);
        if supported {
            assert_eq!(SeismicTransactionSigned::from(decoded.unwrap()), tx);
            let (body, sig) = tx.split();
            let bad_hash = SeismicTransactionSigned::new(body, sig, B256::ZERO);
            let bytes = bincode::serialize(&serde_bincode_compat::SeismicTransactionSigned::from(
                &bad_hash,
            ))
            .unwrap();
            assert!(bincode::deserialize::<serde_bincode_compat::SeismicTransactionSigned<'_>>(
                &bytes
            )
            .is_err());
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
    signed.encode_compact(&mut row);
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
    let mut pq_with_parity = valid.clone();
    pq_with_parity[0] |= 1;
    let mut reserved_flag = valid.clone();
    reserved_flag[0] |= 0x10;
    let rows = [
        ("PQ signature with ECDSA parity", pq_with_parity),
        ("reserved transaction flag", reserved_flag),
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
fn truncated_seismic_body_is_rejected_without_unwinding() {
    let row = compact_row(&seismic_signed_tx(false, TxKind::Create, Bytes::new()));
    for end in PQ_ROW_SIGNATURE_END..row.len() {
        let (decoded, panics) =
            count_panics(|| SeismicTransactionSigned::try_from_compact(&row[..end], end));
        assert!(decoded.is_none(), "accepted truncated row at {end}");
        assert_eq!(panics, 0, "unwound at {end}");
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

#[test]
fn cross_language_ts_wire_vectors_verify_and_decrypt() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/pq-vectors.json")).unwrap();

    let hex_bytes = |v: &serde_json::Value| -> Vec<u8> {
        hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
    };
    let hex_b256 = |v: &serde_json::Value| -> B256 { B256::from_slice(&hex_bytes(v)) };
    let hex_addr =
        |v: &serde_json::Value| -> Address { Address::from_str(v.as_str().unwrap()).unwrap() };

    let signing_seed: [u8; 32] = hex_bytes(&fixture["signer"]["seed"]).try_into().unwrap();
    let signing_key =
        TxSignatureScheme::signing_key_from_seed(&signing_seed).expect("test key or signature");
    let public_key = TxSignatureScheme::public_key(&signing_key);
    assert_eq!(public_key, hex_bytes(&fixture["signer"]["publicKey"]));
    assert_eq!(address_from_public_key(&public_key), hex_addr(&fixture["signer"]["address"]));

    let tee_seed: [u8; 64] = hex_bytes(&fixture["tee"]["seed"]).try_into().unwrap();
    let tee_keypair = TxIoKeypair::from_seed(&tee_seed).expect("test key or signature");
    assert_eq!(tee_keypair.public_key(), hex_bytes(&fixture["tee"]["encapsulationKey"]).as_slice());

    let writes: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../testdata/pq-typed-writes.json")).unwrap();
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
