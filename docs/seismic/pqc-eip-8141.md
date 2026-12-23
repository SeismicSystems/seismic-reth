# Post-quantum signatures and EIP-8141

Status: design note, December 2026. Covers the `pqc-opt` branches of enclave, seismic-alloy,
seismic-revm, seismic-evm and seismic-reth.

## Decision

Seismic supports post-quantum transaction signatures natively from genesis alongside classical
ECDSA, with ML-DSA-65 as the default in Seismic SDKs and Ethereum-compatible JSON-RPC responses
by default. We do not adopt [EIP-8141] (frame transactions) now. We intend to support it once
Ethereum finalises it and upstream reth/revm implement it, alongside the native path rather
than instead of it.

Why not now:

- **8141 is a draft.** Targeted at Hegotá, with no fork date and a shape that can still change.
  Wallets cannot support it yet. Shimming a moving spec means re-auditing each time it changes.
- **It is a much larger diff.** A new transaction type with frames, new opcodes, account code
  executed during validation, a separate fee payer, and mempool rules to bound validation cost.
  The native change only extends the signature container with a scheme-tagged PQ variant.
- **It has no place for Seismic's encrypted calldata.** Type `0x4A` would still be needed.
- **Existing ECDSA wire formats are preserved.** Standard wallets can submit legacy, EIP-2930
  and EIP-1559 transfers. Client support for blob sidecars, full blocks containing Seismic
  transactions and sender-sensitive simulations has limitations. [Devnet compatibility results](pqc-audit.md#standard-ethereum-clients-on-the-pq-devnet)

## What exists today

- **Dual signature container (`SeismicSignature`):**
  - **ECDSA (`Ecdsa(Signature)`):** supported by the codec for all six transaction types (`Legacy`, `EIP-2930`,
    `EIP-1559`, `EIP-4844`, `EIP-7702`, `Seismic 0x4A`) using standard Ethereum trailing RLP
    `[v/y_parity, r, s]`. Address is standard `keccak256(uncompressed_pubkey[1..])[12..]`.
  - **ML-DSA-65 (`MlDsa65(PqSignature)`):** accepted on `EIP-2930`, `EIP-1559`, and `Seismic
    0x4A` (with empty `authorization_list`). The signature is one trailing nested RLP list that
    starts with a 1-byte scheme tag (`0x01`):
    `type ‖ rlp([fields…, [0x01, public_key, signature]])`. A flat tail
    (`…, 0x01, public_key, signature`) does not decode. Address is
    `keccak256(public_key)[12..]`.
- **Ethereum-compatible JSON-RPC default:** every RPC surface that returns transaction objects
  serializes ML-DSA-65 transactions with zeroed `r`/`s`/`v`/`yParity` and no post-quantum
  fields, while preserving exact `hash` and `from`. Only `eth_getBlockByHash`,
  `eth_getBlockByNumber`, `eth_getTransactionByHash`, `eth_getTransactionByBlockHashAndIndex`,
  and `eth_getTransactionByBlockNumberAndIndex` accept `includePqSignatures`; passing `true`
  adds `signatureScheme: "ml-dsa-65"`, `pqPublicKey`, and `pqSignature`.
- **Hedged signing:** ML-DSA-65 signing is hedged and can produce a new transaction hash for
  identical fields. Rebroadcast the original signed bytes when tracking the original hash.
- **Ops HTTP authentication:** stays ML-DSA-65 only. Ops requests encode `public_key ‖
  signature` in the `X-Signature` header (10,522 ASCII hex bytes). Configure the ops proxy to
  accept a header line of at least 16 KiB.
- **Scheme coupling:** `seismic_crypto::pq` (enclave repo) defines the scheme and the
  `TxSignatureScheme` alias with its length constants, but ML-DSA-65 is also named concretely
  outside it: throughout seismic-alloy (`SeismicSignature::MlDsa65`, `ML_DSA_65_SCHEME_ID`,
  `ML_DSA_65_SIGNATURE_GAS`, the `"ml-dsa-65"` JSON scheme name) and in about 15 seismic-reth
  source files (Compact tag, RPC, txpool, tests). Precompile `0x6B` is bound to ML-DSA-65 and
  its key and signature widths. Adding or replacing a scheme therefore needs a new wire scheme
  id, Compact tag and enum variant with their call sites, and a new precompile address.
- **Per-transaction gas:** `SeismicSignature::intrinsic_gas()` charges `0` for ECDSA (`21,000`
  base transfer) and `84,176` (`ML_DSA_65_SIGNATURE_GAS`, 16 gas per byte of public key and
  signature, `105,176` base transfer) for ML-DSA-65, applied identically in txpool admission
  (`EthPoolTransaction::additional_intrinsic_gas`) and EVM execution
  (`SeismicTransaction::signature_gas`), on top of intrinsic gas and the EIP-7623 floor using
  the signed wire calldata (including ciphertext on shielded writes). Signed estimates, calls
  and simulations meter the same ciphertext. The EVM refuses signature gas on any other
  transaction type, or with an authorization list
  (`InvalidTransaction::PqSignatureNotSupported`).
- **Precompile `0x6B`:** accepts `public_key ‖ signature ‖ 32-byte digest` and costs a
  provisional 12,000 gas. It returns a 32-byte word containing `1` for a valid signature and
  `0` for invalid signatures or malformed input. Insufficient gas fails the call.

## How 8141 accounts would map onto this

An 8141 account's VERIFY frame would compute its signing hash and `STATICCALL` `0x6B` with the
account's public key, the signature from the frame data, and that hash. The transaction envelope
itself carries no signature, so most of the native machinery stays untouched.

Points to settle when we implement it:

1. **Addresses.** A native PQ account's address comes from `keccak256(public_key)[12..]`; an
   ECDSA account can already delegate via EIP-7702; an 8141 account is a contract with a
   contract address. Native PQ accounts still lack a post-quantum in-place delegation
   mechanism (EIP-7702 authorizations are ECDSA-only). Either 8141 accounts are new addresses,
   existing ECDSA accounts migrate via 7702/8141, or we add a post-quantum delegation
   mechanism. Decide before PQ wallets rely on keeping their address.
2. **Gas.** Per-transaction `signature_gas` is already wired through `EthPoolTransaction` and
   `SeismicTransaction`, so an 8141 transaction carrying its signature in frame data (already
   priced as calldata plus the precompile's 12,000 gas) naturally sets `signature_gas = 0`.
3. **Scheme agility after launch.** Native envelopes carry a 1-byte scheme identifier (`0x01`
   for ML-DSA-65), which makes adding a future native PQ scheme (e.g., `0x02`) straightforward
   at a fork boundary without adding a new transaction type. For smart contracts, accounts
   depend on `0x6B` verifying one fixed scheme, so a new scheme still needs a new precompile
   address rather than changing `0x6B`.
4. **Encrypted calldata.** 8141 frames have no `encapsulated_key`. Shielded 8141 transactions
   need either a Seismic frame variant or a rule for encrypting frame data. Until then, shielded
   writes stay on `0x4A` (supported for both ML-DSA-65 and ECDSA).
5. **Type byte.** Check that the type byte 8141 is assigned does not collide with `0x4A`.
6. **Mempool and DoS rules.** Validation that executes account code needs bounded verification
   gas and opcode restrictions. Inherit these from upstream rather than designing our own.

[EIP-8141]: https://eips-wg.github.io/EIPs/8141/
