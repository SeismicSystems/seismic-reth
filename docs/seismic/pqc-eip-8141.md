# Post-quantum signatures and EIP-8141

Status: design note, December 2026. Covers the `cdai__pqc` branches of enclave, seismic-alloy,
seismic-revm, seismic-evm and seismic-reth.

## Decision

Seismic signs every transaction with a post-quantum scheme natively, from genesis. We do not
adopt [EIP-8141] (frame transactions) now. We intend to support it once Ethereum finalises it
and upstream reth/revm implement it, alongside the native path rather than instead of it.

Why not now:

- **8141 is opt-in.** It lets existing ECDSA accounts migrate by adopting account code that
  verifies a post-quantum signature. Ethereum needs that because it has existing accounts.
  Seismic can require PQ signatures for native transactions starting at genesis. Contract
  authorization, Summit finality, attestation and the enclave root-key exchange each retain
  their own cryptographic assumptions.
- **It is a draft.** Targeted at Hegotá, with no fork date and a shape that can still change.
  Wallets cannot support it yet. Shimming a moving spec means re-auditing each time it changes.
- **It is a much larger diff.** A new transaction type with frames, new opcodes, account code
  executed during validation, a separate fee payer, and mempool rules to bound validation cost.
  The native change only swaps the signature container.
- **It has no place for Seismic's encrypted calldata.** Type `0x4A` would still be needed.

## What exists today

- **Signature container:** every accepted transaction (EIP-2930, EIP-1559, Seismic `0x4A`) is
  encoded as `type ‖ rlp([fields…, public_key, signature])`. Legacy, EIP-4844 and EIP-7702 do
  not decode.
- **Address:** `keccak256(public_key)[12..]`. Verification replaces `ecrecover`.
- Hedged signing can produce a new transaction hash for identical fields. Rebroadcast the
  original signed bytes when tracking the original hash.
- Ops requests encode the public key and signature in the `X-Signature` header. The hex
  payload alone occupies 10,522 ASCII bytes. Configure the ops proxy to accept a header
  line of at least 16 KiB.
- **Scheme:** ML-DSA-65 today, named only in `seismic_crypto::pq` (enclave repo); everything
  else uses the `TxSignatureScheme` alias and its length constants.
- **Gas:** every native transaction pays `TX_SIGNATURE_GAS` (16 gas per byte of public key and
  signature) on top of intrinsic gas and the EIP-7623 floor. Both amounts use the signed wire
  calldata, including ciphertext on shielded writes.
- Precompile `0x6B` accepts `public_key ‖ signature ‖ 32-byte digest` and costs a provisional
  12,000 gas. It returns a 32-byte word containing one for a valid signature and zero for
  invalid signatures or malformed input. Insufficient gas fails the call.

## How 8141 accounts would map onto this

An 8141 account's VERIFY frame would compute its signing hash and `STATICCALL` `0x6B` with the
account's public key, the signature from the frame data, and that hash. The transaction envelope
itself carries no signature, so most of the native machinery stays untouched.

Points to settle when we implement it:

1. **Addresses.** A native account's address comes from its public key; an 8141 account is a
   contract, with a contract address. A native account cannot adopt account code in place,
   because EIP-7702 delegation is rejected (its authorizations are ECDSA). Either 8141 accounts
   are new addresses, or we add a post-quantum delegation mechanism. Decide before any wallet
   relies on keeping its address.
2. **Gas.** `TX_SIGNATURE_GAS` prices the native envelope's signature. An 8141 transaction carries
   its signature in frame data, already priced as calldata, plus the precompile's 12,000 gas, so
   it must not also pay the surcharge. `validate_initial_tx_gas` and the pool's
   `with_additional_intrinsic_gas` would need to skip it for that type.
3. **Scheme agility after launch.** The Rust alias selects the verifier. Changing it also
   requires coordinated SDK, genesis and test-vector changes. After launch, accounts depend on
   `0x6B` verifying one fixed scheme, so a new scheme
   needs a new precompile address rather than a changed one. The native envelope has the same
   constraint (no scheme identifier on the wire), so a post-launch scheme change is a new
   transaction type either way.
4. **Encrypted calldata.** 8141 frames have no `encapsulated_key`. Shielded 8141 transactions
   need either a Seismic frame variant or a rule for encrypting frame data. Until then, shielded
   writes stay on `0x4A`.
5. **Type byte.** Check that the type byte 8141 is assigned does not collide with `0x4A`.
6. **Mempool and DoS rules.** Validation that executes account code needs bounded verification
   gas and opcode restrictions. Inherit these from upstream rather than designing our own.

[EIP-8141]: https://eips-wg.github.io/EIPs/8141/
