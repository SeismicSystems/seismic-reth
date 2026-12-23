# Seismic prelaunch post-quantum execution audit

## Dual-signature (`pqc-opt`) update

The `pqc-opt` stack extends the post-quantum execution stack below so Seismic supports **both ECDSA (secp256k1) and ML-DSA-65** natively, with **ML-DSA-65 as the default** in Seismic SDKs and **Ethereum-compatible JSON-RPC responses by default**:

| Area | `pqc-opt` behavior |
| --- | --- |
| Signature container & wire format | `SeismicSignature::{Ecdsa(Signature), MlDsa65(PqSignature)}`. ECDSA uses standard Ethereum trailing `[v/y_parity, r, s]` across all 6 transaction types (`Legacy`, `EIP-2930`, `EIP-1559`, `EIP-4844`, `EIP-7702`, `Seismic 0x4A`). ML-DSA-65 uses tagged `[0x01, public_key, signature]` (`ML_DSA_65_SCHEME_ID = 0x01`) on `EIP-2930`, `EIP-1559`, and `Seismic 0x4A` (with empty `authorization_list`). Both ECDSA and ML-DSA-65 `0x4A` transactions use ML-KEM-768 calldata encryption. |
| Per-transaction signature gas | `SeismicSignature::intrinsic_gas()` returns `0` for ECDSA and `84_176` (`ML_DSA_65_SIGNATURE_GAS`) for ML-DSA-65. `SeismicTransaction::signature_gas` carries this per-tx charge into `revm`, and `EthPoolTransaction::additional_intrinsic_gas()` carries it into txpool admission. Plain ECDSA transfers require `21,000` gas; plain ML-DSA-65 transfers require `105,176` gas. |
| Execution-layer admissibility | `seismic-revm` rejects, while validating the transaction environment, a transaction charged post-quantum signature gas whose type is not `0x01`, `0x02` or `0x4A`, or that carries a non-empty `authorization_list`, with `InvalidTransaction::PqSignatureNotSupported`. Decoding and recovery already refuse such a transaction; this is the same rule at the execution boundary. The node reports it as a transaction rejection (code `-32003`, `Seismic transaction error: …`), and the payload builder skips the sender's remaining transactions instead of aborting the payload. |
| Ethereum-compatible JSON-RPC default | Every RPC surface that returns transaction objects emits ML-DSA-65 transactions redacted: the exact canonical `hash` and `from`, the standard `{ r: "0x0", s: "0x0", v: "0x0", yParity: "0x0" }`, and no post-quantum fields. The redaction is in the RPC transaction converter (`SeismicRpcTxConverter`, through `SeismicTxEnvelope::into_eth_compat()`), so it covers blocks, transaction lookups including `eth_getTransactionBySenderAndNonce`, full pending-transaction subscriptions and filters, `txpool_content` and `txpool_contentFrom`, and simulated blocks, on every server. See [`includePqSignatures`](#includepqsignatures) for the five endpoints that can return the signature. Raw-transaction endpoints return the authentic bytes. ECDSA transactions are emitted unchanged. |
| RPC simulations & gas estimation | Unsigned `eth_call` / `eth_estimateGas` simulations use `SeismicSignature::dummy_ecdsa()` (`0` extra signature gas) so MetaMask, Foundry, and standard Ethereum wallets receive standard `21,000` gas estimates. Signed PQ reads and estimates carry `MlDsa65` (`84_176` extra signature gas); signed ECDSA reads carry `0` extra signature gas. Signed requests are metered on the ciphertext they sign, as blocks are: see [Gas estimates for shielded requests](#gas-estimates-for-shielded-requests). |
| Storage codecs (MDBX) | `Compact` for `SeismicSignature` prefixes a 1-byte scheme tag (`0x00` + 64-byte compact ECDSA with parity in `sig_bit`; `0x01` + length-prefixed ML-DSA-65 public key and signature with `sig_bit = 0`). The fallible `try_from_compact` of `SeismicSignature` and `SeismicTransactionSigned` returns `None` for an unknown tag, a truncated or mis-prefixed signature, a wrong width, or a signature the transaction type cannot carry, and DB reads report that as `DatabaseError::Decode` without panicking. A corrupt transaction body still reaches the upstream panicking decoders and is caught by `catch_unwind` at the same boundary. |
| Dev genesis | `dev.json` and `dev_no_contracts.json` pre-fund both the 20 PQ dev accounts (retaining `0x477ab7ff4f9935af0efb95ed25ddb0fdc8227d2d` as a token-only holder in `dev.json`) and the first 10 standard Anvil/Foundry ECDSA dev accounts. `dev.json` also funds two governance addresses with the same balance: `0xbe4e8867456df63a917746fa59246636095791ff`, which owns the registries, and `0xd412c5ecd343e264381ff15afc0ad78a67b79f35`, which owned them before it and no longer administers anything. |
| Ops HTTP authentication | Ops HTTP authentication (`X-Signature`) remains **ML-DSA-65 only** (`public_key ‖ signature`, 10,522 hex chars), enforcing exact hex width and method allow-listing before decoding or signature verification. Request bodies are limited to 64 KiB, and the key's address is checked against the whitelist before its signature is verified. |
| Cross-language wire vectors | `crates/seismic/primitives/testdata/pq-vectors.json` verifies the original five Rust↔TypeScript vectors: `shieldedWrite` (PQ `0x4A`), `signedRead` (PQ `0x4A`), `pqEip1559` (PQ `0x02`), `ecdsaShieldedWrite` (ECDSA `0x4A` + ML-KEM-768), and `ecdsaEip1559` (ECDSA `0x02`). The companion `pq-typed-writes.json` covers EIP-712 v2 token-paid shielded CREATE and an ECDSA shielded write with an authorization. |

### `includePqSignatures`

This option belongs to the [Seismic RPC extensions](../../crates/seismic/rpc/src/eth/ext.rs). The authenticated [Engine API](../../crates/rpc/rpc-api/src/engine.rs) keeps its standard two-argument block lookups.

`eth_getBlockByHash`, `eth_getBlockByNumber`, `eth_getTransactionByHash`, `eth_getTransactionByBlockHashAndIndex` and `eth_getTransactionByBlockNumberAndIndex` accept an optional trailing boolean, `includePqSignatures` (default `false`). They are the only endpoints that can return a post-quantum signature.

- Omitted or `false`: the redacted object described above, the same one every other surface returns.
- `true`: the same object with three more fields, `signatureScheme: "ml-dsa-65"`, `pqPublicKey` and `pqSignature`. `r`, `s`, `v` and `yParity` stay `"0x0"`.

The field names carry a `pq` prefix because ethers v6 parses any `signature` key on a transaction as an ECDSA signature and throws on anything that is not 64 or 65 bytes. The names `publicKey` and `signature` are not emitted or accepted.

The flag changes nothing for ECDSA transactions, or for blocks requested as hashes.

The [debug RPC block provider](../../crates/consensus/debug-client/src/providers/rpc.rs) requests full transactions without the third argument. When following a Seismic node with `--debug.rpc-consensus-ws`, the [block converter](../../crates/seismic/node/src/node.rs) cannot reconstruct the original PQ signatures from those redacted responses. Use the explicit opt-in when retrieving full blocks for replay.

### Gas estimates for shielded requests

The pool and block execution meter a shielded (`0x4A`) transaction on its signed input, the ciphertext: intrinsic gas, the EIP-7623 floor and the EIP-3860 initcode limit. Signed `eth_estimateGas`, `eth_call`, `eth_callMany` and `eth_simulateV1` meter the same bytes while they execute the decrypted calldata, so an estimate is never below what the pool admits for the request that was estimated. Unsigned requests are metered on the calldata they carry.

- SDKs do not add a plaintext-to-ciphertext delta to the node's estimate. The estimate is for the signed-read twin of a write. The write itself has a ciphertext of the same length but different bytes, so its zero and non-zero byte counts can differ slightly. `seismic_alloy_consensus::WireGas` gives the intrinsic gas and floor of a wire input, and the final limit is `max(estimate + max(0, intrinsic(write) - intrinsic(twin)), pool_minimum(write))`.
- The ciphertext is 16 bytes longer than the calldata (the AES-GCM tag). A signed create whose initcode is within 16 bytes of the EIP-3860 limit fails to estimate, as the same transaction is refused by the pool and in a block.

### Standard Ethereum clients on the PQ devnet

- The node clears the caller and value on unsigned simulations. An unsigned gas estimate for
  a payable constructor requiring a positive value can revert even when the signed deployment
  succeeds with an explicit gas limit. Sender-sensitive Seismic calls require authentication.
- By default `eth_getBalance` returns a fixed wallet-compatibility balance. The optional
  `native: true` parameter requests the actual native balance.
- Seismic ignores EIP-2930 access-list entries for gas and warming. A plain ECDSA transfer
  with one address in its list used 21,000 gas.
- go-ethereum v1.17.11 `ethclient` recomputes the transaction hash using the redacted signature
  fields. Its `tx.Hash()` differs from the node's canonical hash for PQ EIP-1559 transactions.
  A full block containing a Seismic `0x4A` transaction fails to decode in that client.
- The ECDSA transaction codec includes type `0x03`. Submitting a standard blob transaction and
  sidecar with Cast returned `-32602` on this node. The Seismic pool has no sidecar support,
  and Summit currently supplies an empty list of expected blob versioned hashes to the engine.

### Known limitations and open decisions

- Start a prelaunch PQ node with a fresh data directory. The new [Compact signature format](../../crates/storage/codecs/src/alloy/transaction/seismic_signature.rs) adds a scheme tag. This stack provides no migration for existing pre-PQ transaction rows.
- The [GCP ops proxy template](https://github.com/SeismicSystems/deploy/blob/96da21f03667db84ed7dc6f20d009bd7cadabd4c/deploy_gcp/templates/nginx.conf#L86) uses the nginx default of 8 KiB per header field. Allow at least 16 KiB per field for the 10,522-character `X-Signature` value before enabling PQ ops requests. [nginx buffer limits](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers)
- Reth consumes purpose keys through custodian IPC. The join protocol depends on the deployed enclave services. [Enclave #323](https://github.com/SeismicSystems/enclave/pull/323) introduces v2 root wrapping with an ephemeral ML-KEM key. Earlier ECDH peers require a coordinated upgrade.
- Transaction signing, precompile `0x6B` and ops authentication all use an empty FIPS 204 context, so there is no domain separation between them at the signature layer.

## Follow-up on `cdai__pqc-codex`

The findings below describe the original `cdai__pqc` commits. The follow-up branches make these changes.

| Original finding | Resolution |
| --- | --- |
| Founding and key derivation | The CLI carries the complete attested KEM key and tests encapsulation before pinning it. The custodian and reth use the versioned `tx-io-kem-v1` derivation purpose. A ceremony that used the earlier derivation needs a new harvest and manifest. |
| Trusted RPCs and rotation | The launch SDKs trust the configured RPC for the TEE public key. The client documentation calls out recreating the client after rotation. |
| Admission and execution gas | Both use the original signed input, including its ciphertext, for intrinsic gas and the Prague floor. The EVM executes the decrypted input. Both SDKs reserve execution gas above the final ciphertext's intrinsic charge. |
| Signatures and read ingress | Raw and typed SDK signing use the node's digest for each message version. The parser validates the fields and only exposes a sender after verification. Native recovery and wallet signing enforce the supported types. The typed signed-read limit includes the key, signature and envelope overhead. Single-transaction raw RPC requires complete consumption. |
| Rust provider | The wallet estimates transparent writes with a signed, call-only Seismic request carrying the actual sender and value. Empty-input reads receive the client’s response key and freshness metadata. EIP-2930 access lists survive transparent transaction signing. The Seismic pool and EVM deliberately ignore them for charging and warming. |
| Storage and secrets | DB reads use a fallible Compact entry point. A malformed signature or an inadmissible scheme and type pair is rejected without panicking; a corrupt transaction body is caught by unwinding at that boundary. The infallible Compact trait method remains available for trusted bytes. Transient IPC frames and the expanded KEM private-key output have zeroizing owners. The production deterministic encapsulation FFI was removed. |
| Nonce and precompile | Both SDK paths encode the AEAD nonce as a minimal RLP integer and retain the fixed-width GCM IV. Precompile `0x6B` returns a zero word for malformed input at the normal flat cost. |

The precompile price and throughput estimates remain provisional. Hardware attestation and multi-validator consensus need separate validation.

## Original audit (historical)

The native transaction path verifies a PQ signature before accepting the sender from a network peer, raw transaction, or Engine payload. The founding CLI cannot assemble a network using the resulting KEM key. Shielded gas accounting and the SDK's interpretation of version-2 signatures also need correction. These commits change execution-layer accounts and calldata encryption. Summit still authenticates consensus with classical keys.

### Findings on the original draft

1. **High, founding is blocked.** The enclave harvest returns a 1,184-byte candidate key. In the seismic monorepo, `tee/cli/network/src/assemble.rs:510` decodes the harvested hex into `[u8; 33]` and returns an error. `AssembleInputs` and `tee/cli/common/src/founding.rs:242` also require that array. The dev node uses built-in keys and skips this ceremony. Carry the full key through harvest, assembly and admission, and test the CLI with an actual PQ harvest. The enclave manifest and candidate-file readers now accept arbitrary byte lengths, including empty keys. Validate the expected key format at the live founding boundary so an unusable key cannot become a manifest pin. Historical quote verification can preserve its original transcript.

2. **High if a root and epoch are reused, cross-scheme key reuse.** In enclave's `crates/custodian/src/custodian.rs:97`, the HKDF salt, root, purpose and epoch are identical to those on the base branch. Extending the output from 32 to 64 bytes preserves all 32 old bytes. The former secp256k1 private key is therefore the KEM key-generation input `d`. In ML-KEM, the other half, `z`, is used for implicit rejection. Knowledge of `d` compromises confidentiality for valid encapsulations from that epoch. A fresh mainnet root with no classical derivation avoids that history. Give the KEM its own versioned purpose before establishing pins, including in reth's dev derivation. [HKDF-Expand](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3) and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

3. **High for an untrusted RPC endpoint, client key authentication is outside the default flow.** In seismic-viem's `src/client.ts:257` the wallet encapsulates directly to the result of `getTeePublicKey`. Alloy's signed-provider builder also auto-fetches that key. A party controlling the RPC response can supply a valid KEM key it owns and read the resulting calldata. Quote generation in the enclave does not authenticate this fetch by itself. The returned key also stays cached for the client lifetime. After rotation, new writes can be included and charged as decryption failures. State the trusted-RPC assumption for the current SDKs or bind the client to a verified network, epoch and key before encryption. Refresh the encapsulation when the epoch changes. The Rust builder already provides a path for a caller-supplied key.

4. **Medium, the pool and EVM charge different calldata on shielded writes.** Both add exactly 84,176 gas to the intrinsic amount and floor for ML-DSA-65 transactions (and 0 for ECDSA transactions). Reth `crates/transaction-pool/src/validate/eth.rs` counts the submitted ciphertext, including the GCM tag. In seismic-evm `crates/seismic-evm/src/block/mod.rs`, successful decryption replaces the input before revm computes both amounts unless `wire_input` is preserved. Preserve `wire_input` through shielded execution so admission and execution count the same signed wire calldata, and test floor-dominated inputs and failed decryption.

5. **Medium, the public TypeScript signer and parser disagree with the node for EIP-712.** In seismic-viem `src/accounts/pqAccount.ts`, both parsing and direct transaction signing always hashed the unsigned RLP. Rust's `TxSeismic::signature_hash` selects EIP-712 for message version 2 and above. Share the digest selection and return an authenticated sender only on successful verification.

6. **Medium, the fixed-width signature contract differs by ingress.** RLP checks both lengths. Serde constructs `PqSignature` directly from two byte strings. `MlDsa65::verify` must enforce exact public-key and signature lengths before delegating to AWS-LC so alternative encodings (e.g., RFC 5280) cannot slip through non-RLP paths. On the typed-data signed-read path, bound variable fields and total encoded envelope length before hashing or verifying signatures.

7. **Medium, Rust RPC gas estimation can change the call being estimated.** Sending plain transactions unsigned clears sender and value on Seismic RPC requests. For a wallet-backed request, use a signed, call-only estimate carrying the actual sender and value.

8. **Medium, empty-input Rust signed reads can use the wrong response key.** Fill the real signed-read metadata (encapsulated key and freshness) even when there is no request body to encrypt so nonempty return data decrypts under the same shared secret.

## Wire, storage and secret handling

- **Supported types and signature schemes.** On wire decode and ingress, `supports_signature(&tx, &sig)` admits all 6 transaction types (`Legacy`, `EIP-2930`, `EIP-1559`, `EIP-4844`, `EIP-7702`, `Seismic 0x4A`) for ECDSA and admits `EIP-2930`, `EIP-1559`, and `Seismic 0x4A` (with empty `authorization_list`) for ML-DSA-65. Signed reads remain gated by RPC context.
- **Trailing bytes rejected at single-transaction raw RPC ingress.** Single-transaction raw RPC (`eth_sendRawTransaction` and raw signed reads) requires complete buffer consumption so a client hashing the supplied bytes cannot disagree with the node's decoded transaction hash.
- **Fallible Compact decoding.** MDBX reads use `try_from_compact`. For `SeismicTransactionSigned` it decodes the signature with a real fallible decoder, so invalid scheme tags, truncated or mis-prefixed signatures, wrong widths, and ML-DSA-65 on an ECDSA-only type become `DatabaseError::Decode` without a panic and without substituting defaults. The transaction body still uses the upstream panicking Compact decoders, wrapped in `catch_unwind`, so a corrupt body also becomes `DatabaseError::Decode`, by unwinding.
- **FFI ownership and secret erasure.** Transient IPC frames, expanded KEM private keys, and shared secrets use zeroizing owners. Deterministic encapsulation is restricted to test/vector tooling.
- **Canonical AES nonce encoding.** Both Rust and TypeScript encode the AEAD nonce as a minimal RLP integer in AAD while retaining the fixed 12-byte GCM IV.

## Protocol and audit surface

- ML-DSA-65 transaction signing uses pure ML-DSA over the 32-byte chain signing digest, with hedged signing and an empty context ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). Re-signing identical fields can change the transaction hash; persist signed bytes for rebroadcast.
- Summit finality, peer identity, and Intel attestation retain their classical trust assumptions. For root transfer, see the [enclave service version](#known-limitations-and-open-decisions).
- The dev governance address is `0xbe4E8867456Df63A917746fA59246636095791Ff`. The previous one, `0xd412c5Ecd343e264381fF15aFC0aD78a67B79F35`, stays funded with the same balance. The pinned dev-genesis hash is `0x97de9c7f558a4308f5856e6154674834280d4b9f253ba5b5fa66fa280bd88683`, and its test passes.
- Precompile `0x6B` checks the 12,000-gas budget and returns a 32-byte word (`1` for valid, `0` for invalid signature or malformed input; insufficient gas fails the call).
- The `84,176` surcharge prices ML-DSA-65 signature bytes (`16` gas/byte) even on failure paths that reach execution. Reth's default 128 KiB pool limit counts the whole envelope. The hex ops signature alone occupies 10,522 characters, so ops ingress proxies must accommodate a header larger than 8 KiB (at least 16 KiB).
