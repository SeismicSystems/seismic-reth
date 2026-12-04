# Post-Quantum Migration — Cross-Repo Audit Reading & Merge Order

This is the single linear ordering across all **6 repositories** (**24 stacked PRs**, 1 commit per PR) for the Seismic post-quantum cryptography migration (ML-DSA-65 native transaction signatures + ML-KEM-768 calldata encryption).

- Each repo's first PR targets its `pqc` branch; subsequent PRs stack linearly on the prior PR branch so GitHub displays **1 commit per PR** and automatically retargets each PR onto `pqc` as predecessors merge.
- Once audited and merged into each repo's `pqc` branch, each `pqc` branch rebase-merges into `seismic` (`main` in `seismic`).
- **Cross-repo Cargo pins:** When merging in order, update downstream `[patch.crates-io]` git `rev` pins after each upstream repo's `pqc` stack lands (noted inline below).

---

## Linear Order (All 6 Repos Interspersed)

| Order | Repo | PR | Branch | Base | Depends On | Summary |
|---:|---|---|---|---|---|---|
| 1 | `seismic-revm` | [#260](https://github.com/SeismicSystems/seismic-revm/pull/260) | `cdai__pqc-01-inspector-serde-feature` | `pqc` | — | `fix(inspector): gate serde dependency on tracer feature` *(Phase 0: zero-PQ hygiene)* |
| 2 | `seismic-alloy` | [#126](https://github.com/SeismicSystems/seismic-alloy/pull/126) | `cdai__pqc-01-deprecate-unsupported-tx-types` | `pqc` | — | `feat!: reject Legacy, EIP-4844, EIP-7702, and authorization lists; unify Foundry envelope` *(Phase 0: zero-PQ tx-type deprecation)* |
| 3 | `seismic-reth` | [#528](https://github.com/SeismicSystems/seismic-reth/pull/528) | `cdai__pqc-01-bump-rust-1-95` | `pqc` | — | `chore: bump Rust MSRV and CI toolchain to 1.95` *(Phase 0: zero-PQ toolchain/CI)* |
| 4 | `seismic-reth` | [#529](https://github.com/SeismicSystems/seismic-reth/pull/529) | `cdai__pqc-02-prep-codecs-pool-rpc-ingress` | `cdai__pqc-01-bump-rust-1-95` | #3 (`seismic-reth#528`) | `refactor: prepare core codecs, primitives, txpool, and raw RPC ingress for PQ` *(Phase 0: zero-PQ upstream Reth prep)* |
| 5 | `enclave` | [#314](https://github.com/SeismicSystems/enclave/pull/314) | `cdai__pqc-01-pq-crypto-primitives` | `pqc` | — | `feat(crypto): add ML-DSA-65 and ML-KEM-768 post-quantum primitives` *(Phase 1: additive PQ libs/traits/FFI, unwired)* |
| 6 | `enclave` | [#315](https://github.com/SeismicSystems/enclave/pull/315) | `cdai__pqc-02-custodian-ipc-zeroize-framing` | `cdai__pqc-01-pq-crypto-primitives` | #5 (`enclave#314`) | `fix(custodian-ipc): zeroize IPC framing buffers without reallocation` |
| 7 | `enclave` | [#316](https://github.com/SeismicSystems/enclave/pull/316) | `cdai__pqc-03-tx-io-kem-migration` | `cdai__pqc-02-custodian-ipc-zeroize-framing` | #6 (`enclave#315`) | `feat(enclave)!: switch tx-io purpose key to ML-KEM seed and opaque encapsulation key` *(pin `enclave` rev after merging)* |
| 8 | `seismic-revm` | [#261](https://github.com/SeismicSystems/seismic-revm/pull/261) | `cdai__pqc-02-pq-sig-verify-precompile` | `cdai__pqc-01-inspector-serde-feature` | #1 (`seismic-revm#260`), #5 (`enclave#314`) | `feat(seismic): add PQ_SIG_VERIFY precompile (0x6B) and bump MSRV to 1.95` *(pin `seismic-crypto` to merged `enclave` `pqc`)* |
| 9 | `seismic-revm` | [#262](https://github.com/SeismicSystems/seismic-revm/pull/262) | `cdai__pqc-03-pq-signature-gas` | `cdai__pqc-02-pq-sig-verify-precompile` | #8 (`seismic-revm#261`) | `feat(seismic)!: charge intrinsic TX_SIGNATURE_GAS for PQ signatures` |
| 10 | `seismic-revm` | [#263](https://github.com/SeismicSystems/seismic-revm/pull/263) | `cdai__pqc-04-wire-input-metering-and-initcode` | `cdai__pqc-03-pq-signature-gas` | #9 (`seismic-revm#262`) | `feat(seismic)!: meter signed wire_input calldata and enforce EIP-3860 initcode limit` *(pin `seismic-revm` rev after merging)* |
| 11 | `seismic-alloy` | [#127](https://github.com/SeismicSystems/seismic-alloy/pull/127) | `cdai__pqc-02-ml-kem-calldata-encryption` | `cdai__pqc-01-deprecate-unsupported-tx-types` | #2 (`seismic-alloy#126`), #5 (`enclave#314`), #9 (`seismic-revm#262`) | `feat!: migrate TxSeismic calldata encryption from secp256k1 ECDH to ML-KEM-768` *(pin `seismic-crypto` & `seismic-revm` to merged `pqc`)* |
| 12 | `seismic-alloy` | [#128](https://github.com/SeismicSystems/seismic-alloy/pull/128) | `cdai__pqc-03-pq-signed-types` | `cdai__pqc-02-ml-kem-calldata-encryption` | #11 (`seismic-alloy#127`) | `feat(consensus): add PqSignature, PqSigned, and PqSignable primitives` *(additive, unwired)* |
| 13 | `seismic-alloy` | [#129](https://github.com/SeismicSystems/seismic-alloy/pull/129) | `cdai__pqc-04-wire-ml-dsa-signatures` | `cdai__pqc-03-pq-signed-types` | #12 (`seismic-alloy#128`) | `feat!: wire ML-DSA-65 signatures across envelope, RPC types, wallet, provider, and examples` |
| 14 | `seismic-alloy` | [#130](https://github.com/SeismicSystems/seismic-alloy/pull/130) | `cdai__pqc-05-pq-estimate-and-recovered-conversion` | `cdai__pqc-04-wire-ml-dsa-signatures` | #13 (`seismic-alloy#129`) | `fix: authenticate PQ gas estimates, support empty signed reads, and convert Recovered envelopes without re-verifying` *(pin `seismic-alloy` rev after merging)* |
| 15 | `seismic-evm` | [#82](https://github.com/SeismicSystems/seismic-evm/pull/82) | `cdai__pqc-01-kem-tx-io-and-pq-signatures` | `pqc` | #5 (`enclave#314`), #10 (`seismic-revm#263`), #13 (`seismic-alloy#129`) | `feat(seismic-evm)!: migrate tx-io to ML-KEM keypair and PQ signatures` *(pin `enclave`, `seismic-revm`, `seismic-alloy` to merged `pqc`)* |
| 16 | `seismic-evm` | [#83](https://github.com/SeismicSystems/seismic-evm/pull/83) | `cdai__pqc-02-preserve-wire-calldata` | `cdai__pqc-01-kem-tx-io-and-pq-signatures` | #15 (`seismic-evm#82`), #10 (`seismic-revm#263`) | `fix(seismic-evm): preserve signed wire calldata through shielded execution` *(pin `seismic-evm` rev after merging)* |
| 17 | `seismic-reth` | [#530](https://github.com/SeismicSystems/seismic-reth/pull/530) | `cdai__pqc-03-pq-execution-storage-rpc-txpool` | `cdai__pqc-02-prep-codecs-pool-rpc-ingress` | #4 (`seismic-reth#529`), #7 (`enclave#316`), #10 (`seismic-revm#263`), #13 (`seismic-alloy#129`), #16 (`seismic-evm#83`) | `feat(seismic)!: switch transaction execution, storage, RPC, txpool, and dev genesis to PQ` *(pin `enclave`, `seismic-revm`, `seismic-alloy`, `seismic-evm` to merged `pqc`)* |
| 18 | `seismic-reth` | [#531](https://github.com/SeismicSystems/seismic-reth/pull/531) | `cdai__pqc-04-rpc-verify-dedup-and-ingress-bounds` | `cdai__pqc-03-pq-execution-storage-rpc-txpool` | #17 (`seismic-reth#530`), #14 (`seismic-alloy#130`) | `fix(seismic-rpc): deduplicate PQ signature verification and bound typed-data ingress` |
| 19 | `seismic-reth` | [#532](https://github.com/SeismicSystems/seismic-reth/pull/532) | `cdai__pqc-05-ops-auth-pq` | `cdai__pqc-04-rpc-verify-dedup-and-ingress-bounds` | #18 (`seismic-reth#531`) | `feat(ops): switch ops HTTP authentication to ML-DSA-65 and harden header ingress` |
| 20 | `seismic-reth` | [#533](https://github.com/SeismicSystems/seismic-reth/pull/533) | `cdai__pqc-06-pqc-docs` | `cdai__pqc-05-ops-auth-pq` | #19 (`seismic-reth#532`) | `docs(seismic): add PQC audit notes, EIP-8141 design note, and PR order guide` |
| 21 | `seismic` | [#431](https://github.com/SeismicSystems/seismic/pull/431) | `cdai__pqc-01-tee-cli-pq-founding` | `pqc` | #7 (`enclave#316`) | `fix(tee-cli): support variable-width PQ KEM keys in founding harvest and assembly` *(pin `tee/cli` `enclave` rev to merged `enclave` `pqc`)* |
| 22 | `seismic` | [#432](https://github.com/SeismicSystems/seismic/pull/432) | `cdai__pqc-02-viem-pq-primitives` | `cdai__pqc-01-tee-cli-pq-founding` | #21 (`seismic#431`), #8 (`seismic-revm#261`) | `feat(seismic-viem): add ML-DSA/ML-KEM crypto, PQ account helpers, and 0x6B precompile` *(additive, unwired)* |
| 23 | `seismic` | [#433](https://github.com/SeismicSystems/seismic/pull/433) | `cdai__pqc-03-viem-kem-and-pq-wiring` | `cdai__pqc-02-viem-pq-primitives` | #22 (`seismic#432`), #9 (`seismic-revm#262`), #19 (`seismic-reth#532`) | `feat(seismic-viem)!: switch shielded client, gas accounting, RPC types, and tests to KEM and PQ (bump seismic-viem to 5.0.0)` |
| 24 | `seismic` | [#434](https://github.com/SeismicSystems/seismic/pull/434) | `cdai__pqc-04-viem-pq-docs` | `cdai__pqc-03-viem-kem-and-pq-wiring` | #23 (`seismic#433`) | `docs(viem): update TypeScript SDK docs for PQ accounts, KEM encryption, and pqSigVerify` |

---

## Per-Repo Stack Summary

- **`enclave`** (3 PRs): `#314` → `#315` → `#316`
- **`seismic-revm`** (4 PRs): `#260` → `#261` → `#262` → `#263`
- **`seismic-alloy`** (5 PRs): `#126` → `#127` → `#128` → `#129` → `#130`
- **`seismic-evm`** (2 PRs): `#82` → `#83`
- **`seismic-reth`** (6 PRs): `#528` → `#529` → `#530` → `#531` → `#532` → `#533`
- **`seismic`** (4 PRs): `#431` → `#432` → `#433` → `#434`
