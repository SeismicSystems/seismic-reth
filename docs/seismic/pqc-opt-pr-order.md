# Post-quantum optional PR review and merge order

## Reth review snapshot · 23 December 2026

Start with [the audited seismic branch and the pqc base](https://github.com/SeismicSystems/seismic-reth/compare/3f5789b31e6e867c6f19af9de9f4705f747b303d...19268acac73e71a277b97256f4b129d7a66302d3). Those two prerequisite commits update the toolchain, build configuration, CI and documentation. The runtime changes start at #534. Review #544 independently.

The diff links pin both ends of each review. Open the commit links at the top of each PR to read runtime changes separately from the tests. Counts show additions and removals. The last column includes fixtures, genesis files, manifests, lockfiles, workflows and documentation.

| PR | Pinned diff | Production | Tests | Other |
|---|---|---:|---:|---:|
| [#534](https://github.com/SeismicSystems/seismic-reth/pull/534) | [Shared interfaces](https://github.com/SeismicSystems/seismic-reth/compare/19268acac73e71a277b97256f4b129d7a66302d3...bbc35308af1a92f6b9272ae3862e181c1f0c1559) | +63/−24 | +0/−0 | +9/−2 |
| [#535](https://github.com/SeismicSystems/seismic-reth/pull/535) | [Dual signatures](https://github.com/SeismicSystems/seismic-reth/compare/bbc35308af1a92f6b9272ae3862e181c1f0c1559...49c6d30e7fe995ca741ce55d282f0e0e9ab0948f) | +1,005/−387 | +2,628/−638 | +321/−108 |
| [#536](https://github.com/SeismicSystems/seismic-reth/pull/536) | [RPC ingress](https://github.com/SeismicSystems/seismic-reth/compare/49c6d30e7fe995ca741ce55d282f0e0e9ab0948f...ec653280eb3f9a9ad82cae2e50c30b86ed94a158) | +124/−72 | +101/−1 | +0/−0 |
| [#537](https://github.com/SeismicSystems/seismic-reth/pull/537) | [Ops authentication](https://github.com/SeismicSystems/seismic-reth/compare/ec653280eb3f9a9ad82cae2e50c30b86ed94a158...d2a7080ed802fc94358e7b663fa6afbb26ef007a) | +55/−47 | +257/−28 | +8/−10 |
| [#538](https://github.com/SeismicSystems/seismic-reth/pull/538) | [Protocol notes](https://github.com/SeismicSystems/seismic-reth/compare/d2a7080ed802fc94358e7b663fa6afbb26ef007a...577f707a31837e2adb76052542dc6a502054704b) | +0/−0 | +0/−0 | +268/−50 |
| [#547](https://github.com/SeismicSystems/seismic-reth/pull/547) | [Release channels](https://github.com/SeismicSystems/seismic-reth/compare/577f707a31837e2adb76052542dc6a502054704b...23cf5d9bcb8a24acfb7ac2fd81938af4afa5c1ef) | +0/−0 | +26/−0 | +65/−8 |
| [#544](https://github.com/SeismicSystems/seismic-reth/pull/544) | [CI on pqc](https://github.com/SeismicSystems/seismic-reth/compare/19268acac73e71a277b97256f4b129d7a66302d3...77bad8d8ba4243ab83895fe5865e860cd1901501) | +0/−0 | +0/−0 | +11/−4 |

### Reading the implementation

The links below follow the code in this checkout. For #535, follow a transaction along these paths.

| Question | Production path | Tests |
|---|---|---|
| Where do the wire bytes become a recovered transaction? | [Raw RPC decoding](../../crates/rpc/rpc-eth-types/src/utils.rs) → [signed transaction and recovery](../../crates/seismic/primitives/src/transaction/signed.rs) → [engine payloads](../../crates/seismic/node/src/engine.rs) | [Wire vectors and conversions](../../crates/seismic/primitives/src/transaction/signed/pq_tests.rs) |
| How does storage distinguish schemes? | [MDBX decoder](../../crates/storage/db-api/src/models/mod.rs) → `try_from_compact` on the signed transaction → [signature tags and widths](../../crates/storage/codecs/src/alloy/transaction/seismic_signature.rs) | [Signature codec](../../crates/storage/codecs/src/alloy/transaction/seismic_signature/tests.rs) and [database round trips](../../crates/seismic/fuzz/tests/db_corruption.rs) |
| Which bytes and signature does the node charge for? | [Pool transaction](../../crates/seismic/txpool/src/transaction.rs) → [intrinsic gas and floor](../../crates/transaction-pool/src/validate/eth.rs). Compare [simulation](../../crates/rpc/rpc-eth-types/src/simulate.rs) with [block execution](https://github.com/SeismicSystems/seismic-evm/tree/a226cdcc83ee8f809572e0e85a0ff334e10ccb65/crates/seismic-evm/src). | [Signed requests](../../crates/seismic/node/tests/e2e/signed_request_gas.rs) |
| Where are signed reads authenticated and decrypted? | [Key source](../../crates/seismic/node/src/keys_source.rs) → [call resolution](../../crates/seismic/rpc/src/eth/utils.rs) → [RPC methods](../../crates/seismic/rpc/src/eth/ext.rs). See [typed read and write limits](../../crates/seismic/rpc/src/eth/utils/typed_data.rs) in #536. | [Simulation gas](../../crates/seismic/rpc/src/eth/wire_gas_tests.rs) |
| What does a lookup return? | [Opt-in lookups](../../crates/seismic/rpc/src/eth/ext/pq_signatures.rs) → [RPC conversion](../../crates/seismic/rpc/src/eth/transaction.rs) | [RPC responses](../../crates/seismic/node/tests/e2e/pq_rpc.rs) |
| Which accounts does the dev node fund? | [Dev allocation](../../crates/seismic/chainspec/res/genesis/dev.json) → [chain spec and genesis hash](../../crates/seismic/chainspec/src/lib.rs) | [Genesis ownership](../../crates/seismic/node/tests/genesis_owner.rs) |

For #537, follow the [ops middleware](../../crates/rpc/rpc-builder/src/body_auth.rs) into the [header and nonce checks](../../crates/rpc/rpc-layer/src/signature_auth_layer.rs) and [HTTP tests](../../crates/rpc/rpc-builder/tests/it/ops.rs). For #547, compare the [release workflow](../../.github/workflows/seismic-release.yml) with the [channel tests](../../.github/scripts/test_release_channel.py).

### Follow-up reviews

| Follow-up | Base | What to review |
|---|---|---|
| [#558](https://github.com/SeismicSystems/seismic-reth/pull/558) | `pqc` | Windows Xargo bootstrap toolchain |
| [#559](https://github.com/SeismicSystems/seismic-reth/pull/559) | #547 | Release channel names, existing tags and CI regression tests |
| [#560](https://github.com/SeismicSystems/seismic-reth/pull/560) | #547 | Share sender recovery and intent checks across signed-read formats |
| [#562](https://github.com/SeismicSystems/seismic-reth/pull/562) | #547 | Compact flags and PQ signature parity |
| [#563](https://github.com/SeismicSystems/seismic-reth/pull/563) | #560 | Byte-array calldata accounting and simulated PQ transaction fields |

Before deploying #537, check the [ops proxy header limit](pqc-audit.md#known-limitations-and-open-decisions).

## Original cross-repository merge plan

The checklist below records the original 24 layers and their dependencies. See the [sibling repository review](https://github.com/SeismicSystems/seismic/pull/461) for later additions. Each PR in a repository targets the preceding stack branch unless its base is `pqc`. The two CI PRs target `pqc` independently. The inspector feature fix (revm #260) and the Rust 1.95 update (reth #528) already landed.

**Ready** describes the individual diff once its dependencies land. **Hold pending SEI-1234** marks changes that commit the chain or clients to an ML-DSA-specific interface. Later PRs inherit the merge dependencies shown below. [Scheme decision](https://linear.app/seismic-systems/issue/SEI-1234)

After each squash merge into `pqc`, retarget the next PR and reconcile its base before merging. Bump downstream Cargo git revisions to the merged commits and regenerate the affected lockfiles outside the Seismic workspace. Run `cargo metadata --locked` there. Workspace path overrides can otherwise hide a stale revision. Preserve both CI changes when merging the first implementation PRs.

- [ ] 01. [seismic-evm #87](https://github.com/SeismicSystems/seismic-evm/pull/87) · **Ready**. Enable the build and test jobs on PRs targeting pqc. Independent CI change.
- [ ] 02. [seismic-reth #544](https://github.com/SeismicSystems/seismic-reth/pull/544) · **Ready**. Enable the node CI jobs on pqc using its corrected lockfile. Independent CI change.
- [ ] 03. [enclave #314](https://github.com/SeismicSystems/enclave/pull/314) · **Ready** · [SEI-1196](https://linear.app/seismic-systems/issue/SEI-1196). Review the ML-DSA and ML-KEM wrappers, deterministic key generation and private-key ownership. Additive primitives on pqc.
- [ ] 04. [enclave #315](https://github.com/SeismicSystems/enclave/pull/315) · **Ready** · [SEI-1197](https://linear.app/seismic-systems/issue/SEI-1197). Review bounded IPC framing and wiping buffers on all exit paths. Depends on #314.
- [ ] 05. [enclave #316](https://github.com/SeismicSystems/enclave/pull/316) · **Ready** · [SEI-1198](https://linear.app/seismic-systems/issue/SEI-1198). Follow the tx-io seed from its versioned derivation through custody, founding and attestation. Depends on #315.
- [ ] 06. [seismic-revm #261](https://github.com/SeismicSystems/seismic-revm/pull/261) · **Hold pending SEI-1234** · [SEI-1199](https://linear.app/seismic-systems/issue/SEI-1199). Review the 0x6B precompile, its fixed input contract and provisional price. Depends on Enclave #316 and merged revm #260.
- [ ] 07. [seismic-revm #264](https://github.com/SeismicSystems/seismic-revm/pull/264) · **Ready** · [SEI-1200](https://linear.app/seismic-systems/issue/SEI-1200). Review per-transaction signature gas and allowed shape validation. Depends on #261.
- [ ] 08. [seismic-revm #265](https://github.com/SeismicSystems/seismic-revm/pull/265) · **Ready** · [SEI-1201](https://linear.app/seismic-systems/issue/SEI-1201). Review wire input metering, the calldata floor and the initcode limit. Depends on #264.
- [ ] 09. [seismic-alloy #131](https://github.com/SeismicSystems/seismic-alloy/pull/131) · **Ready** · [SEI-1202](https://linear.app/seismic-systems/issue/SEI-1202). Review KEM encryption, typed request commitments and provider filler order. Depends on Enclave #316 and revm #265.
- [ ] 10. [seismic-alloy #132](https://github.com/SeismicSystems/seismic-alloy/pull/132) · **Hold pending SEI-1234** · [SEI-1203](https://linear.app/seismic-systems/issue/SEI-1203). Review signature variants, the 0x01 wire tag, address derivation and JSON sentinels. Depends on #131.
- [ ] 11. [seismic-alloy #133](https://github.com/SeismicSystems/seismic-alloy/pull/133) · **Hold pending SEI-1234** · [SEI-1204](https://linear.app/seismic-systems/issue/SEI-1204). Follow dual signatures through envelope decoding, recovery, serde, RPC and wallets. Depends on #132.
- [ ] 12. [seismic-alloy #134](https://github.com/SeismicSystems/seismic-alloy/pull/134) · **Ready** · [SEI-1205](https://linear.app/seismic-systems/issue/SEI-1205). Review authenticated gas estimates, empty reads and recovered transactions. Depends on #133.
- [ ] 13. [seismic-evm #84](https://github.com/SeismicSystems/seismic-evm/pull/84) · **Ready** · [SEI-1206](https://linear.app/seismic-systems/issue/SEI-1206). Review decryption keys, per-scheme gas and transaction environment conversions. Depends on Enclave #316, revm #265 and alloy #134.
- [ ] 14. [seismic-evm #85](https://github.com/SeismicSystems/seismic-evm/pull/85) · **Ready** · [SEI-1207](https://linear.app/seismic-systems/issue/SEI-1207). Follow signed ciphertext and plaintext separately through block execution. Depends on #84.
- [ ] 15. [seismic-reth #534](https://github.com/SeismicSystems/seismic-reth/pull/534) · **Ready** · [SEI-1195](https://linear.app/seismic-systems/issue/SEI-1195). Review the fallible DB entry point, pool gas hook and full raw-RPC consumption. Depends on Merged reth #528.
- [ ] 16. [seismic-reth #535](https://github.com/SeismicSystems/seismic-reth/pull/535) · **Hold pending SEI-1234** · [SEI-1208](https://linear.app/seismic-systems/issue/SEI-1208). Review execution, storage tags, ingress, sender recovery, simulations, gas, genesis and RPC redaction. Depends on #534, enclave #316, revm #265, alloy #134 and evm #85.
- [ ] 17. [seismic-reth #536](https://github.com/SeismicSystems/seismic-reth/pull/536) · **Ready** · [SEI-1209](https://linear.app/seismic-systems/issue/SEI-1209). Review typed-data size bounds and the removal of duplicate signature verification. Depends on #535.
- [ ] 18. [seismic-reth #537](https://github.com/SeismicSystems/seismic-reth/pull/537) · **Hold pending SEI-1234** · [SEI-1210](https://linear.app/seismic-systems/issue/SEI-1210). Review the fixed ML-DSA ops header, allowlist and request body limits. Depends on #536.
- [ ] 19. [seismic-reth #538](https://github.com/SeismicSystems/seismic-reth/pull/538) · **Ready** · [SEI-1211](https://linear.app/seismic-systems/issue/SEI-1211). Review the audit notes, protocol limitations and cross-repository merge instructions. Depends on #537.
- [ ] 20. [seismic-reth #547](https://github.com/SeismicSystems/seismic-reth/pull/547) · **Ready**. Review channel validation, build artifacts and release tag publication. Depends on #538. Publishing a binary is a separate owner action.
- [ ] 21. [seismic #431](https://github.com/SeismicSystems/seismic/pull/431) · **Ready** · [SEI-1212](https://linear.app/seismic-systems/issue/SEI-1212). Review founding CLI harvest, verification and assembly using a full KEM public key. Depends on Enclave #316.
- [ ] 22. [seismic #435](https://github.com/SeismicSystems/seismic/pull/435) · **Hold pending SEI-1234** · [SEI-1213](https://linear.app/seismic-systems/issue/SEI-1213). Review PQ account derivation, signing, transaction parsing and the precompile helper. Depends on #431, and revm #261 for the ABI.
- [ ] 23. [seismic #436](https://github.com/SeismicSystems/seismic/pull/436) · **Hold pending SEI-1234** · [SEI-1214](https://linear.app/seismic-systems/issue/SEI-1214). Review both SDK signing schemes, authenticated estimates, encryption, lookups and live cases. Depends on #435, alloy #134 for parity and reth #535–537 for live behavior.
- [ ] 24. [seismic #437](https://github.com/SeismicSystems/seismic/pull/437) · **Ready** · [SEI-1215](https://linear.app/seismic-systems/issue/SEI-1215). Review the SDK migration, trust assumptions, seed guidance and examples. Depends on #436.
