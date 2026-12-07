# Shielded Enhancements for Seismic Reth <!-- omit in toc -->

### Introduction <!-- omit in toc -->

Welcome to the documentation for the shielded enhancements added to **Seismic Reth**, the execution layer of the Seismic blockchain. These enhancements introduce shielded storage and transaction capabilities, enabling developers to handle sensitive data securely within smart contracts and transactions. By building upon the existing Reth infrastructure, we've implemented changes to ensure ease of adoption and maintain compatibility.

This documentation highlights the differences and new features introduced, with a focus on the modifications that make Reth shielded. We recommend familiarizing yourself with the standard Reth documentation alongside this guide.

---

### Table of Contents <!-- omit in toc -->

- [1. Overall Changes](#1-overall-changes)
- [2. Shielded Storage](#2-shielded-storage)
  - [2.1 Shielded Storage Flag](#21-shielded-storage-flag)
  - [2.2 State Root Calculation](#22-state-root-calculation)
  - [2.3 `eth_storageAt` RPC Modification](#23-eth_storageat-rpc-modification)
  - [2.4 Storage Hashing Parallelization](#24-storage-hashing-parallelization)
- [3. Shielded Transactions](#3-shielded-transactions)
  - [3.1 Transaction Flow Overview](#31-transaction-flow-overview)
    - [_eth\_sendRawTransaction_ Flow](#eth_sendrawtransaction-flow)
    - [_eth\_call_ Flow](#eth_call-flow)
  - [3.2 Cryptography Client and Arguments](#32-cryptography-client-and-arguments)
  - [3.3 `TxSeismic` Transaction Type](#33-txseismic-transaction-type)
  - [3.4 `ConfigureEvmEnv` and `EthEvmConfig` Changes](#34-configureevmenv-and-ethevmconfig-changes)
  - [3.5 RPC Method Changes](#35-rpc-method-changes)
- [4. Support for `seismic-revm`'s `Mercury` Specification](#4-support-for-seismic-revms-mercury-specification)
  - [4.1 Seismic Chain Spec](#41-seismic-chain-spec)
  - [4.2 `rng_mode` Initialization](#42-rng_mode-initialization)
- [5. RPC Modifications](#5-rpc-modifications)
  - [5.1 Summary of Modified Endpoints](#51-summary-of-modified-endpoints)
- [6. Backup Mechanism](#6-backup-mechanism)
- [7. Performance Testing](#7-performance-testing)
- [8. Testing](#8-testing)
  - [8.1 Running Tests](#81-running-tests)
  - [8.2 Modifications of existing tests](#82-modifications-of-existing-tests)
  - [8.3 Integration Testing](#83-integration-testing)
  - [8.4 Ethereum Package Testing](#84-ethereum-package-testing)
- [9. Future Considerations](#9-future-considerations)
---

### 1. Overall Changes

We have introduced several changes to make Reth encrypted, enabling shielded storage and transactions. The key modifications include:

-   **Shielded Storage**: Added an `is_private` flag to storage values, changing the storage value type from `U256` to `FlaggedStorage`.
-   **Shielded Transaction**: Providing a new transaction type `TxSeismic` that extends the existing transaction and supports shielded input.

---

### 2. Shielded Storage

#### 2.1 Shielded Storage Flag

Previously, storage values were of type `U256`. With the encryption enhancements, we've introduced a new type called `FlaggedStorage`, which includes an `is_private` flag to indicate whether a storage value is confidential.

-   **Implementation**: This change aligns with modifications in `seismic-revm` ([Pull Request #9](https://github.com/SeismicSystems/seismic-revm/pull/9)) and requires the use of REVM inspectors ([Pull Request #1](https://github.com/SeismicSystems/seismic-revm-inspectors/pull/1)).

#### 2.2 State Root Calculation

-   **Modification**: The `is_private` flag is **not** encoded during the state root calculation. This decision is reflected in the code [here](https://github.com/SeismicSystems/seismic-reth/pull/4/commits/5a69f1ea359d4e95dd6a825e604548b0e11579#diff-a69280a7601140010b48c98e07c58431efd9e6f45180dcfcd2e0d423e4588a98R162).
-   **Consideration**: We may want to include the `is_private` flag as part of the state since a storage slot can transition from public to private. This is an open point for future development.

#### 2.3 `eth_storageAt` RPC Modification

-   **Behavior**: Modified the `eth_storageAt` RPC method to handle private storage.
    -   If `is_private` is `true`, the RPC call returns `0`.
-   **Rationale**:
    -   **Prevent Information Leakage**: Since storage can transition from private to public, exposing the storage type could leak information through enumeration.
    -   **Potentially Misleading Data**: Returning `0` might be misleading if there is a value being stored. Developers should be aware of this behavior.
-   **Code Reference**: [Commit](https://github.com/SeismicSystems/seismic-reth/pull/4/commits/f26de3b8ff74a4b23de0df548c8b629c2479d907)
-   **Impact**: For a complete set of code paths affected, refer to all places where `encode_fixed_size()` is called.

#### 2.4 Storage Hashing Parallelization

-   **Modification**: We include the `is_private` flag along with `addr_key` as the key instead of combining it with the value during parallelization of the `StorageHashingStage`.
-   **Code Reference**: `seismic-reth/crates/stages/stages/src/stages/hashing_storage.rs:106`

---

### 3. Shielded Transactions

The inputs of a shielded transaction are encrypted and can only be decrypted with a secret key from a secure enclave. Encryption and decryption logic happens outside of Seismic Reth and inside the [cryptography server](https://github.com/SeismicSystems/teeservice). We added modifications to support the communications with the cryptography server and shielded transaction processing.

#### 3.1 Transaction Flow Overview

##### _eth_sendRawTransaction_ Flow

1. **Client-side Encryption**:

    - Client fetches the network's ML-KEM-768 encapsulation key (1184 bytes) from `seismic_getTeePublicKey`
    - Encapsulates to that key, which yields a 1088-byte ciphertext and a shared secret
    - Encrypts transaction calldata with AES-256-GCM under a key derived from the shared secret
    - Includes the ML-KEM ciphertext in transaction as `encapsulated_key`
    - Can submit transaction in two ways:
        - Raw transaction bytes (message_version = 0)
        - EIP-712 typed data (message_version = 2)

2. **Network Processing**:
    - Seismic Reth receives encrypted transaction
    - Decapsulates the transaction's `encapsulated_key` with the network's ML-KEM-768 decapsulation key to recover the shared secret
    - Decrypts calldata before EVM execution
    - Processes transaction normally after decryption

Calldata is encrypted this way for both ECDSA and ML-DSA-65 signed transactions. The network's ML-KEM-768 key pair is derived from the enclave root key under the HKDF purpose `tx-io-kem-v1`.

##### _eth_call_ Flow

1. **Client-side Encryption**:

    - Client fetches the network's ML-KEM-768 encapsulation key (1184 bytes) from `seismic_getTeePublicKey`
    - Encapsulates to that key, which yields a 1088-byte ciphertext and a shared secret
    - Encrypts transaction calldata with AES-256-GCM under a request key derived from the shared secret
    - Includes the ML-KEM ciphertext in transaction as `encapsulated_key`
    - Can submit transaction in two ways:
        - Raw transaction bytes (message_version = 0)
        - EIP-712 typed data (message_version = 2)

2. **Network Processing**:

    - Seismic Reth receives encrypted transaction
    - Decapsulates the transaction's `encapsulated_key` with the network's ML-KEM-768 decapsulation key to recover the shared secret
    - Decrypts calldata before EVM execution
    - Simulates transaction normally after decryption
    - Encrypts simulation output under a response key derived from the same shared secret

3. **Client-side Decryption**:
    - Keeps the shared secret from its own encapsulation
    - Decrypts simulation output with the response key derived from it

#### 3.2 Cryptography Client and Arguments

-   **Functionality**: Decryption occurs when the EVM initializes with the corresponding transaction, ensuring that the input data remains confidential until execution. Encryption and decryption logic lives in an external cryptography server so that sensitive information can be separated from Seismic Reth.
-   **Addition**: Implemented a client for the cryptography server and arguments to interact with a server for decryption and encryption tasks.

#### 3.3 `TxSeismic` Transaction Type

-   **Definition**: Introduced `TxSeismic`, which defines fields for seismic transactions. In this transaction type, only the `input` field is encrypted.

The `TxSeismic` transaction type contains the following fields:

-   `chain_id`: Chain identifier for replay attack protection (EIP-155)
-   `nonce`: Number of transactions sent by the sender (Tn)
-   `gas_price`: Amount of Wei to be paid per unit of gas for computation costs (Tp). Uses u128 since max Ethereum circulation of ~120M ETH is well within bounds
-   `gas_limit`: Maximum amount of gas allowed for transaction execution (Tg). Must be paid upfront and cannot be increased
-   `to`: 160-bit recipient address for message calls, or empty (∅) for contract creation (Tt)
-   `value`: Amount of Wei to transfer to recipient or endow to new contract (Tv)
-   `encapsulated_key`: 1088-byte ML-KEM-768 ciphertext encapsulated to the network's key. Both sides derive the calldata encryption keys from the shared secret it carries
-   `message_version`: Version number of the message format to support EIP-712 `TypedData`
-   `input`: Variable length byte array containing encrypted input

#### 3.4 `ConfigureEvmEnv` and `EthEvmConfig` Changes

Extended `ConfigureEvmEnv` trait and `EthEvmConfig` implementation to integrate encryption/decryption capabilities. The `fill_tx_env` method was modified to handle `TxSeismic` transactions by performing input decryption prior to EVM execution, enabling shielded transaction processing.

#### 3.5 RPC Method Changes

-   **Modified Methods**

    -   `eth_sendTransaction`
    -   `eth_sendRawTransaction`
    -   `eth_call`
    -   `eth_estimateGas`

    to support shielded transactions

### 4. Support for `seismic-revm`'s `Mercury` Specification

#### 4.1 Seismic Chain Spec

The `SEISMIC_MAINNET` (chain id 5123), `SEISMIC_TESTNET` (chain id 5124), and `SEISMIC_DEV` (chain id 5124) chain specs use the `Mercury` EVM spec.

#### 4.2 `rng_mode` Initialization

Depending

### 5. RPC Modifications

#### 5.1 Summary of Modified Endpoints

We have modified several RPC endpoints to support shielded features:

-   **Modified _eth_ RPC Methods**:

    -   **`eth_getBalance` / `eth_getAccountInfo`**:
        -   `eth_getBalance` returns a fixed compatibility placeholder unless its third boolean parameter, `native`, is `true`.
        -   `eth_getAccountInfo` always returns actual public native balance, nonce, and code; it has no third parameter.
        -   Neither endpoint reads USDC balances. See the [balance RPC breaking-change notes](CHANGELOG.md) for strict parameter rules, block-resolution semantics, and migration details.
    -   **`eth_storageAt`**:
        -   Returns `0` for private storage slots.
        -   **Modification Location**: [Code Reference](https://github.com/SeismicSystems/seismic-reth/pull/4/commits/f26de3b8ff74a4b23de0df548c8b629c2479d907)
    -   **`eth_sendTransaction`**:
        -   Accepts `TxSeismic` transaction type and input encryption
    -   **`eth_sendRawTransaction`**:
        -   Accepts both raw seismic transactions (`Bytes`) and EIP-712 typed data with signatures (`TypedDataRequest`)
    -   **`eth_call`**:
        -   Accepts three types of shielded transaction format:
            -   `TransactionRequest`: Standard transaction call request with additional fields. Since this format of request is unsigned, `msg.sender` is overridden to `None`
            -   `TypedData`: EIP-712 signed typed message with signature
            -   `Bytes`: Raw signed seismic transaction bytes
    -   **`eth_estimateGas`**:
        -   Accepts three types of shielded transaction format:
            -   `TransactionRequest`: Standard transaction call request with additional fields. Since this format of request is unsigned, `msg.sender` is overridden to `None`
        -   A signed request is metered on the ciphertext it signs (intrinsic gas, the EIP-7623 floor and the EIP-3860 initcode limit), as the pool and block execution meter the transaction. The same holds for signed `eth_call`, `eth_callMany` and `eth_simulateV1`. See [Gas estimates for shielded requests](pqc-audit.md#gas-estimates-for-shielded-requests).
    -   **Endpoints that return transaction objects**:
        -   ML-DSA-65 transactions are returned in the Ethereum-compatible redacted form (`r/s/v/yParity = "0x0"`, exact `hash` and `from`) on every endpoint, subscription and filter.
        -   `eth_getBlockByHash`, `eth_getBlockByNumber`, `eth_getTransactionByHash`, `eth_getTransactionByBlockHashAndIndex` and `eth_getTransactionByBlockNumberAndIndex` take an optional trailing `includePqSignatures`; `true` adds `signatureScheme`, `pqPublicKey` and `pqSignature`. See [`includePqSignatures`](pqc-audit.md#includepqsignatures).

-   **SeismicAPI RPC Endpoints**

    -   **`seismic_getTeePublicKey`**:
        -   Returns the network public key for client-side encryption when constructing shielded input

---

### 6. Backup Mechanism

-   **Feature**: Seismic Reth saves the database state every time it reaches a certain canonical block production, controlled by the `DEFAULT_BACKUP_THRESHOLD` parameter.
-   **Consideration**: This feature requires further specification depending on how the consensus layer interacts with Seismic Reth for accurate block counting.
-   **Purpose**: Enables state snapshots at defined intervals, which can be crucial for recovery.

---

### 7. Performance Testing

We conducted end-to-end tests for the above changes. The performance metrics are as follows:

| **Block Time with HTTP Request** | **0 Calls**   | **1400 Calls** | **5200 Calls** |
| -------------------------------- | ------------- | -------------- | -------------- |
| **1400 Normal Transactions**     | 2.018 seconds | 5.273 seconds  | 10.257 seconds |
| **1400 Encrypted Transactions**  | 6.601 seconds | 11.523 seconds | 21.790 seconds |

-   **Observation**: The HTTP call latency contributes approximately **40%** of the total latency.
-   **Note**: These tests include end-to-end scenarios, demonstrating the overhead introduced by the encryption and decryption processes.

---

### 8. Testing

#### 8.1 Running Tests

To ensure the integrity of the shielded enhancements, you can run end-to-end tests using the following command:

```bash
cargo nextest run --workspace
```

For the backup-specific e2e test:

```bash
RUST_BACKTRACE=1 RUST_LOG=trace cargo test --package reth-node-ethereum --test e2e -- backup::backup --exact --show-output --nocapture
```

#### 8.2 Modifications of existing tests

**Note**: We ignore certain tests by default in `nextest.toml`:

-   `providers::static_file::tests::test_header_truncation`
-   `providers::static_file::tests::test_tx_based_truncation`
-   `eth::core::tests`

For shielded transaction,

For shielded storage, we've modified:

-   `reth-provider writer::tests::write_to_db_storage` to verify that the `is_private` flag is committed to the database from the EVM execution outcome.
-   `reth-trie state::tests::hashed_state_wiped_extension` to ensure that the `is_private` flag is propagated from `hashedStorages` to `postHashedStorages`.

Because we have a decryption call for `TxSeismic` call, `#[tokio::test(flavor = "multi_thread")]` replaces `#[tokio::test]` to provide runtime async support.

#### 8.3 Integration Testing

See the `crates/seismic/node/tests/integration.rs` examples of integration testing using seismic transactions.

#### 8.4 Ethereum Package Testing

We added a `TxSeismic` spammer for Ethereum Package testing. For specific instruction see this [PR](https://github.com/SeismicSystems/seismic-reth/pull/49)

---

### 9. Future Considerations

There are several areas that require attention and potential future development:

1. **Witness Auditing**:

    - **Action**: The `witness()` function needs to be audited to ensure it correctly handles private data.
    - **Importance**: To prevent potential leaks or mishandling of confidential information.

2. **RPC Method Enhancements**:
    - **Encrypted Events and Data**: Future improvements may include supporting encrypted events, enabling the emission of shielded data without compromising confidentiality.
    - **_eth_simulate_v1_**: support endpoint for shielded transactions
    - **_debug\_\*_ _trace\_\*_**: support endpoints for shielded data with redaction
