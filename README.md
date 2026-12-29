# Not a production branch!

This branch of Seismic Reth is the post-quantum stack with its payload building overridden for benchmarking. When `BENCHMARK_MODE` is set, the payload builder ignores the transaction pool and fills each block with generated transactions from known keys. To be used with <https://github.com/SeismicSystems/benchmark-block-builder>.

| Variable | Default | Meaning |
| --- | --- | --- |
| `BENCHMARK_MODE` | unset | Any value turns benchmark payloads on |
| `BENCHMARK_TXN_COUNT` | `300` | Transactions per block |
| `BENCHMARK_TARGET_GAS` | `140975` | Mean gas each transaction asks the `GasConsumer` contract to burn |
| `BENCHMARK_STD_DEV` | `49436` | Standard deviation of that target |
| `BENCHMARK_TX_KIND` | `pq-eip1559` | `pq-eip1559`, `ecdsa-eip1559`, `pq-seismic` or `ecdsa-seismic` |

`pq-*` transactions are signed with ML-DSA-65 and `ecdsa-*` with secp256k1. `*-seismic` transactions are shielded type `0x4A` with ML-KEM-768 encrypted calldata, and need the node to run with `--seismic.purpose-keys-source built-in`. The gas targets of a block depend only on its height, so runs with different kinds do the same execution work.

The dev genesis on this branch funds 1,000 senders per signature scheme, deploys `GasConsumer` at `0x…69` and raises the gas limit to 500M. The code is in `crates/seismic/payload/src/benchmark.rs`.

# Seismic Reth

[![forkdiff](https://github.com/SeismicSystems/seismic-reth/actions/workflows/gh-pages.yml/badge.svg?branch=seismic)](https://seismicsystems.github.io/seismic-reth/)
[![CI Status](https://github.com/SeismicSystems/seismic-reth/actions/workflows/seismic.yml/badge.svg?branch=seismic)](https://github.com/SeismicSystems/seismic-reth/actions/workflows/seismic.yml)
[![Chat on Telegram](https://img.shields.io/badge/chat-Join%20Us-blue?logo=telegram)](https://t.me/+xpzfNO4pmRoyM2Ux)

**Encrypted Blockchain Client**

![](./assets/seismic-reth-beta.png)

**[Install](https://seismicsystems.github.io/seismic-reth/installation/installation.html)**
| [User Book](https://seismicsystems.github.io/seismic-reth/)
| [Developer Docs](./docs)
| [Crate Docs](https://seismicsystems.github.io/seismic-reth/docs/)

<!-- [tg-badge]: https://img.shields.io/endpoint?color=neon&logo=telegram&label=chat&url=https%3A%2F%2Ftg.sumanjay.workers.dev%2Fparadigm%5Freth -->

## What is Seismic Reth?

## Goals

Seismic Reth extends [Reth](https://github.com/paradigmxyz/reth) with shielded transaction and storage capabilities, allowing users to confidentially interact with smart contracts and transactions on the Seismic network while maintaining compatibility with existing infrastructure. Seismic Reth runs in a Trusted Execution Environment (TEE) for secure communication between users and the Seismic network.

## Seismic features

See [seismic-features](./docs/seismic/features.md) for a detailed overview of Seismic Reth's new features.

## For Developers

### Building and testing

<!--
When updating this, also update:
- Cargo.toml
- .github/workflows/lint.yml
-->

The Minimum Supported Rust Version (MSRV) of this project is [1.95.0](https://releases.rs/docs/1.95.0/).

See the book for detailed instructions on how to [build from source](https://seismicsystems.github.io/seismic-reth/installation/source.html).

To fully test Seismic Reth, you will need to have [Geth installed](https://geth.ethereum.org/docs/getting-started/installing-geth), but it is possible to run a subset of tests without Geth.

First, clone the repository:

```sh
git clone https://github.com/SeismicSystems/seismic-reth
cd seismic-reth
```

Next, run the tests:

```sh
# Without Geth
cargo nextest run --workspace

# With Geth
cargo nextest run --workspace --features geth-tests

# With Ethereum Foundation tests
#
# Note: Requires cloning https://github.com/ethereum/tests
#
#   cd testing/ef-tests && git clone https://github.com/ethereum/tests ethereum-tests
cargo nextest run -p ef-tests --features ef-tests
```

> **Note**
>
> Some tests use random number generators to generate test data. If you want to use a deterministic seed, you can set the `SEED` environment variable.

## Getting Help

If you have any questions, first see if the answer to your question can be found in the [docs][book].

If the answer is not there:

-   Join the [Telegram][tg-url] to get help, or
-   Open a [discussion](https://github.com/SeismicSystems/seismic-reth/discussions/new) with your question, or
-   Open an issue with [the bug](https://github.com/SeismicSystems/seismic-reth/issues/new?assignees=&labels=C-bug%2CS-needs-triage&projects=&template=bug.yml)

## Security

### Report a Vulnerability

Contact [security@seismic.systems](mailto:security@seismic.systems)

## Acknowledgements

Reth is a new implementation of the Ethereum protocol. In the process of developing the node we investigated the design decisions other nodes have made to understand what is done well, what is not, and where we can improve the status quo.

None of this would have been possible without them, so big shoutout to the teams below:

-   [Reth](https://github.com/paradigmxyz/reth): We would like to thank the Rust Ethereum community for their pioneering work in building Ethereum clients in Rust. Their dedication to pushing forward Rust implementations has helped pave the way for projects like Reth.

[book]: https://seismicsystems.github.io/seismic-reth/
[tg-url]: https://t.me/+xpzfNO4pmRoyM2Ux
