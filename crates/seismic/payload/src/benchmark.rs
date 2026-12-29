//! Benchmark payload generation.
//!
//! When `BENCHMARK_MODE` is set, the payload builder ignores the transaction pool and fills
//! every block with freshly generated transactions that call `consumeGas(uint256)` on the
//! `GasConsumer` contract at [`GAS_CONSUMER_ADDRESS`]. The senders are derived from fixed
//! seeds and are funded in the dev genesis, so the blocks can be replayed on any node started
//! from that genesis.
//!
//! This is not a production code path.

use alloy_consensus::{transaction::Recovered, TxEip1559};
use alloy_primitives::{address, aliases::U96, keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use rand::{rngs::StdRng, Rng, SeedableRng};
use reth_primitives_traits::SignerRecoverable;
use reth_seismic_primitives::SeismicTransactionSigned;
use reth_transaction_pool::{
    error::InvalidPoolTransactionError, identifier::TransactionId, BestTransactions,
    PoolTransaction, TransactionOrigin, ValidPoolTransaction,
};
use seismic_alloy_consensus::{
    address_from_public_key, GasPayment, InputDecryptionElements, SeismicSignature,
    SeismicTypedTransaction, TxSeismic, TxSeismicElements,
};
use seismic_crypto::pq::{
    Kem, SignatureScheme, TxIoKeypair, TxKem, TxSignatureScheme, TxSigningKey,
};
use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, OnceLock},
    time::Instant,
};

/// Enables benchmark payload generation when set to any value.
pub const ENV_MODE: &str = "BENCHMARK_MODE";
/// Mean of the per-transaction `consumeGas` target.
pub const ENV_TARGET_GAS: &str = "BENCHMARK_TARGET_GAS";
/// Standard deviation of the per-transaction `consumeGas` target.
pub const ENV_STD_DEV: &str = "BENCHMARK_STD_DEV";
/// Number of transactions generated for each block.
pub const ENV_TXN_COUNT: &str = "BENCHMARK_TXN_COUNT";
/// Transaction kind to generate, see [`TxKind`](BenchmarkTxKind).
pub const ENV_TX_KIND: &str = "BENCHMARK_TX_KIND";

/// Number of benchmark senders funded in the dev genesis for each signature scheme.
pub const BENCHMARK_ACCOUNTS: usize = 1000;

/// Address of the `GasConsumer` contract in the dev genesis.
pub const GAS_CONSUMER_ADDRESS: Address = address!("0x0000000000000000000000000000000000000069");

/// Gas added to the `consumeGas` target to cover base intrinsic gas, calldata and the
/// contract's own overhead. Signature gas is added on top of this.
const GAS_HEADROOM: u64 = 30_000;
/// Further headroom for a shielded transaction, whose input carries a 16-byte AEAD tag.
const SHIELDED_GAS_HEADROOM: u64 = 1_000;
/// Blocks a generated shielded transaction stays valid for.
const SHIELDED_EXPIRY_BLOCKS: u64 = 100;

const MAX_FEE_PER_GAS: u128 = 50_000_000_000;
const MAX_PRIORITY_FEE_PER_GAS: u128 = 2_000_000_000;

/// Errors raised while generating benchmark transactions.
#[derive(Debug, thiserror::Error)]
pub enum BenchmarkError {
    /// An environment variable holds a value that cannot be used.
    #[error("invalid {name}: {value:?}")]
    InvalidEnv {
        /// The variable.
        name: &'static str,
        /// Its value.
        value: String,
    },
    /// A sender's nonce could not be read from the parent state.
    #[error("failed to read benchmark sender nonce: {0}")]
    Nonce(String),
    /// A transaction could not be built, encrypted or signed.
    #[error("failed to build benchmark transaction: {0}")]
    Build(String),
}

/// Signature scheme and transaction type of the generated transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BenchmarkTxKind {
    /// ML-DSA-65 signed EIP-1559 transaction (`pq-eip1559`).
    #[default]
    PqEip1559,
    /// ECDSA signed EIP-1559 transaction (`ecdsa-eip1559`). The pre-quantum baseline.
    EcdsaEip1559,
    /// ML-DSA-65 signed shielded `0x4A` transaction with ML-KEM encrypted calldata
    /// (`pq-seismic`).
    PqSeismic,
    /// ECDSA signed shielded `0x4A` transaction with ML-KEM encrypted calldata
    /// (`ecdsa-seismic`).
    EcdsaSeismic,
}

impl BenchmarkTxKind {
    /// Whether transactions are signed with ML-DSA-65.
    pub const fn is_pq(self) -> bool {
        matches!(self, Self::PqEip1559 | Self::PqSeismic)
    }

    /// Whether transactions are shielded `0x4A` transactions.
    pub const fn is_shielded(self) -> bool {
        matches!(self, Self::PqSeismic | Self::EcdsaSeismic)
    }
}

impl FromStr for BenchmarkTxKind {
    type Err = BenchmarkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pq-eip1559" => Ok(Self::PqEip1559),
            "ecdsa-eip1559" => Ok(Self::EcdsaEip1559),
            "pq-seismic" => Ok(Self::PqSeismic),
            "ecdsa-seismic" => Ok(Self::EcdsaSeismic),
            other => Err(BenchmarkError::InvalidEnv { name: ENV_TX_KIND, value: other.to_owned() }),
        }
    }
}

/// Benchmark parameters, read from the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchmarkConfig {
    /// Mean of the per-transaction `consumeGas` target.
    pub target_gas: u64,
    /// Standard deviation of the per-transaction `consumeGas` target.
    pub std_dev: u64,
    /// Number of transactions generated for each block.
    pub txn_count: usize,
    /// Kind of transaction generated.
    pub tx_kind: BenchmarkTxKind,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self { target_gas: 140_975, std_dev: 49_436, txn_count: 300, tx_kind: Default::default() }
    }
}

impl BenchmarkConfig {
    /// Reads the configuration from the environment. Returns `None` when benchmark mode is
    /// off.
    pub fn from_env() -> Result<Option<Self>, BenchmarkError> {
        if std::env::var_os(ENV_MODE).is_none() {
            return Ok(None)
        }
        let defaults = Self::default();
        Ok(Some(Self {
            target_gas: env_or(ENV_TARGET_GAS, defaults.target_gas)?,
            std_dev: env_or(ENV_STD_DEV, defaults.std_dev)?,
            txn_count: env_or(ENV_TXN_COUNT, defaults.txn_count)?,
            tx_kind: env_or(ENV_TX_KIND, defaults.tx_kind)?,
        }))
    }
}

/// Whether benchmark mode is enabled in the environment.
pub fn benchmark_mode_enabled() -> bool {
    std::env::var_os(ENV_MODE).is_some()
}

fn env_or<T: FromStr>(name: &'static str, default: T) -> Result<T, BenchmarkError> {
    match std::env::var(name) {
        Ok(value) => value.parse().map_err(|_| BenchmarkError::InvalidEnv { name, value }),
        Err(_) => Ok(default),
    }
}

/// Seed of benchmark sender `index`. The ML-DSA-65 sender uses it as its key-generation seed
/// and the ECDSA sender as its secp256k1 secret key.
pub fn account_seed(index: usize) -> B256 {
    let mut preimage = b"seismic-benchmark-account".to_vec();
    preimage.extend_from_slice(&(index as u64).to_be_bytes());
    keccak256(preimage)
}

/// An ML-DSA-65 benchmark sender.
struct PqAccount {
    key: TxSigningKey,
    address: Address,
}

/// An ECDSA benchmark sender.
struct EcdsaAccount {
    key: PrivateKeySigner,
    address: Address,
}

fn pq_accounts() -> &'static [PqAccount] {
    static ACCOUNTS: OnceLock<Vec<PqAccount>> = OnceLock::new();
    ACCOUNTS.get_or_init(|| {
        (0..BENCHMARK_ACCOUNTS)
            .map(|index| {
                let key = TxSignatureScheme::signing_key_from_seed(&account_seed(index).0);
                let address = address_from_public_key(&TxSignatureScheme::public_key(&key));
                PqAccount { key, address }
            })
            .collect()
    })
}

fn ecdsa_accounts() -> Result<&'static [EcdsaAccount], BenchmarkError> {
    static ACCOUNTS: OnceLock<Vec<EcdsaAccount>> = OnceLock::new();
    if let Some(accounts) = ACCOUNTS.get() {
        return Ok(accounts)
    }
    let accounts = (0..BENCHMARK_ACCOUNTS)
        .map(|index| {
            let key = PrivateKeySigner::from_bytes(&account_seed(index))
                .map_err(|err| BenchmarkError::Build(err.to_string()))?;
            let address = key.address();
            Ok(EcdsaAccount { key, address })
        })
        .collect::<Result<Vec<_>, BenchmarkError>>()?;
    Ok(ACCOUNTS.get_or_init(|| accounts))
}

/// Addresses of the ML-DSA-65 benchmark senders, in index order.
pub fn pq_account_addresses() -> Vec<Address> {
    pq_accounts().iter().map(|account| account.address).collect()
}

/// Addresses of the ECDSA benchmark senders, in index order.
pub fn ecdsa_account_addresses() -> Result<Vec<Address>, BenchmarkError> {
    Ok(ecdsa_accounts()?.iter().map(|account| account.address).collect())
}

/// A sender picked for one transaction.
enum Sender {
    Pq(&'static PqAccount),
    Ecdsa(&'static EcdsaAccount),
}

impl Sender {
    fn pick(kind: BenchmarkTxKind, index: usize) -> Result<Self, BenchmarkError> {
        let missing = || BenchmarkError::Build(format!("no benchmark sender {index}"));
        if kind.is_pq() {
            pq_accounts().get(index).map(Self::Pq).ok_or_else(missing)
        } else {
            ecdsa_accounts()?.get(index).map(Self::Ecdsa).ok_or_else(missing)
        }
    }

    const fn address(&self) -> Address {
        match self {
            Self::Pq(account) => account.address,
            Self::Ecdsa(account) => account.address,
        }
    }

    fn sign(&self, hash: &B256) -> Result<SeismicSignature, BenchmarkError> {
        match self {
            Self::Pq(account) => Ok(SeismicSignature::ml_dsa65_sign(&account.key, hash)),
            Self::Ecdsa(account) => account
                .key
                .sign_hash_sync(hash)
                .map(SeismicSignature::Ecdsa)
                .map_err(|err| BenchmarkError::Build(err.to_string())),
        }
    }

    /// Per-transaction signature gas of this sender's scheme.
    const fn signature_gas(&self) -> u64 {
        match self {
            Self::Pq(_) => seismic_alloy_consensus::ML_DSA_65_SIGNATURE_GAS,
            Self::Ecdsa(_) => 0,
        }
    }
}

/// The block being built on.
#[derive(Debug, Clone, Copy)]
pub struct ParentBlock {
    /// Chain id of the network.
    pub chain_id: u64,
    /// Number of the parent block.
    pub number: u64,
    /// Hash of the parent block.
    pub hash: B256,
}

/// Samples `count` gas targets from a normal distribution with the given mean and standard
/// deviation, rounded and clamped at zero. The same `seed` gives the same targets, so runs
/// with different transaction kinds do the same execution work in each block.
pub fn gas_targets(mean: u64, std_dev: u64, count: usize, seed: u64) -> Vec<u64> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..count)
        .map(|_| {
            // Box-Muller transform. `u1` is kept away from zero so the logarithm is finite.
            let u1: f64 = rng.random_range(f64::EPSILON..1.0);
            let u2: f64 = rng.random_range(0.0..1.0);
            let standard = (-2.0 * u1.ln()).sqrt() * (2.0 * core::f64::consts::PI * u2).cos();
            let sample = (mean as f64 + standard * std_dev as f64).round();
            // `as` saturates: a negative sample becomes zero.
            sample as u64
        })
        .collect()
}

/// `consumeGas(uint256)` calldata.
fn consume_gas_calldata(target_gas: u64) -> Bytes {
    let selector = keccak256(b"consumeGas(uint256)");
    let mut calldata = Vec::with_capacity(36);
    calldata.extend(selector.iter().take(4));
    calldata.extend_from_slice(&U256::from(target_gas).to_be_bytes::<32>());
    calldata.into()
}

/// Builds the transactions of the block after `parent`.
///
/// Senders rotate through the funded benchmark accounts, starting at an offset derived from
/// the parent block number. Each sender's nonce is read from the parent state through
/// `nonce_of`, so rebuilding the same payload, or building after a transaction was left out,
/// never leaves a nonce gap.
pub fn benchmark_transactions<E: core::fmt::Display>(
    config: &BenchmarkConfig,
    parent: ParentBlock,
    mut nonce_of: impl FnMut(Address) -> Result<u64, E>,
) -> Result<Vec<Recovered<SeismicTransactionSigned>>, BenchmarkError> {
    let targets = gas_targets(config.target_gas, config.std_dev, config.txn_count, parent.number);
    let first = (parent.number as usize).wrapping_mul(config.txn_count) % BENCHMARK_ACCOUNTS;
    // Next nonce of every sender used so far in this block.
    let mut nonces: HashMap<Address, u64> = HashMap::new();
    let network_key = config.tx_kind.is_shielded().then(TxIoKeypair::well_known);
    let mut rng = rand::rng();

    let mut transactions = Vec::with_capacity(targets.len());
    for (offset, target_gas) in targets.into_iter().enumerate() {
        let sender = Sender::pick(config.tx_kind, (first + offset) % BENCHMARK_ACCOUNTS)?;
        let address = sender.address();
        let nonce = match nonces.get(&address) {
            Some(nonce) => *nonce,
            None => nonce_of(address).map_err(|err| BenchmarkError::Nonce(err.to_string()))?,
        };
        nonces.insert(address, nonce + 1);

        let calldata = consume_gas_calldata(target_gas);
        let gas_limit =
            target_gas.saturating_add(GAS_HEADROOM).saturating_add(sender.signature_gas());

        let transaction = match &network_key {
            None => SeismicTypedTransaction::Eip1559(TxEip1559 {
                chain_id: parent.chain_id,
                nonce,
                gas_limit,
                max_fee_per_gas: MAX_FEE_PER_GAS,
                max_priority_fee_per_gas: MAX_PRIORITY_FEE_PER_GAS,
                to: TxKind::Call(GAS_CONSUMER_ADDRESS),
                value: U256::ZERO,
                access_list: Default::default(),
                input: calldata,
            }),
            Some(network_key) => {
                // A fresh encapsulation and nonce for every transaction, as a wallet produces.
                let (encapsulated_key, shared_secret) =
                    TxKem::encapsulate(network_key.public_key())
                        .map_err(|err| BenchmarkError::Build(err.to_string()))?;
                let mut tx = TxSeismic {
                    chain_id: parent.chain_id,
                    nonce,
                    gas_price: MAX_FEE_PER_GAS,
                    gas_limit: gas_limit.saturating_add(SHIELDED_GAS_HEADROOM),
                    gas_payment: GasPayment::Auto,
                    to: TxKind::Call(GAS_CONSUMER_ADDRESS),
                    value: U256::ZERO,
                    input: Bytes::new(),
                    seismic_elements: TxSeismicElements {
                        encapsulated_key: encapsulated_key.into(),
                        encryption_nonce: U96::from(rng.random::<u64>()),
                        message_version: 0,
                        recent_block_hash: parent.hash,
                        expires_at_block: parent.number.saturating_add(SHIELDED_EXPIRY_BLOCKS),
                        signed_read: false,
                    },
                    authorization_list: Vec::new(),
                };
                let metadata =
                    tx.metadata(address).map_err(|err| BenchmarkError::Build(err.to_string()))?;
                tx.input = metadata
                    .client_encrypt(&calldata, &shared_secret)
                    .map_err(|err| BenchmarkError::Build(err.to_string()))?;
                SeismicTypedTransaction::Seismic(tx)
            }
        };

        let signature = sender.sign(&transaction.signature_hash())?;
        // Recovering verifies the signature, so a transaction the node would reject at
        // ingress never reaches the block.
        let recovered = SeismicTransactionSigned::new_unhashed(transaction, signature)
            .try_into_recovered()
            .map_err(|_| BenchmarkError::Build("generated signature does not verify".into()))?;
        if recovered.signer() != address {
            return Err(BenchmarkError::Build(format!(
                "generated transaction recovers to {}, expected {address}",
                recovered.signer()
            )))
        }
        transactions.push(recovered);
    }
    Ok(transactions)
}

/// Serves pre-built benchmark transactions to the payload builder in place of the pool.
#[derive(Debug)]
pub struct BenchmarkTransactions<T: PoolTransaction> {
    transactions: std::vec::IntoIter<Arc<ValidPoolTransaction<T>>>,
}

impl<T> BenchmarkTransactions<T>
where
    T: PoolTransaction<Consensus = SeismicTransactionSigned>,
{
    /// Wraps `transactions` as pool transactions, keeping their order.
    pub fn new(
        transactions: Vec<Recovered<SeismicTransactionSigned>>,
    ) -> Result<Self, BenchmarkError> {
        let transactions = transactions
            .into_iter()
            .map(|tx| {
                let nonce = alloy_consensus::Transaction::nonce(tx.inner());
                let transaction = T::try_from_consensus(tx)
                    .map_err(|err| BenchmarkError::Build(err.to_string()))?;
                Ok(Arc::new(ValidPoolTransaction {
                    transaction,
                    // The builder never looks transactions up by id.
                    transaction_id: TransactionId::new(0.into(), nonce),
                    propagate: false,
                    timestamp: Instant::now(),
                    origin: TransactionOrigin::Local,
                    authority_ids: None,
                }))
            })
            .collect::<Result<Vec<_>, BenchmarkError>>()?;
        Ok(Self { transactions: transactions.into_iter() })
    }
}

impl<T: PoolTransaction> Iterator for BenchmarkTransactions<T> {
    type Item = Arc<ValidPoolTransaction<T>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.transactions.next()
    }
}

impl<T: PoolTransaction> BestTransactions for BenchmarkTransactions<T> {
    fn mark_invalid(&mut self, tx: &Self::Item, error: InvalidPoolTransactionError) {
        // Every generated transaction is expected to execute. One that does not leaves the
        // block short, which the block driver treats as a failed run.
        tracing::warn!(
            target: "payload_builder",
            tx_hash = %tx.hash(),
            %error,
            "benchmark transaction left out of the block"
        );
    }

    fn no_updates(&mut self) {}

    fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
}

#[cfg(test)]
mod tests;
