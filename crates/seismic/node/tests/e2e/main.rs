#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../common/mod.rs"]
mod common;

mod balance;
mod fuzz;
mod hardfork_config;
mod integration;
mod key_rotation;
mod ops;
mod p2p;
mod pending_block;
mod pq_rpc;
//mod rpc_compat; // todo: disabling for now we need a more sustainable way to generate state
// roots. Currently broken from stable coin gas update not burning gas
mod signed_read_import;
mod signed_request_gas;
mod testsuite;
mod timestamp_millis;
mod txtype;
mod wrong_chain_import;

const fn main() {}
