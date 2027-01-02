//! Exercise the startup entry point as compiled for callers outside the node crate.

use reth_node_core::args::{PurposeKeysArgs, PurposeKeysSource};
use reth_seismic_node::keys_source::fetch_purpose_keys;

#[tokio::test]
async fn missing_custodian_returns_an_error() -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut args = PurposeKeysArgs::default();
    args.custodian.socket = dir.path().join("missing.sock");
    args.custodian.retries = 0;
    assert!(fetch_purpose_keys(&args).await.is_err());
    Ok(())
}

#[tokio::test]
async fn built_in_keys_require_a_development_build() {
    let args = PurposeKeysArgs { source: PurposeKeysSource::BuiltIn, ..Default::default() };
    assert_eq!(fetch_purpose_keys(&args).await.is_ok(), cfg!(feature = "dev-keys"));
}
