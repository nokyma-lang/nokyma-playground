//! Phase 55 (`v2.6`, `#31`):
//! - `/api/lang/wasm-host` compiles `--target wasm --wasm-host` plugins to real WASM bytes
//!   importing `env.nk_host_log` and `env.nk_host_call`.
//! - `PlaygroundConfig::default()` honors Cloud Run's `PORT` env var and Cloud Run deploy
//!   assets are present and scale-to-zero.

use nokyma_playground::{PlaygroundConfig, sandbox};
use std::path::PathBuf;
use std::time::Duration;

fn resolve_nokymac() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("NOKYMAC_BIN") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let sibling = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../nokyma/target/debug/nokymac");
    if sibling.exists() {
        return Some(sibling);
    }
    if std::process::Command::new("nokymac")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Some(PathBuf::from("nokymac"));
    }
    None
}

#[test]
fn p55_31_wasm_host_action_compiles_plugin_with_host_imports() {
    let Some(bin) = resolve_nokymac() else {
        eprintln!("Skipping phase55 live nokymac test (nokymac binary not present yet)");
        return;
    };
    let src = include_str!("../snippets/27_wasm_host_plugin_sandbox.nk");
    let out = sandbox::handle_lang_action(
        &bin,
        "wasm-host",
        src,
        "en",
        100_000,
        None,
        Duration::from_secs(10),
    );
    assert_eq!(out.status, 200, "unexpected status: {}", out.body_json);
    assert!(
        out.body_json.contains("\"ok\":true") && out.body_json.contains("\"host_bridge\":true"),
        "expected ok + host_bridge:true, got: {}",
        out.body_json
    );
    assert!(
        out.body_json.contains("\"wasm_base64\":\"AGFzbQE"),
        "expected real WASM binary header (\\0asm\\1), got: {}",
        out.body_json
    );
}

#[test]
fn p55_31_cloud_run_assets_and_snippet_registered() {
    let meta = nokyma_playground::assets::snippets_json();
    assert!(
        meta.contains("27_wasm_host_plugin_sandbox"),
        "snippet 27_wasm_host_plugin_sandbox must be embedded in assets"
    );
    let deploy_script = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deploy/deploy-cloudrun.sh"),
    )
    .expect("deploy/deploy-cloudrun.sh must exist");
    assert!(
        deploy_script.contains("--min-instances 0") && deploy_script.contains("gcloud run deploy"),
        "Cloud Run deploy script must enforce scale-to-zero"
    );
    let _cfg = PlaygroundConfig::default();
}
