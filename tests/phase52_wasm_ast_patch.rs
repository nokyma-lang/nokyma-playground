//! Phase 52 (`v2.4.0`, `#29`):
//! Verifies `/api/lang/wasm`, `/api/lang/ast`, `/api/lang/patch`, and `/api/lang/verify`
//! end-to-end against `nokymac` (when available on PATH or via `NOKYMAC_BIN`).

use nokyma_playground::sandbox;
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
fn phase52_wasm_ast_patch_and_verify_endpoints() {
    let Some(nokymac) = resolve_nokymac() else {
        // CI runs `cargo test` before downloading `nokymac` in the next step; skip cleanly when absent.
        eprintln!("Skipping phase52 live nokymac test (nokymac binary not present yet)");
        return;
    };

    let src = r#"type Shape = Circle(Float) | Rect(Int, Int)

fn area_score(kind: Int) -> Int {
    let s = if kind == 1 {
        Shape::Circle(3.5)
    } else {
        Shape::Rect(6, 7)
    }
    return match s {
        Shape::Circle(r) => to_int(r * r * 3.14159),
        Shape::Rect(w, h) => w * h
    }
}

fn main() -> Int {
    return area_score(1) + area_score(2)
}
"#;

    // 1. /api/lang/wasm returns valid base64-encoded WebAssembly binary (starts with AGFzbQ == \0asm)
    let wasm_out = sandbox::handle_lang_action_with_ops(
        &nokymac,
        "wasm",
        src,
        "en",
        1_000_000,
        None,
        None,
        Duration::from_secs(10),
    );
    assert_eq!(wasm_out.status, 200, "wasm status: {}", wasm_out.body_json);
    assert!(
        wasm_out.body_json.contains("\"ok\":true")
            && wasm_out.body_json.contains("\"wasm_base64\":\"AGFzbQ"),
        "expected valid \\0asm base64 payload, got: {}",
        wasm_out.body_json
    );

    // 2. /api/lang/ast returns nokyma.ast.v2
    let ast_out = sandbox::handle_lang_action_with_ops(
        &nokymac,
        "ast",
        src,
        "en",
        1_000_000,
        None,
        None,
        Duration::from_secs(10),
    );
    assert_eq!(ast_out.status, 200);
    assert!(
        (ast_out.body_json.contains("nokyma.ast.v3")
            || ast_out.body_json.contains("nokyma.ast.v2"))
            && ast_out.body_json.contains("area_score"),
        "expected nokyma.ast.v3/v2 JSON, got: {}",
        ast_out.body_json
    );

    // 3. /api/lang/patch applies rename_symbol atomically and returns patched_source
    let ops = r#"[{"op":"rename_symbol","from":"area_score","to":"compute_score"}]"#;
    let patch_out = sandbox::handle_lang_action_with_ops(
        &nokymac,
        "patch",
        src,
        "en",
        1_000_000,
        None,
        Some(ops),
        Duration::from_secs(10),
    );
    assert_eq!(patch_out.status, 200);
    assert!(
        patch_out.body_json.contains("\"ok\":true")
            && patch_out.body_json.contains("compute_score"),
        "expected patched_source with compute_score, got: {}",
        patch_out.body_json
    );

    // 4. /api/lang/verify succeeds in one turn
    let verify_out = sandbox::handle_lang_action_with_ops(
        &nokymac,
        "verify",
        src,
        "en",
        1_000_000,
        None,
        None,
        Duration::from_secs(10),
    );
    assert_eq!(verify_out.status, 200);
    assert!(
        verify_out.body_json.contains("\"ok\":true"),
        "expected verify ok:true, got: {}",
        verify_out.body_json
    );
}
