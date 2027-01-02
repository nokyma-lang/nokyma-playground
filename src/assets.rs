//! Embedded web UI assets and verified `.nk` playground snippets (with optional `--web` disk override).

use crate::json;
use std::fs;
use std::path::Path;

/// One embedded Nokyma example snippet.
#[derive(Debug, Clone, Copy)]
pub struct SnippetDef {
    pub id: &'static str,
    pub raw: &'static str,
}

pub const SNIPPETS: &[SnippetDef] = &[
    SnippetDef {
        id: "01_hello_pipeline",
        raw: include_str!("../snippets/01_hello_pipeline.nk"),
    },
    SnippetDef {
        id: "02_refinements_contracts",
        raw: include_str!("../snippets/02_refinements_contracts.nk"),
    },
    SnippetDef {
        id: "03_contract_violation",
        raw: include_str!("../snippets/03_contract_violation.nk"),
    },
    SnippetDef {
        id: "04_unique_use_after_move",
        raw: include_str!("../snippets/04_unique_use_after_move.nk"),
    },
    SnippetDef {
        id: "05_non_exhaustive_match",
        raw: include_str!("../snippets/05_non_exhaustive_match.nk"),
    },
    SnippetDef {
        id: "06_adts_match",
        raw: include_str!("../snippets/06_adts_match.nk"),
    },
    SnippetDef {
        id: "07_while_lists",
        raw: include_str!("../snippets/07_while_lists.nk"),
    },
    SnippetDef {
        id: "08_interfaces",
        raw: include_str!("../snippets/08_interfaces.nk"),
    },
    SnippetDef {
        id: "09_fib_collatz_bench",
        raw: include_str!("../snippets/09_fib_collatz_bench.nk"),
    },
    SnippetDef {
        id: "10_matrix_compute",
        raw: include_str!("../snippets/10_matrix_compute.nk"),
    },
    SnippetDef {
        id: "11_capability_denied",
        raw: include_str!("../snippets/11_capability_denied.nk"),
    },
    SnippetDef {
        id: "12_i18n_money_dates",
        raw: include_str!("../snippets/12_i18n_money_dates.nk"),
    },
    SnippetDef {
        id: "13_result_try_propagation",
        raw: include_str!("../snippets/13_result_try_propagation.nk"),
    },
    SnippetDef {
        id: "14_maps_and_closures",
        raw: include_str!("../snippets/14_maps_and_closures.nk"),
    },
    SnippetDef {
        id: "15_concurrency_channels",
        raw: include_str!("../snippets/15_concurrency_channels.nk"),
    },
    SnippetDef {
        id: "16_a2a_macaroons_security",
        raw: include_str!("../snippets/16_a2a_macaroons_security.nk"),
    },
    SnippetDef {
        id: "17_contracts_mcp_json_decode",
        raw: include_str!("../snippets/17_contracts_mcp_json_decode.nk"),
    },
    SnippetDef {
        id: "18_string_interpolation_and_diagnostics",
        raw: include_str!("../snippets/18_string_interpolation_and_diagnostics.nk"),
    },
    SnippetDef {
        id: "19_for_loops_newtypes_ufcs",
        raw: include_str!("../snippets/19_for_loops_newtypes_ufcs.nk"),
    },
    SnippetDef {
        id: "20_aot_closures_and_pipelines",
        raw: include_str!("../snippets/20_aot_closures_and_pipelines.nk"),
    },
    SnippetDef {
        id: "21_a2a_http_and_discovery",
        raw: include_str!("../snippets/21_a2a_http_and_discovery.nk"),
    },
    SnippetDef {
        id: "22_scaffolding_and_contracts",
        raw: include_str!("../snippets/22_scaffolding_and_contracts.nk"),
    },
    SnippetDef {
        id: "23_wasm_linear_memory",
        raw: include_str!("../snippets/23_wasm_linear_memory.nk"),
    },
    SnippetDef {
        id: "24_ast_and_structural_patch",
        raw: include_str!("../snippets/24_ast_and_structural_patch.nk"),
    },
    SnippetDef {
        id: "25_verify_and_ergonomics",
        raw: include_str!("../snippets/25_verify_and_ergonomics.nk"),
    },
    SnippetDef {
        id: "26_wasm_float_adt_plugins",
        raw: include_str!("../snippets/26_wasm_float_adt_plugins.nk"),
    },
    SnippetDef {
        id: "27_wasm_host_plugin_sandbox",
        raw: include_str!("../snippets/27_wasm_host_plugin_sandbox.nk"),
    },
    SnippetDef {
        id: "28_track1_zero_null_result_option",
        raw: include_str!("../snippets/28_track1_zero_null_result_option.nk"),
    },
    SnippetDef {
        id: "29_track2_refinements_with_update",
        raw: include_str!("../snippets/29_track2_refinements_with_update.nk"),
    },
    SnippetDef {
        id: "30_track3_capabilities_perms_audit",
        raw: include_str!("../snippets/30_track3_capabilities_perms_audit.nk"),
    },
    SnippetDef {
        id: "31_track4_typed_mcp_tool_server",
        raw: include_str!("../snippets/31_track4_typed_mcp_tool_server.nk"),
    },
    SnippetDef {
        id: "32_json_integers",
        raw: include_str!("../snippets/32_json_integers.nk"),
    },
];

/// Serializes all embedded snippets as a JSON array for `GET /api/meta`.
pub fn snippets_json() -> String {
    let mut items = Vec::with_capacity(SNIPPETS.len());
    for sn in SNIPPETS {
        let mut title = sn.id.to_string();
        let mut desc = String::new();
        for line in sn.raw.lines().take(4) {
            if let Some(t) = line.strip_prefix("// title:") {
                title = t.trim().to_string();
            } else if let Some(d) = line.strip_prefix("// description:") {
                desc = d.trim().to_string();
            }
        }
        items.push(format!(
            "{{\"id\":{},\"title\":{},\"description\":{},\"source\":{}}}",
            json::escape_str(sn.id),
            json::escape_str(&title),
            json::escape_str(&desc),
            json::escape_str(sn.raw)
        ));
    }
    format!("[{}]", items.join(","))
}

/// Resolves a static asset path (protecting against `..` path traversal).
pub fn load_static_asset(
    req_path: &str,
    web_override: Option<&Path>,
) -> Option<(&'static str, Vec<u8>)> {
    let rel = match req_path {
        "/" | "/index.html" => "index.html",
        "/docs" | "/docs/" | "/docs/index.html" => "docs.html",
        p => p.trim_start_matches('/'),
    };
    if rel.is_empty() || rel.contains("..") || rel.contains('\\') || rel.contains('/') {
        return None;
    }
    let content_type = if rel.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if rel.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if rel.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if rel.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if rel.ends_with(".jpeg") || rel.ends_with(".jpg") {
        "image/jpeg"
    } else {
        "text/plain; charset=utf-8"
    };

    if let Some(dir) = web_override {
        let target = dir.join(rel);
        if let Ok(bytes) = fs::read(target) {
            return Some((content_type, bytes));
        }
    }

    let embedded: Option<&[u8]> = match rel {
        "index.html" => Some(include_bytes!("../web/index.html")),
        "docs.html" => Some(include_bytes!("../web/docs.html")),
        "app.css" => Some(include_bytes!("../web/app.css")),
        "i18n.js" => Some(include_bytes!("../web/i18n.js")),
        "app.js" => Some(include_bytes!("../web/app.js")),
        "logo.jpeg" => Some(include_bytes!("../web/logo.jpeg")),
        _ => None,
    };
    embedded.map(|b| (content_type, b.to_vec()))
}
