# WASM Host, AST Inspector & Guided How-To Tracks

- **Browser-Native WASM Runner**: Executes pure Nokyma WASM modules directly in the browser via `WebAssembly.instantiate`.
- **Live AST & Patch Inspector**: Visualizes `nokymac ast --json --full` trees and dry-runs `nokymac patch` operations.
- **Localization Policy (Gate 1–2)**: Active snippet maintenance prioritizes **English (EN)** and **Spanish (ES)** while extra locales are frozen until post-Gate 2 ([`nokyma#262`](https://github.com/nokyma-lang/nokyma/issues/262)).

---

## Guided How-To Tracks (<5 Minutes)

Synced 1:1 with the [`nokyma` Wiki How-Tos](https://github.com/nokyma-lang/nokyma/wiki/How-To-Cheatsheet-from-TS-Python-Rust) so developers can learn Nokyma interactively in under 5 minutes:

| Snippet ID | Track | Companion Wiki Guide |
| :--- | :--- | :--- |
| `28_track1_zero_null_result_option` | **Track 1:** Zero-Null `Result`, `Option` & `?` | [Cheatsheet: TS / Python / Rust → Nokyma](https://github.com/nokyma-lang/nokyma/wiki/How-To-Cheatsheet-from-TS-Python-Rust) |
| `29_track2_refinements_with_update` | **Track 2:** Refinement Types (`where`) & Immutable `with` | [Cheatsheet: TS / Python / Rust → Nokyma](https://github.com/nokyma-lang/nokyma/wiki/How-To-Cheatsheet-from-TS-Python-Rust) |
| `30_track3_capabilities_perms_audit` | **Track 3:** Zero-Ambient Capabilities & Static `perms` | [CI Perms Gates & Executor SDKs](https://github.com/nokyma-lang/nokyma/wiki/How-To-CI-Perms-and-Executor-SDKs) |
| `31_track4_typed_mcp_tool_server` | **Track 4:** Typed MCP `2026-07-28` Tool Server (`/// @mcp`) | [Build an MCP Server (`2026-07-28`)](https://github.com/nokyma-lang/nokyma/wiki/How-To-Build-an-MCP-Server) |
| `32_json_integers` | JSON amounts in cents and external IDs (VM) | [Integer parity](https://github.com/nokyma-lang/nokyma/issues/289) |
