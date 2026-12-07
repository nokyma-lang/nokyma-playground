<p align="right"><strong>English</strong> | <a href="README.es.md">Español</a></p>

<p align="center"><img src="assets/logo.jpeg" alt="Nokyma — The LLM-Native Language" width="180" /></p>

# Nokyma Web Playground (`nokyma-playground`)

Zero-dependency HTTP/1.1 server and embedded 8-language interactive web UI for [**Nokyma (`nokyma-lang/nokyma`)**](https://github.com/nokyma-lang/nokyma).

## Features

- **Zero External Dependencies**: pure Rust `std::net` + embedded HTML/CSS/JS assets (`en`, `es`, `fr`, `de`, `pt`, `it`, `ja`, `zh`).
- **4 Interactive Tabs**:
  1. **PetShop Live**: live proxy to the CQRS PetShop API (`GET /admin/stats`, multi-currency `/quote`, CRUD, Outbox flush, `401` token demo, HTTP inspector).
  2. **Scenario Runner**: 11 automated E2E scenarios verifying Perceus rollback, Outbox projection, and localized errors.
  3. **Language Lab**: `Check`, `Run`, `Inspect`, `Disasm`, `Emit C11`, and `Native AOT vs VM` with clickable `NKxxxx` diagnostics (`nokymac explain`).
  4. **i18n Studio**: interactive ISO 4217 `Money`, CLDR locales, IANA time zones with DST, and 8-language diagnostics explorer.
- **Sandboxed Execution**: 5s wall-clock timeout, cleared environment, 64 KiB source cap, 256 KiB output cap, and pre-execution capability audit (`HTTP 403 capability_denied` if anything outside `ClockCap` is requested).

## Quick Start

```bash
# Run locally (requires `nokymac` on PATH or NOKYMAC_BIN)
NOKYMAC_BIN=/path/to/nokymac PLAYGROUND_BIND=127.0.0.1:8090 cargo run --release

# Or build standalone Docker image (automatically fetches nokymac from GitHub Releases)
docker build -t nokyma-playground .
docker run -p 8090:8090 nokyma-playground
```

## Related Repositories

- [**`nokyma-lang/nokyma`**](https://github.com/nokyma-lang/nokyma) — Core compiler (`nokymac`), 11 stdlib crates, MCP server, and GitHub Releases.
- [**`nokyma-lang/nokyma-examples`**](https://github.com/nokyma-lang/nokyma-examples) — Full PetShop CQRS + PostgreSQL + MongoDB + Playground Docker Compose showcase.

## License

Dual-licensed under **MIT OR Apache-2.0**.
