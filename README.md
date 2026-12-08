<p align="right"><strong>English</strong> | <a href="README.es.md">Español</a></p>

<p align="center"><img src="assets/logo.jpeg" alt="Nokyma — The LLM-Native Language" width="180" /></p>

# Nokyma Web Playground (`nokyma-playground` — Technical Preview)

> [!WARNING]
> **Status: Technical Preview (Pre-Audit).** Public instances should run inside an isolated container/VM with read-only rootfs, CPU/memory cgroups, and no access to internal networks. Native ELF execution (`POST /api/lang/native`) is **disabled by default** (`HTTP 403`) unless explicitly opted-in via `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1`.

Standalone HTTP/1.1 server and embedded 8-language interactive web UI for [**Nokyma (`nokyma-lang/nokyma`)**](https://github.com/nokyma-lang/nokyma).

## Features & Security Controls

- **Embedded 8-Language UI**: `en`, `es`, `fr`, `de`, `pt`, `it`, `ja`, `zh` (`PetShop Live`, `Scenario Runner`, `Language Lab`, `i18n Studio`).
- **Fail-Closed Subprocess Sandbox (`/api/lang/*`)**:
  - 5s wall-clock timeout killing the entire child process group (`-pgid` `SIGKILL`).
  - Streaming bounded stdout/stderr readers (256 KiB cap, immune to 64 KiB pipe deadlocks).
  - Isolated `0700` temporary working directories, cleared environment, 64 KiB source limit.
  - **Fail-closed capability audit**: `nokymac inspect --json` must succeed with valid `capabilities_required` and `capabilities_minted` arrays containing at most `ClockCap` (`HTTP 403 capability_denied` otherwise).
  - Native AOT execution (`/api/lang/native`) is disabled by default unless `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1` is set.
- **Read-Only PetShop Proxy (`/api/petshop/*`)**:
  - Strictly allowlists `GET /health`, `GET /pets`, `GET /pets/<id>`, and `GET /pets/<id>/quote`.
  - Server-side admin token injection (`__server__`) has been removed (`HTTP 403`).
- **Hardened HTTP Server**: bounded header lines (8 KiB), max 64 headers, 10s total request deadline, chunked encoding rejection (`HTTP 501`), and `Content-Security-Policy` / `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY` headers.

## Quick Start

```bash
# Run locally (requires `nokymac` on PATH or NOKYMAC_BIN)
NOKYMAC_BIN=/path/to/nokymac PLAYGROUND_BIND=127.0.0.1:8090 PETSHOP_URL=http://127.0.0.1:8080 cargo run --release

# Or build standalone non-root Docker image (fetches pinned nokymac v1.0.1 with SHA-256 verification)
docker build -t nokyma-playground .
docker run -p 8090:8090 nokyma-playground
```

## Related Repositories

- [**`nokyma-lang/nokyma`**](https://github.com/nokyma-lang/nokyma) — Core compiler (`nokymac`), 12 workspace crates, MCP server, and GitHub Releases.
- [**`nokyma-lang/nokyma-examples`**](https://github.com/nokyma-lang/nokyma-examples) — Full PetShop CQRS + PostgreSQL 16 + MongoDB 7 showcase.

## License

Dual-licensed under **MIT OR Apache-2.0**.
