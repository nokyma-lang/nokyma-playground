<p align="right"><strong>English</strong> | <a href="README.es.md">Español</a></p>

<p align="center"><img src="assets/logo.jpeg" alt="Nokyma — The LLM-Native Language" width="180" /></p>

# Nokyma Web Playground (`nokyma-playground` v0.7.0 · Experimental · Pre-1.0)

<p align="center">
  <a href="https://github.com/nokyma-lang/nokyma-playground/wiki"><strong>📖 Playground Wiki</strong></a> ·
  <a href="https://github.com/nokyma-lang/nokyma/wiki">Core Nokyma Wiki</a> ·
  <a href="https://github.com/nokyma-lang/nokyma-examples/wiki">Examples Wiki</a>
</p>

> [!CAUTION]
> **Experimental Pre-1.0 Status (`nokymac v0.10.0-alpha.2`):** Phases 61–62 closed all reproduced Gate 1 P0 defects (`#253`, `#254`, `#257`, `#258`) and P1-5 (`#259`), while Gate 1 exit (live multi-model benchmark) and Gate 2 independent external security audits remain pending. In this Playground, untrusted code isolation continues to rely on **Linux OS kernel boundaries (`seccomp-bpf` + unprivileged namespaces + Landlock)** documented in [`THREAT_MODEL.md`](THREAT_MODEL.md)—**not** on compiler capabilities alone. For public deployments, always run inside an isolated container/VM with cgroup quotas and no access to internal networks. Native ELF execution (`POST /api/lang/native`) remains **disabled by default** (`HTTP 403`) unless explicitly opted-in via `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1`.

Standalone zero-dependency HTTP/1.1 server and embedded 8-language interactive web UI for [**Nokyma (`nokyma-lang/nokyma`)**](https://github.com/nokyma-lang/nokyma).

## Features & Security Controls

- **Embedded 8-Language UI**: `en`, `es`, `fr`, `de`, `pt`, `it`, `ja`, `zh` (`PetShop Live`, `Scenario Runner`, `Language Lab`, `i18n Studio`).
- **Fail-Closed Static Capability Audit (`/api/lang/*`)**:
  - `nokymac inspect --json` must succeed with valid `capabilities_required` and `capabilities_minted` arrays containing at most `ClockCap` (`HTTP 403 capability_denied` otherwise).
  - Native AOT execution (`/api/lang/native`) is disabled by default unless `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1` is set.
- **Uniform OS Kernel Isolation for BOTH VM (`run`) and AOT (`native`)**:
  - Fail-closed on unsupported platforms (Linux `x86_64` / `aarch64` required; refuses untrusted execution with `HTTP 503 os_isolation_unavailable` elsewhere).
  - All `getrlimit`/`setrlimit` (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`) and `seccomp-bpf` errors propagate fail-closed.
  - **Closed post-startup `execve`:** trusted launcher opens the binary with `O_CLOEXEC` at reserved FD 250 (`> RLIMIT_NOFILE=64`), denies `execve` (`59` on `x86_64` / `221` on `aarch64`) unconditionally in `seccomp-bpf`, and permits `execveat` (`322` on `x86_64` / `281` on `aarch64`) only for `(fd=250, AT_EMPTY_PATH)`.
  - **Closed `openat` host-escape gap:** unprivileged Linux namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID`) with minimal read-only `pivot_root` rootfs (`/work` `noexec,nosuid,nodev`) and/or Linux Landlock LSM (fail-closed if neither succeeds), plus optional per-job cgroup v2 `pids.max`.
  - 5s wall-clock timeout killing the entire child process group (`-pgid` `SIGKILL`), streaming bounded stdout/stderr readers (256 KiB cap), isolated `0700` temp dirs, cleared environment, and 64 KiB source limit.
- **Read-Only PetShop Proxy (`/api/petshop/*`)**:
  - Strictly allowlists `GET /health`, `GET /pets`, `GET /pets/<id>`, and `GET /pets/<id>/quote`.
  - Server-side admin token injection (`__server__`) has been removed (`HTTP 403`).
- **Hardened HTTP/1.1 Server (RFC 9112)**:
  - True per-read remaining `REQUEST_DEADLINE` (10s, `HTTP 408 Request Timeout`) defeating Slowloris trickle attacks.
  - Strict `Transfer-Encoding` parsing (only single `chunked` coding; rejects unknown/duplicate TE, TE+CL smuggling, and unterminated or >16 trailers).
  - Hard-bounded LRU + TTL `IpRateLimiter` (8,192 IP cap, 120s idle TTL) preventing OOM under IP-rotation floods.
  - Bounded header lines (8 KiB), max 64 headers, and `Content-Security-Policy` / `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY` headers.
- **Adversarial Red-Team Suite**: `cargo test` runs automated negative tests (`tests/redteam_phase23.rs`) covering network egress (VM & AOT), `execve`/`execveat`/fork-bomb, host-secret read & scratch escape, Slowloris, TE/trailer smuggling, and IP floods.

## Quick Start

```bash
# Run locally (requires `nokymac` on PATH or NOKYMAC_BIN)
NOKYMAC_BIN=/path/to/nokymac PLAYGROUND_BIND=127.0.0.1:8090 PETSHOP_URL=http://127.0.0.1:8080 cargo run --release

# Or build standalone non-root multi-arch Docker image (amd64/arm64)
docker build -t nokyma-playground .
docker run -p 8090:8090 nokyma-playground
```

## Related Repositories & Wikis

- [**`nokyma-lang/nokyma`**](https://github.com/nokyma-lang/nokyma) ([Wiki](https://github.com/nokyma-lang/nokyma/wiki)) — Core compiler (`nokymac v0.10.0-alpha.2` pre-1.0), 13 workspace crates, MCP `2026-07-28` / A2A `1.0` server, WASM host policy, and Gate 1–3 Roadmap.
- [**`nokyma-lang/nokyma-examples`**](https://github.com/nokyma-lang/nokyma-examples) ([Wiki](https://github.com/nokyma-lang/nokyma-examples/wiki)) — Experimental reference prototypes (PetShop CQRS, WASM plugin sandbox, polyglot MCP/A2A).

## License

Dual-licensed under **MIT OR Apache-2.0**.
