# Nokyma Playground Wiki (`v0.7.0` · Pre-1.0)

Welcome to the **`nokyma-playground`** Wiki (maintained as Docs-as-Code in [`docs/wiki/`](https://github.com/nokyma-lang/nokyma-playground/tree/main/docs/wiki) and auto-synced on every push to `main`).

> [!CAUTION]
> **Security Boundary Clarification:** Nokyma (`v0.9.0-alpha.1`) is experimental pre-1.0 and currently closing Gate 1 P0 defects ([`nokyma#253`](https://github.com/nokyma-lang/nokyma/issues/253), [`nokyma#254`](https://github.com/nokyma-lang/nokyma/issues/254)). This Playground isolates untrusted code execution using **Linux OS kernel mechanisms (`seccomp-bpf` + unprivileged namespaces + Landlock)**—never relying on compiler capabilities alone. See [Security & Threat Model](Security-and-Threat-Model).

---

## Navigation

| Page | Description |
| :--- | :--- |
| [Security & Threat Model](Security-and-Threat-Model) | Linux kernel isolation (`seccomp-bpf`, namespaces, Landlock), HTTP hardening, and `tests/redteam_phase23.rs`. |
| [Deploy Local & Cloud Run](Deploy-Local-and-Cloud-Run) | Running locally on `127.0.0.1` or deploying to isolated container/Cloud Run environments. |
| [WASM Host & Snippets](WASM-Host-and-Snippets) | Client-side WASM runner, AST/Patch inspector, and snippet maintenance policy (EN + ES primary). |
| [🇪🇸 Inicio (Español)](Inicio-ES) | Resumen y enlaces en español. |
