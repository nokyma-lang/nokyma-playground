# Nokyma Playground Wiki (`v0.7.0` · Pre-1.0)

Welcome to the **`nokyma-playground`** Wiki (maintained as Docs-as-Code in [`docs/wiki/`](https://github.com/nokyma-lang/nokyma-playground/tree/main/docs/wiki) and auto-synced on every push to `main`).

> [!CAUTION]
> **Security Boundary Clarification:** Nokyma (`v0.10.0-beta.4`) is experimental pre-1.0 (Phases 61–62 closed all reproduced Gate 1 P0s `#253`/`#254`/`#257`/`#258` and P1-5 `#259`; Gate 1 exit benchmark and Gate 2 external audit remain pending). This Playground isolates untrusted code execution using **Linux OS kernel mechanisms (`seccomp-bpf` + unprivileged namespaces + Landlock)**—never relying on compiler capabilities alone. See [Security & Threat Model](Security-and-Threat-Model).

---

## Navigation

| Page | Description |
| :--- | :--- |
| [Security & Threat Model](Security-and-Threat-Model) | Linux kernel isolation (`seccomp-bpf`, namespaces, Landlock), HTTP hardening, and `tests/redteam_phase23.rs`. |
| [Deploy Local & Cloud Run](Deploy-Local-and-Cloud-Run) | Running locally on `127.0.0.1` or deploying to isolated container/Cloud Run environments. |
| [WASM Host & Snippets](WASM-Host-and-Snippets) | Client-side WASM runner, AST/Patch inspector, and snippet maintenance policy (EN + ES primary). |
| [🇪🇸 Inicio (Español)](Inicio-ES) | Resumen y enlaces en español. |


## JSON integers · VM on v0.10.0-beta.4

Run [the example](https://github.com/nokyma-lang/nokyma-playground/blob/main/snippets/32_json_integers.nk) with `nokymac run snippets/32_json_integers.nk`. Expect ID `9007199254740993` as text and `1000` cents from `1e3`. Preserve external IDs as strings. The pinned native compiler reads this exponent incorrectly. Follow [core #289](https://github.com/nokyma-lang/nokyma/issues/289) for candidate status.
