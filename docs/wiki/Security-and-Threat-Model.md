# Security & Threat Model

The authoritative threat model lives in [`THREAT_MODEL.md`](https://github.com/nokyma-lang/nokyma-playground/blob/main/THREAT_MODEL.md).

## Key Isolation Layers
1. **Fail-Closed OS Kernel Sandbox (Linux `x86_64` / `aarch64` required)**:
   - Unprivileged namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID`) + minimal read-only `pivot_root` and/or Landlock LSM.
   - `seccomp-bpf` blocking `execve` unconditionally and restricting `execveat` to the pre-opened launcher FD.
   - `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, 5s wall-clock `-pgid` `SIGKILL`, cleared environment, and 256 KiB output cap.
2. **Native AOT Disabled by Default**: `POST /api/lang/native` returns `HTTP 403` unless `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1` is explicitly enabled.
3. **Hardened HTTP/1.1 Server**: 10s request deadline (anti-Slowloris), strict `Transfer-Encoding` parsing, LRU+TTL `IpRateLimiter`, and strict CSP/security headers.
4. **Automated Red-Team Suite**: `cargo test` runs `tests/redteam_phase23.rs` covering egress, `execve`/fork-bomb, host-secret read, Slowloris, and TE smuggling.
