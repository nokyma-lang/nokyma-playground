# Nokyma Playground — Threat Model & Isolation Architecture

This document defines the explicit security boundaries, adversary model, and defense-in-depth controls of `nokyma-playground` (Phase 23 / Gate B).

> **Core Principle:** Static language-level capability auditing and OS kernel isolation are **independent layers**. Static capability auditing is never treated as a substitute for kernel enforcement against compiler, VM, runtime, or generated-code bugs.

---

## 1. Assets & Trust Boundaries

| Boundary | Untrusted Input | Protected Assets |
| :--- | :--- | :--- |
| **HTTP Edge (`src/http.rs`, `src/lib.rs`)** | Arbitrary TCP clients, malformed HTTP/1.1, Slowloris trickles, request smuggling, IP-rotation floods | Server worker threads, heap memory, upstream PetShop API |
| **Compiler Frontend (`IsolationProfile::CompilerTool`)** | Untrusted `.nk` source (max 64 KiB) passed to `nokymac check/inspect/disasm/emit-c/build` | Host network, host resources (CPU/RAM/disk), server process |
| **Untrusted Execution (`IsolationProfile::UntrustedJob`)** | Arbitrary user programs executed in **both** `POST /api/lang/run` (Bytecode VM) and `POST /api/lang/native` (compiled AOT ELF) | Host filesystem & secrets, host/internal networks, process table, CPU/RAM/disk, other concurrent jobs |

---

## 2. Layer 1 — Static Capability Audit (Language-Level Gate)

Before any `/api/lang/run` or `/api/lang/native` execution, `sandbox::audit_capabilities` runs `nokymac inspect --json` on the submitted source and evaluates the resulting JSON manifest **fail-closed**:

- Both `capabilities_required` and `capabilities_minted` arrays must be present and well-formed strings.
- Only `ClockCap` is permitted. Any other capability (`FsCap`, `NetCap`, `EnvCap`, `DbCap`, etc.) is rejected with `HTTP 403 capability_denied`.
- Malformed or missing manifests are rejected with `HTTP 500 capability_audit_parse_failed`.

**What Layer 1 protects against:** Accidental or declared use of privileged Nokyma stdlib capabilities.  
**What Layer 1 does NOT protect against:** A bug in `nokymac` (lexer, parser, typechecker, bytecode VM, or C11 AOT backend) that causes unintended memory corruption or arbitrary syscall execution. That is strictly the responsibility of **Layer 2**.

---

## 3. Layer 2 — Uniform OS Kernel Isolation (`src/isolation.rs`)

Both **`run` (Bytecode VM)** and **`native` (compiled AOT ELF)** execute under the **exact same** `IsolationProfile::UntrustedJob` kernel sandbox.

### 3.1 Fail-Closed Platform & Resource Limits
- **Platform gate:** Untrusted execution is supported **only on Linux `x86_64` and `aarch64`**. Other platforms fail closed (`HTTP 503 os_isolation_unavailable`, `io::ErrorKind::Unsupported`) and never silently no-op.
- **Resource limits (`setrlimit`):** `RLIMIT_CPU` (4s/5s), `RLIMIT_AS` (512 MiB), `RLIMIT_FSIZE` (4 MiB), and `RLIMIT_NOFILE` (64) are clamped against current hard limits via `getrlimit` and applied via `setrlimit`. Every error is propagated over an `O_CLOEXEC` status pipe — any failure aborts execution before `exec`.
- **Wall-clock & output caps:** Parent enforces wall-clock timeout by sending `SIGKILL` to the entire child process group (`-pgid`) and streams stdout/stderr concurrently with a hard 256 KiB cap per stream.

### 3.2 Closing the Post-Startup `execve` Gap (Trusted Launcher)
- Before entering the sandbox, the trusted launcher opens the target binary (`nokymac` or `prog_native`) with `O_RDONLY | O_CLOEXEC` and duplicates it to reserved high descriptor `EXEC_FD = 250`.
- `RLIMIT_NOFILE` is capped at `64` (`< 250`).
- `PR_SET_NO_NEW_PRIVS` and a default-deny (`EPERM`) `seccomp-bpf` allowlist are installed:
  - `execve` (syscall `59` on `x86_64`, `221` on `aarch64`) is **unconditionally denied** (`EPERM`).
  - `execveat` (syscall `322` on `x86_64`, `281` on `aarch64`) is permitted **only** when `arg0 == 250` (`EXEC_FD`) **and** `arg4 == AT_EMPTY_PATH (0x1000)`.
  - `fork`, `vfork`, `clone`, `clone3`, all socket/network syscalls (`socket`, `connect`, `bind`, `listen`, `accept`, `sendto`, `recvfrom`, `socketpair`), and all privilege/mount/namespace syscalls (`ptrace`, `mount`, `umount2`, `pivot_root`, `chroot`, `setuid`, `setgid`, `unshare`, `setns`) are **denied by default (`EPERM`)**.
- The launcher invokes `execveat(250, "", argv, envp, AT_EMPTY_PATH)`. Upon success, the kernel atomically closes FD 250 (`O_CLOEXEC`). Because `RLIMIT_NOFILE = 64 < 250`, the untrusted process can never allocate FD 250 again, permanently closing post-startup `execve`/`execveat`.

### 3.3 Closing the `openat` Filesystem Gap & Per-Job Process Limits
Untrusted jobs require **at least one** kernel filesystem confinement mechanism to succeed (fail-closed if neither is available):

1. **Unprivileged Linux Namespaces + Minimal Read-Only `pivot_root` Rootfs** (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID`):
   - Empty network namespace (no host loopback or internal network interfaces).
   - Fresh `tmpfs` rootfs containing **only** `/work` (bind-mount of the job's `0700` scratch dir, remounted `nosuid,nodev,noexec`), read-only runtime shared libraries (`/usr/lib`, `/usr/lib64` + `/lib*` links), and `/dev/{null,zero,urandom}`.
   - Host root is detached (`umount2("/old_root", MNT_DETACH)`) and `/` is remounted `MS_RDONLY | MS_NOSUID | MS_NODEV`. Zero `/etc`, `/home`, `/proc`, host `/tmp`, secrets, or internal Unix sockets exist inside the mount namespace.
   - Double-fork places the untrusted job as **PID 1** in its own PID namespace; exiting PID 1 causes the kernel to `SIGKILL` any child processes.
2. **Linux Landlock LSM (`ABI >= 1`)**:
   - Applied as defense-in-depth inside `pivot_root`, and as the **mandatory fail-closed confinement** on kernels/hosts where unprivileged user namespaces are restricted (e.g. Ubuntu 24.04 AppArmor `apparmor_restrict_unprivileged_userns=1`).
   - Permits read/write/create/remove/truncate **only** inside the job scratch dir (explicitly **without** `EXECUTE`, `MAKE_SOCK`, `MAKE_FIFO`, or `MAKE_SYM`), read-only + dynamic-linker execution on runtime library directories, and denies all other host paths (`/etc/passwd`, `/proc`, `/tmp`, `/home`, secrets) with `EACCES`.
3. **Per-Job Cgroup v2 `pids.max`**:
   - When a writable cgroup v2 hierarchy is delegated (via `NOKYMA_PLAYGROUND_CGROUP_ROOT` or self-cgroup delegation), each job is placed in an ephemeral sub-cgroup with `pids.max=2` (wrapper + PID 1 job) and reaped via `cgroup.kill` on drop.

---

## 4. Layer 3 — Compiler Tool Isolation (`IsolationProfile::CompilerTool`)

Trusted compiler actions (`check`, `inspect`, `disasm`, `emit-c`, `explain`, `build --native`) require spawning sub-tools (`gcc`/`ld` during `--native`), so they run with:
- Fail-closed `setrlimit` (`RLIMIT_CPU=8s/10s`, `RLIMIT_AS=1 GiB`, `RLIMIT_FSIZE=4 MiB`, `RLIMIT_NOFILE=128`),
- `PR_SET_NO_NEW_PRIVS`,
- Network- and mount-denying `seccomp-bpf` (`socket`/`connect`/`bind`/`listen`/`ptrace`/`mount`/`chroot` -> `EPERM`),
- Cleared environment, `0700` ephemeral scratch directory, and `-pgid` `SIGKILL` timeout.

---

## 5. Layer 4 — Adversarial HTTP/1.1 & Proxy Hardening (`src/http.rs`, `src/lib.rs`)

- **True Slowloris deadline:** `DeadlineTcpReader` recomputes the remaining `REQUEST_DEADLINE` (10s) and re-applies `SO_RCVTIMEO` before **every** socket `read()`, returning `HTTP 408 Request Timeout` once the total wall-clock budget expires.
- **Strict RFC 9112 parsing:**
  - `Transfer-Encoding` must parse strictly as a single `chunked` coding; unknown codings, duplicate codings, duplicate `Transfer-Encoding` headers, and any `Transfer-Encoding` + `Content-Length` combination are rejected (`HTTP 400`).
  - `Content-Length` must consist strictly of ASCII digits and conflicting duplicates are rejected.
  - Chunked bodies cap trailers at 16 lines and **require** a valid terminating empty line (`\r\n`).
- **Bounded LRU + TTL `IpRateLimiter`:** Hard memory cap (`8,192` tracked IPs by default) with `120s` idle TTL and `O(log N)` LRU eviction, preventing OOM under distributed IP-rotation floods.
- **Read-only PetShop proxy:** Strictly allowlists `GET /health`, `GET /pets`, `GET /pets/<id>`, and `GET /pets/<id>/quote`; rejects `__server__` token injection (`HTTP 403`).

---

## 6. Verification & Deployment Assumptions

- **Automated Red-Team Suite (`tests/redteam_phase23.rs` & `src/isolation.rs`):** Continuously verifies in CI that untrusted VM and AOT jobs cannot open sockets, invoke `execve`/`execveat`/`fork`, read host secrets or write outside their scratch dir, exceed `RLIMIT_FSIZE`, or exhaust HTTP workers via Slowloris, TE/trailer smuggling, or IP floods.
- **Public Deployment Recommendation:** Even with Gate B kernel isolation, public internet deployments should run `nokyma-playground` inside an unprivileged container or microVM with read-only rootfs, cgroup CPU/memory/PID quotas, and no access to internal metadata or management networks. `POST /api/lang/native` remains disabled by default unless `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1` is explicitly set.
