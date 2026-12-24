//! OS-level kernel isolation for Nokyma Playground (Phase 23 Gate B):
//!
//! - **Fail-closed resource limits**: Linux `setrlimit` (`RLIMIT_CPU`, `RLIMIT_AS`,
//!   `RLIMIT_FSIZE`, `RLIMIT_NOFILE`) clamped against current hard limits with every
//!   error propagated (never ignored). Unsupported platforms fail closed with
//!   `io::ErrorKind::Unsupported`.
//! - **Uniform OS isolation for BOTH VM (`run`) and AOT (`native`)**:
//!   - Trusted launcher opens target binary with `O_RDONLY | O_CLOEXEC`, duplicates it
//!     to `EXEC_FD = 250` (`> RLIMIT_NOFILE`), and launches via
//!     `execveat(EXEC_FD, "", argv, envp, AT_EMPTY_PATH)`.
//!   - `seccomp-bpf` default-deny `EPERM` allowlist **unconditionally denies `execve` (59)**
//!     and restricts `execveat` (322) to `(fd == 250, flags == AT_EMPTY_PATH)` — since
//!     `EXEC_FD` is closed atomically by `O_CLOEXEC` and `RLIMIT_NOFILE < 250`, post-startup
//!     `execve`/`execveat` is impossible at the kernel boundary.
//!   - Blocks all network (`socket`/`connect`/`bind`/`listen`/etc.), process creation
//!     (`fork`/`vfork`/`clone`/`clone3`), and privileged syscalls (`ptrace`/`mount`/etc.).
//! - **Filesystem & namespace confinement** (fail-closed — at least one layer must succeed):
//!   - Unprivileged Linux namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID`)
//!     with minimal read-only `pivot_root` tmpfs containing only `/work` (`rw,noexec,nosuid,nodev`),
//!     read-only runtime libraries (`/usr/lib`, `/usr/lib64`), and `/dev/{null,zero,urandom}`,
//!     plus double-fork so the untrusted job runs as PID 1 in its own PID namespace.
//!   - Linux Landlock LSM (`ABI >= 1`) restricting reads to runtime libs + target binary + `workdir`,
//!     writes strictly to `workdir` (no `EXECUTE`), and denying all other host paths (`EACCES`).
//! - **Per-job process caps**: optional cgroup v2 sub-cgroup (`pids.max`) when a writable
//!   cgroup v2 hierarchy is delegated, combined with PID namespace and seccomp fork denial.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::os::unix::ffi::OsStrExt;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::os::unix::io::FromRawFd;

/// Isolation profile applied to a sandboxed child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationProfile {
    /// Trusted compiler/diagnostic invocation (`check`, `inspect`, `disasm`, `emit-c`,
    /// `explain`, `build --native`). Applies fail-closed rlimits, `NO_NEW_PRIVS`, and
    /// network-blocking seccomp while permitting compiler sub-tools (e.g. `gcc`/`ld`).
    CompilerTool,
    /// Untrusted program execution — applied uniformly to BOTH `run` (VM) and `native` (AOT).
    /// Enforces fail-closed rlimits, namespace/`pivot_root` and/or Landlock FS confinement,
    /// per-job cgroup `pids.max` (when delegated), `execveat`-only trusted launch (closing
    /// post-startup `execve`), and strict default-deny `seccomp-bpf`.
    UntrustedJob,
}

/// Output captured from an isolated subprocess execution.
#[derive(Debug, Clone)]
pub struct IsolatedOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: f64,
}

/// Reserved high FD used by the trusted launcher for `execveat(..., AT_EMPTY_PATH)`.
/// Strictly greater than `RLIMIT_NOFILE` so it can never be reopened after `O_CLOEXEC`.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const EXEC_FD: i32 = 250;

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Verifies that the current platform supports fail-closed OS-level sandbox isolation.
/// Refuses untrusted execution on non-Linux or non-x86_64 platforms.
pub fn ensure_os_isolation_supported() -> io::Result<()> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        Ok(())
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OS-level sandbox isolation requires Linux x86_64 or aarch64 (fail-closed)",
        ))
    }
}

// ============================================================================
// Linux x86_64 / aarch64 raw syscall bindings (0 external dependencies)
// ============================================================================

#[cfg(target_os = "linux")]
#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Clone, Copy)]
#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn getrlimit(resource: i32, rlim: *mut RLimit) -> i32;
    fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe extern "C" {
    fn syscall(num: i64, ...) -> i64;
    fn fork() -> i32;
    fn _exit(status: i32) -> !;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn open(path: *const std::ffi::c_char, flags: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn unshare(flags: i32) -> i32;
    fn mount(
        source: *const std::ffi::c_char,
        target: *const std::ffi::c_char,
        fstype: *const std::ffi::c_char,
        flags: u64,
        data: *const std::ffi::c_char,
    ) -> i32;
    fn umount2(target: *const std::ffi::c_char, flags: i32) -> i32;
    fn mkdir(path: *const std::ffi::c_char, mode: u32) -> i32;
    fn rmdir(path: *const std::ffi::c_char) -> i32;
    fn symlink(target: *const std::ffi::c_char, linkpath: *const std::ffi::c_char) -> i32;
    fn chdir(path: *const std::ffi::c_char) -> i32;
    fn getuid() -> u32;
    fn getgid() -> u32;
    fn execve(
        path: *const std::ffi::c_char,
        argv: *const *const std::ffi::c_char,
        envp: *const *const std::ffi::c_char,
    ) -> i32;
}

#[cfg(target_os = "linux")]
unsafe fn clamp_and_set_rlimit(
    resource: i32,
    desired_cur: u64,
    desired_max: u64,
) -> io::Result<()> {
    let mut current = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { getrlimit(resource, &mut current) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let clamped_max = desired_max.min(current.rlim_max);
    let clamped_cur = desired_cur.min(clamped_max);
    let next = RLimit {
        rlim_cur: clamped_cur,
        rlim_max: clamped_max,
    };
    if unsafe { setrlimit(resource, &next) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Applies hard OS-level `rlimit` caps inside a forked child before `exec`.
/// All `getrlimit`/`setrlimit` errors are propagated (fail-closed).
///
/// # Safety
/// Must be called in a forked child process before `exec`.
#[cfg(target_os = "linux")]
pub unsafe fn apply_kernel_rlimits(strict_untrusted: bool) -> io::Result<()> {
    const RLIMIT_CPU: i32 = 0;
    const RLIMIT_FSIZE: i32 = 1;
    const RLIMIT_NOFILE: i32 = 7;
    const RLIMIT_AS: i32 = 9;

    let cpu_cur = if strict_untrusted { 4 } else { 8 };
    let cpu_max = if strict_untrusted { 5 } else { 10 };
    let fsize: u64 = 4 * 1024 * 1024; // 4 MiB max file write
    // Must stay strictly below EXEC_FD (250) so O_CLOEXEC execveat FD can never be reopened.
    let nofile: u64 = if strict_untrusted { 64 } else { 128 };
    let mem_bytes: u64 = if strict_untrusted {
        512 * 1024 * 1024
    } else {
        1024 * 1024 * 1024
    };

    unsafe {
        clamp_and_set_rlimit(RLIMIT_CPU, cpu_cur, cpu_max)?;
        clamp_and_set_rlimit(RLIMIT_FSIZE, fsize, fsize)?;
        clamp_and_set_rlimit(RLIMIT_NOFILE, nofile, nofile)?;
        clamp_and_set_rlimit(RLIMIT_AS, mem_bytes, mem_bytes)?;
    }
    Ok(())
}

/// Fail-closed on non-Linux targets: refuses to run without kernel rlimits.
///
/// # Safety
/// Safe to call, always returns `Unsupported` on non-Linux.
#[cfg(not(target_os = "linux"))]
pub unsafe fn apply_kernel_rlimits(_strict_untrusted: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "kernel setrlimit isolation requires Linux (fail-closed)",
    ))
}

/// Installs `PR_SET_NO_NEW_PRIVS` and a strict `seccomp-bpf` allowlist on Linux x86_64.
///
/// When `execveat_fd` is `Some(fd)`, `execve` (59) is **unconditionally denied** (`EPERM`)
/// and `execveat` (322) is allowed **only** for `(arg0 == fd && arg4 == AT_EMPTY_PATH)`.
/// When `execveat_fd` is `None`, `execve` (59) is permitted for legacy single-exec callers.
///
/// # Safety
/// Must be called in a forked child process before `exec`.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub unsafe fn apply_seccomp_untrusted_filter(execveat_fd: Option<i32>) -> io::Result<()> {
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const PR_SET_SECCOMP: i32 = 22;
    const SECCOMP_MODE_FILTER: u64 = 2;

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const EPERM: u32 = 1;
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    #[cfg(target_arch = "x86_64")]
    const SYS_EXECVE: u32 = 59;
    #[cfg(target_arch = "aarch64")]
    const SYS_EXECVE: u32 = 221;
    #[cfg(target_arch = "x86_64")]
    const SYS_EXECVEAT: u32 = 322;
    #[cfg(target_arch = "aarch64")]
    const SYS_EXECVEAT: u32 = 281;
    const AT_EMPTY_PATH: u32 = 0x1000;

    // Strict allowlist (default-deny EPERM) shared uniformly by BOTH VM (nokymac run)
    // and AOT native ELF binaries.
    // Explicitly NOT allowed:
    // - Network: socket, connect, bind, listen, accept, accept4, sendto, recvfrom, socketpair
    // - Process/thread spawning: fork, vfork, clone, clone3
    // - Post-startup execution: execve (denied unconditionally when execveat_fd is Some)
    // - Privileged/escape: ptrace, mount, umount2, pivot_root, chroot, setuid, setgid, unshare, setns
    #[cfg(target_arch = "x86_64")]
    const ALLOWED_BASE: &[u32] = &[
        0,   // read
        1,   // write
        3,   // close
        5,   // fstat
        7,   // poll (Rust stdlib stdio probe)
        8,   // lseek
        9,   // mmap
        10,  // mprotect
        11,  // munmap
        12,  // brk
        13,  // rt_sigaction
        14,  // rt_sigprocmask
        15,  // rt_sigreturn
        17,  // pread64
        20,  // writev
        21,  // access
        24,  // sched_yield
        25,  // mremap
        28,  // madvise
        35,  // nanosleep
        39,  // getpid
        60,  // exit
        79,  // getcwd
        89,  // readlink
        96,  // gettimeofday
        102, // getuid
        104, // getgid
        107, // geteuid
        108, // getegid
        131, // sigaltstack (Rust stack overflow guard)
        158, // arch_prctl
        186, // gettid
        202, // futex
        204, // sched_getaffinity
        218, // set_tid_address
        228, // clock_gettime
        230, // clock_nanosleep
        231, // exit_group
        257, // openat (confined by pivot_root mount-ns and/or Landlock LSM)
        262, // newfstatat
        267, // readlinkat
        273, // set_robust_list
        302, // prlimit64
        318, // getrandom
        332, // statx
        334, // rseq
    ];

    // asm-generic/unistd.h syscall numbers for Linux aarch64
    #[cfg(target_arch = "aarch64")]
    const ALLOWED_BASE: &[u32] = &[
        17,  // getcwd
        48,  // faccessat
        56,  // openat (confined by pivot_root mount-ns and/or Landlock LSM)
        57,  // close
        62,  // lseek
        63,  // read
        64,  // write
        66,  // writev
        67,  // pread64
        73,  // ppoll (glibc/Rust stdlib stdio probe)
        78,  // readlinkat
        79,  // newfstatat
        80,  // fstat
        93,  // exit
        94,  // exit_group
        96,  // set_tid_address
        98,  // futex
        99,  // set_robust_list
        101, // nanosleep
        113, // clock_gettime
        115, // clock_nanosleep
        123, // sched_getaffinity
        124, // sched_yield
        132, // sigaltstack (Rust stack overflow guard)
        134, // rt_sigaction
        135, // rt_sigprocmask
        139, // rt_sigreturn
        169, // gettimeofday
        172, // getpid
        174, // getuid
        175, // geteuid
        176, // getgid
        177, // getegid
        178, // gettid
        214, // brk
        215, // munmap
        216, // mremap
        222, // mmap
        226, // mprotect
        233, // madvise
        261, // prlimit64
        278, // getrandom
        291, // statx
        293, // rseq
        439, // faccessat2
    ];

    let mut filter = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; 96];
    let mut pos = 0usize;

    // Verify architecture == AUDIT_ARCH_CURRENT
    filter[pos] = SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    };
    pos += 1;
    filter[pos] = SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_CURRENT,
    };
    pos += 1;
    filter[pos] = SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    };
    pos += 1;

    // Load syscall number (seccomp_data.nr, offset 0)
    filter[pos] = SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    };
    pos += 1;

    let extra_before_deny = if execveat_fd.is_some() { 9 } else { 1 };
    let total_allowed = ALLOWED_BASE.len();
    for (idx, &nr) in ALLOWED_BASE.iter().enumerate() {
        let remaining_after = total_allowed - 1 - idx;
        // Jump past remaining ALLOWED checks + exec check + DENY to ALLOW
        let jt = (remaining_after + extra_before_deny + 1) as u8;
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf: 0,
            k: nr,
        };
        pos += 1;
    }

    if let Some(exec_fd) = execveat_fd {
        // Allow execveat(exec_fd, ..., AT_EMPTY_PATH) ONLY for the single O_CLOEXEC launch FD.
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 8, // skip 8 arg-check instructions -> DENY
            k: SYS_EXECVEAT,
        };
        pos += 1;
        // args[0] low == exec_fd
        filter[pos] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16,
        };
        pos += 1;
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 6,
            k: exec_fd as u32,
        };
        pos += 1;
        // args[0] high == 0
        filter[pos] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 20,
        };
        pos += 1;
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: 0,
        };
        pos += 1;
        // args[4] low == AT_EMPTY_PATH
        filter[pos] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 48,
        };
        pos += 1;
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 2,
            k: AT_EMPTY_PATH,
        };
        pos += 1;
        // args[4] high == 0
        filter[pos] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 52,
        };
        pos += 1;
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1, // jump over DENY -> ALLOW
            jf: 0, // fall into DENY
            k: 0,
        };
        pos += 1;
    } else {
        // Legacy fallback when caller uses std::process::Command::execve directly
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1, // jump over DENY -> ALLOW
            jf: 0,
            k: SYS_EXECVE, // execve (59 on x86_64, 221 on aarch64)
        };
        pos += 1;
    }

    // Default DENY -> return EPERM
    filter[pos] = SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    };
    pos += 1;

    // Allowed syscalls land here -> ALLOW
    filter[pos] = SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    pos += 1;

    let prog = SockFprog {
        len: pos as u16,
        filter: filter.as_ptr(),
    };

    unsafe {
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog as u64,
            0,
            0,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Installs a network-denying seccomp filter for trusted compiler invocations (`CompilerTool`),
/// allowing compiler sub-tools (`gcc`/`ld`) while blocking network egress at the kernel.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe fn apply_seccomp_compiler_tool_filter() -> io::Result<()> {
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const PR_SET_SECCOMP: i32 = 22;
    const SECCOMP_MODE_FILTER: u64 = 2;

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const EPERM: u32 = 1;
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_CURRENT: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

    // Deny network & privilege escalation syscalls for compiler invocations
    #[cfg(target_arch = "x86_64")]
    const DENIED: &[u32] = &[
        41,  // socket
        42,  // connect
        43,  // accept
        44,  // sendto
        45,  // recvfrom
        49,  // bind
        50,  // listen
        101, // ptrace
        165, // mount
        166, // umount2
        161, // chroot
        288, // accept4
    ];

    // asm-generic/unistd.h syscall numbers for Linux aarch64
    #[cfg(target_arch = "aarch64")]
    const DENIED: &[u32] = &[
        39,  // umount2
        40,  // mount
        51,  // chroot
        117, // ptrace
        198, // socket
        200, // bind
        201, // listen
        202, // accept
        203, // connect
        206, // sendto
        207, // recvfrom
        242, // accept4
    ];

    let mut filter = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; 32];
    let mut pos = 0usize;

    filter[pos] = SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    };
    pos += 1;
    filter[pos] = SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_CURRENT,
    };
    pos += 1;
    filter[pos] = SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    };
    pos += 1;
    filter[pos] = SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    };
    pos += 1;

    let total = DENIED.len();
    for (idx, &nr) in DENIED.iter().enumerate() {
        let jt = (total - idx) as u8; // jump past remaining checks + ALLOW -> DENY
        filter[pos] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf: 0,
            k: nr,
        };
        pos += 1;
    }

    filter[pos] = SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    pos += 1;
    filter[pos] = SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    };
    pos += 1;

    let prog = SockFprog {
        len: pos as u16,
        filter: filter.as_ptr(),
    };

    unsafe {
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog as u64,
            0,
            0,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Installs the strict seccomp-bpf native filter (backwards-compatible wrapper).
/// Fails closed on non-Linux-x86_64 platforms.
///
/// # Safety
/// Must be called in a forked child process before `exec`.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub unsafe fn apply_seccomp_native_filter() -> io::Result<()> {
    unsafe { apply_seccomp_untrusted_filter(None) }
}

/// Fail-closed on non-Linux-x86_64 targets.
///
/// # Safety
/// Always returns `Unsupported` on non-Linux-x86_64.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub unsafe fn apply_seccomp_native_filter() -> io::Result<()> {
    ensure_os_isolation_supported()
}

// ============================================================================
// Linux Landlock LSM filesystem confinement (0 external dependencies)
// ============================================================================

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe fn apply_landlock_confinement(
    workdir_c: &CString,
    exec_fd: i32,
    ro_lib_dirs: &[CString],
) -> Result<(), i32> {
    const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
    const SYS_LANDLOCK_ADD_RULE: i64 = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const O_PATH: i32 = 0o10000000;
    const O_CLOEXEC: i32 = 0o2000000;

    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;

    let abi = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            0usize,
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION as usize,
        )
    };
    if abi < 1 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(38));
    }

    let mut handled = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        handled |= FS_REFER;
    }
    if abi >= 3 {
        handled |= FS_TRUNCATE;
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr as usize,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0usize,
        )
    } as i32;
    if ruleset_fd < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(1));
    }

    let add_fd_rule = |fd: i32, allowed: u64| -> Result<(), i32> {
        let rule = LandlockPathBeneathAttr {
            allowed_access: allowed & handled,
            parent_fd: fd,
        };
        let rc = unsafe {
            syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd as usize,
                LANDLOCK_RULE_PATH_BENEATH as usize,
                &rule as *const LandlockPathBeneathAttr as usize,
                0usize,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(1));
        }
        Ok(())
    };

    let add_path_rule = |path_ptr: *const std::ffi::c_char, allowed: u64| -> Result<(), i32> {
        let fd = unsafe { open(path_ptr, O_PATH | O_CLOEXEC, 0) };
        if fd < 0 {
            return Ok(()); // optional path not present
        }
        let res = add_fd_rule(fd, allowed);
        unsafe {
            close(fd);
        }
        res
    };

    // 1. Job scratch directory: read/write regular files ONLY — NO EXECUTE, NO SOCK/FIFO/SYM.
    let work_access =
        FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_MAKE_REG | FS_REMOVE_FILE | FS_TRUNCATE;
    if let Err(e) = add_path_rule(workdir_c.as_ptr(), work_access) {
        unsafe {
            close(ruleset_fd);
        }
        return Err(e);
    }

    // 2. Minimal runtime shared library dirs: read-only + dynamic linker execution.
    for lib_dir in ro_lib_dirs {
        if let Err(e) = add_path_rule(lib_dir.as_ptr(), FS_READ_FILE | FS_READ_DIR | FS_EXECUTE) {
            unsafe {
                close(ruleset_fd);
            }
            return Err(e);
        }
    }

    // 3. Target binary launch FD (works both with and without pivot_root)
    if let Err(e) = add_fd_rule(exec_fd, FS_READ_FILE | FS_EXECUTE) {
        unsafe {
            close(ruleset_fd);
        }
        return Err(e);
    }

    // 4. Minimal pseudo-devices
    for dev in [
        c"/dev/null".as_ptr(),
        c"/dev/zero".as_ptr(),
        c"/dev/urandom".as_ptr(),
    ] {
        let _ = add_path_rule(dev, FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE);
    }

    if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
        unsafe {
            close(ruleset_fd);
        }
        return Err(e);
    }
    if unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd as usize, 0usize) } != 0 {
        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
        unsafe {
            close(ruleset_fd);
        }
        return Err(e);
    }
    unsafe {
        close(ruleset_fd);
    }
    Ok(())
}

// ============================================================================
// Per-job cgroup v2 `pids.max` guard (when delegated cgroup v2 is writable)
// ============================================================================

struct CgroupJobGuard {
    dir: Option<PathBuf>,
}

impl CgroupJobGuard {
    fn create(profile: IsolationProfile) -> Self {
        let parent = Self::find_writable_cgroup_parent();
        let Some(parent_dir) = parent else {
            return Self { dir: None };
        };
        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        let job_dir = parent_dir.join(format!("nokyma_job_{}_{}", std::process::id(), seq));
        if fs::create_dir(&job_dir).is_err() {
            return Self { dir: None };
        }
        let pids_max = match profile {
            IsolationProfile::UntrustedJob => "2", // wrapper + PID 1 untrusted job
            IsolationProfile::CompilerTool => "32",
        };
        let _ = fs::write(job_dir.join("pids.max"), pids_max);
        Self { dir: Some(job_dir) }
    }

    fn attach_pid(&self, pid: i32) {
        if let Some(ref d) = self.dir {
            let _ = fs::write(d.join("cgroup.procs"), pid.to_string());
        }
    }

    fn find_writable_cgroup_parent() -> Option<PathBuf> {
        if let Ok(explicit) = std::env::var("NOKYMA_PLAYGROUND_CGROUP_ROOT") {
            let p = PathBuf::from(explicit);
            if p.is_dir() && Self::can_create_subcgroup(&p) {
                return Some(p);
            }
        }
        let self_cg = fs::read_to_string("/proc/self/cgroup").ok()?;
        for line in self_cg.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let rel_trimmed = rel.trim().trim_start_matches('/');
                let candidate = Path::new("/sys/fs/cgroup").join(rel_trimmed);
                if candidate.is_dir() && Self::can_create_subcgroup(&candidate) {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn can_create_subcgroup(dir: &Path) -> bool {
        static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let probe = dir.join(format!(".nokyma_probe_{}_{}", std::process::id(), seq));
        if fs::create_dir(&probe).is_ok() {
            let _ = fs::remove_dir(&probe);
            true
        } else {
            false
        }
    }
}

impl Drop for CgroupJobGuard {
    fn drop(&mut self) {
        if let Some(ref d) = self.dir {
            let _ = fs::write(d.join("cgroup.kill"), "1");
            let _ = fs::remove_dir(d);
        }
    }
}

// ============================================================================
// Helper: async-signal-safe write to /proc/self/* and status pipe
// ============================================================================

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe fn write_proc_file(path: *const std::ffi::c_char, data: &[u8]) -> Result<(), i32> {
    const O_WRONLY: i32 = 1;
    const O_CLOEXEC: i32 = 0o2000000;
    let fd = unsafe { open(path, O_WRONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(1));
    }
    let n = unsafe { write(fd, data.as_ptr() as *const std::ffi::c_void, data.len()) };
    let err = if n < 0 {
        Some(io::Error::last_os_error().raw_os_error().unwrap_or(1))
    } else {
        None
    };
    unsafe {
        close(fd);
    }
    if let Some(e) = err { Err(e) } else { Ok(()) }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe fn report_child_err_and_exit(status_fd: i32, stage: u8, errno: i32) -> ! {
    let mut msg = [0u8; 5];
    msg[0] = stage;
    msg[1..5].copy_from_slice(&errno.to_le_bytes());
    let _ = unsafe {
        write(
            status_fd,
            msg.as_ptr() as *const std::ffi::c_void,
            msg.len(),
        )
    };
    unsafe { _exit(126) }
}

fn resolve_executable(bin: &Path) -> io::Result<PathBuf> {
    if bin.components().count() > 1 || bin.is_absolute() {
        return fs::canonicalize(bin);
    }
    let path_var =
        std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return fs::canonicalize(cand);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable '{}' not found on PATH", bin.display()),
    ))
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(limit as u64).read_to_end(&mut buf);
    let mut sink = [0u8; 4096];
    while let Ok(n) = reader.read(&mut sink) {
        if n == 0 {
            break;
        }
    }
    buf
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct PivotRootPlan {
    newroot_c: CString,
    work_dst_c: CString,
    usr_c: CString,
    usr_lib_dst_c: CString,
    usr_lib64_dst_c: CString,
    lib_dst_c: CString,
    lib64_dst_c: CString,
    dev_dst_c: CString,
    dev_null_dst_c: CString,
    dev_zero_dst_c: CString,
    dev_urandom_dst_c: CString,
    old_root_dst_c: CString,
    lib_is_symlink: bool,
    lib64_is_symlink: bool,
    has_usr_lib: bool,
    has_usr_lib64: bool,
    has_lib: bool,
    has_lib64: bool,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl PivotRootPlan {
    fn prepare(newroot: &Path) -> io::Result<Self> {
        let c = |p: PathBuf| {
            CString::new(p.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
        };
        let lib_meta = fs::symlink_metadata("/lib").ok();
        let lib64_meta = fs::symlink_metadata("/lib64").ok();
        Ok(Self {
            newroot_c: c(newroot.to_path_buf())?,
            work_dst_c: c(newroot.join("work"))?,
            usr_c: c(newroot.join("usr"))?,
            usr_lib_dst_c: c(newroot.join("usr/lib"))?,
            usr_lib64_dst_c: c(newroot.join("usr/lib64"))?,
            lib_dst_c: c(newroot.join("lib"))?,
            lib64_dst_c: c(newroot.join("lib64"))?,
            dev_dst_c: c(newroot.join("dev"))?,
            dev_null_dst_c: c(newroot.join("dev/null"))?,
            dev_zero_dst_c: c(newroot.join("dev/zero"))?,
            dev_urandom_dst_c: c(newroot.join("dev/urandom"))?,
            old_root_dst_c: c(newroot.join("old_root"))?,
            lib_is_symlink: lib_meta
                .as_ref()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false),
            lib64_is_symlink: lib64_meta
                .as_ref()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false),
            has_usr_lib: Path::new("/usr/lib").is_dir(),
            has_usr_lib64: Path::new("/usr/lib64").is_dir(),
            has_lib: lib_meta.is_some(),
            has_lib64: lib64_meta.is_some(),
        })
    }

    /// Sets up a minimal read-only tmpfs rootfs and calls `pivot_root` inside a
    /// newly created user + mount namespace. Must be async-signal-safe (no allocs).
    unsafe fn enter_minimal_rootfs(&self, workdir_c: &CString) -> Result<(), i32> {
        const MS_RDONLY: u64 = 1;
        const MS_NOSUID: u64 = 2;
        const MS_NODEV: u64 = 4;
        const MS_NOEXEC: u64 = 8;
        const MS_REMOUNT: u64 = 32;
        const MS_BIND: u64 = 4096;
        const MS_REC: u64 = 16384;
        const MS_PRIVATE: u64 = 1 << 18;
        const MNT_DETACH: i32 = 2;
        #[cfg(target_arch = "x86_64")]
        const SYS_PIVOT_ROOT: i64 = 155;
        #[cfg(target_arch = "aarch64")]
        const SYS_PIVOT_ROOT: i64 = 41;
        const O_CREAT: i32 = 0o100;
        const O_WRONLY: i32 = 1;
        const O_CLOEXEC: i32 = 0o2000000;

        let err = || io::Error::last_os_error().raw_os_error().unwrap_or(1);

        // Make mount tree private so nothing propagates to host
        if unsafe {
            mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                MS_REC | MS_PRIVATE,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(err());
        }

        // Mount minimal tmpfs as new root
        if unsafe {
            mount(
                c"tmpfs".as_ptr(),
                self.newroot_c.as_ptr(),
                c"tmpfs".as_ptr(),
                MS_NOSUID | MS_NODEV,
                c"size=16m".as_ptr(),
            )
        } != 0
        {
            return Err(err());
        }

        // Create mount points
        for dir in [
            self.work_dst_c.as_ptr(),
            self.usr_c.as_ptr(),
            self.dev_dst_c.as_ptr(),
            self.old_root_dst_c.as_ptr(),
        ] {
            if unsafe { mkdir(dir, 0o755) } != 0 {
                return Err(err());
            }
        }

        // Bind-mount job scratch dir at /work (rw, nosuid, nodev, noexec)
        if unsafe {
            mount(
                workdir_c.as_ptr(),
                self.work_dst_c.as_ptr(),
                std::ptr::null(),
                MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(err());
        }
        if unsafe {
            mount(
                std::ptr::null(),
                self.work_dst_c.as_ptr(),
                std::ptr::null(),
                MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(err());
        }

        // Helper: bind-mount a runtime library dir read-only
        let bind_ro =
            |src: *const std::ffi::c_char, dst: *const std::ffi::c_char| -> Result<(), i32> {
                if unsafe { mkdir(dst, 0o755) } != 0 {
                    return Err(err());
                }
                if unsafe {
                    mount(
                        src,
                        dst,
                        std::ptr::null(),
                        MS_BIND | MS_REC,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(err());
                }
                let _ = unsafe {
                    mount(
                        std::ptr::null(),
                        dst,
                        std::ptr::null(),
                        MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV,
                        std::ptr::null(),
                    )
                };
                Ok(())
            };

        if self.has_usr_lib {
            bind_ro(c"/usr/lib".as_ptr(), self.usr_lib_dst_c.as_ptr())?;
        }
        if self.has_usr_lib64 {
            bind_ro(c"/usr/lib64".as_ptr(), self.usr_lib64_dst_c.as_ptr())?;
        }
        if self.has_lib {
            if self.lib_is_symlink {
                if unsafe { symlink(c"usr/lib".as_ptr(), self.lib_dst_c.as_ptr()) } != 0 {
                    return Err(err());
                }
            } else {
                bind_ro(c"/lib".as_ptr(), self.lib_dst_c.as_ptr())?;
            }
        }
        if self.has_lib64 {
            if self.lib64_is_symlink {
                if unsafe { symlink(c"usr/lib64".as_ptr(), self.lib64_dst_c.as_ptr()) } != 0 {
                    return Err(err());
                }
            } else {
                bind_ro(c"/lib64".as_ptr(), self.lib64_dst_c.as_ptr())?;
            }
        }

        // Bind-mount minimal /dev/{null,zero,urandom}
        for (src, dst) in [
            (c"/dev/null".as_ptr(), self.dev_null_dst_c.as_ptr()),
            (c"/dev/zero".as_ptr(), self.dev_zero_dst_c.as_ptr()),
            (c"/dev/urandom".as_ptr(), self.dev_urandom_dst_c.as_ptr()),
        ] {
            let fd = unsafe { open(dst, O_CREAT | O_WRONLY | O_CLOEXEC, 0o644) };
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
                let _ = unsafe { mount(src, dst, std::ptr::null(), MS_BIND, std::ptr::null()) };
            }
        }

        // Switch root into minimal rootfs and detach old host root completely
        if unsafe {
            syscall(
                SYS_PIVOT_ROOT,
                self.newroot_c.as_ptr() as usize,
                self.old_root_dst_c.as_ptr() as usize,
            )
        } != 0
        {
            return Err(err());
        }
        if unsafe { chdir(c"/work".as_ptr()) } != 0 {
            return Err(err());
        }
        if unsafe { umount2(c"/old_root".as_ptr(), MNT_DETACH) } != 0 {
            return Err(err());
        }
        let _ = unsafe { rmdir(c"/old_root".as_ptr()) };
        // Lock root `/` read-only
        let _ = unsafe {
            mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV,
                std::ptr::null(),
            )
        };
        Ok(())
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn userns_pivot_root_supported() -> bool {
    use std::sync::OnceLock;
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        const CLONE_NEWNS: i32 = 0x0002_0000;
        const CLONE_NEWUSER: i32 = 0x1000_0000;
        const CLONE_NEWPID: i32 = 0x2000_0000;
        const CLONE_NEWNET: i32 = 0x4000_0000;
        const MS_REC: u64 = 16384;
        const MS_PRIVATE: u64 = 1 << 18;

        let uid = unsafe { getuid() };
        let gid = unsafe { getgid() };
        let uid_map = format!("0 {} 1\n", uid);
        let gid_map = format!("0 {} 1\n", gid);

        let pid = unsafe { fork() };
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            unsafe {
                if unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID) != 0 {
                    _exit(1);
                }
                let _ = write_proc_file(c"/proc/self/setgroups".as_ptr(), b"deny");
                if write_proc_file(c"/proc/self/uid_map".as_ptr(), uid_map.as_bytes()).is_err() {
                    _exit(2);
                }
                if write_proc_file(c"/proc/self/gid_map".as_ptr(), gid_map.as_bytes()).is_err() {
                    _exit(3);
                }
                if mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    MS_REC | MS_PRIVATE,
                    std::ptr::null(),
                ) != 0
                {
                    _exit(4);
                }
                _exit(0);
            }
        }
        let mut status: i32 = 0;
        unsafe {
            waitpid(pid, &mut status, 0);
        }
        (status & 0x7f) == 0 && ((status >> 8) & 0xff) == 0
    })
}

/// Runs a command under the specified [`IsolationProfile`] with bounded streaming pipes,
/// wall-clock timeout (`-pgid` `SIGKILL`), and fail-closed OS isolation.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn run_isolated_command(
    bin: &Path,
    args: &[&str],
    workdir: &Path,
    lang: &str,
    timeout: Duration,
    profile: IsolationProfile,
    max_output_bytes: usize,
) -> Result<IsolatedOutput, String> {
    ensure_os_isolation_supported().map_err(|e| e.to_string())?;

    let resolved_bin = resolve_executable(bin)
        .map_err(|e| format!("failed to resolve '{}': {}", bin.display(), e))?;
    let canonical_workdir = fs::canonicalize(workdir).map_err(|e| {
        format!(
            "failed to canonicalize workdir '{}': {}",
            workdir.display(),
            e
        )
    })?;

    let bin_c = CString::new(resolved_bin.as_os_str().as_bytes())
        .map_err(|_| "NUL byte in binary path".to_string())?;
    let workdir_c = CString::new(canonical_workdir.as_os_str().as_bytes())
        .map_err(|_| "NUL byte in workdir path".to_string())?;

    // Build argv: rewrite any arg equal to `workdir/<rel>` to `<rel>` so it works identically
    // both inside pivot_root (`/work`) and under Landlock (`workdir`).
    let mut argv_c: Vec<CString> = Vec::with_capacity(args.len() + 1);
    let argv0 = match profile {
        IsolationProfile::UntrustedJob => CString::new("nokyma-job").unwrap(),
        IsolationProfile::CompilerTool => bin_c.clone(),
    };
    argv_c.push(argv0);
    for &arg in args {
        let rewritten = if profile == IsolationProfile::UntrustedJob {
            let p = Path::new(arg);
            if let Ok(rel) = p.strip_prefix(workdir) {
                rel.to_string_lossy().into_owned()
            } else if let Ok(rel) = p.strip_prefix(&canonical_workdir) {
                rel.to_string_lossy().into_owned()
            } else {
                arg.to_string()
            }
        } else {
            arg.to_string()
        };
        argv_c.push(CString::new(rewritten).map_err(|_| "NUL byte in argument".to_string())?);
    }
    let mut argv_ptrs: Vec<*const std::ffi::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let use_userns = profile == IsolationProfile::UntrustedJob && userns_pivot_root_supported();

    // Minimal clean environment
    let path_env = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let home_val = if use_userns {
        "/work".to_string()
    } else {
        canonical_workdir.to_string_lossy().into_owned()
    };
    let env_c: Vec<CString> = vec![
        CString::new(format!("PATH={}", path_env)).map_err(|_| "NUL in PATH".to_string())?,
        CString::new(format!("NOKYMA_LANG={}", lang)).map_err(|_| "NUL in lang".to_string())?,
        CString::new(format!("HOME={}", home_val)).map_err(|_| "NUL in HOME".to_string())?,
    ];
    let mut env_ptrs: Vec<*const std::ffi::c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    // Pre-build uid_map / gid_map strings before fork (async-signal-safe)
    let uid = unsafe { getuid() };
    let gid = unsafe { getgid() };
    let uid_map_str = format!("0 {} 1\n", uid);
    let gid_map_str = format!("0 {} 1\n", gid);

    // Pre-build Landlock library dir list before fork
    let mut ro_lib_dirs = Vec::new();
    for cand in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
        if Path::new(cand).exists()
            && let Ok(cs) = CString::new(cand)
        {
            ro_lib_dirs.push(cs);
        }
    }
    let work_pivoted_c = CString::new("/work").unwrap();

    // Prepare temporary mountpoint for pivot_root (only when userns+mount is supported)
    let root_stage_dir = if use_userns {
        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("nokyma_rootfs_{}_{}", std::process::id(), seq));
        fs::create_dir(&d).map_err(|e| format!("failed to create rootfs staging dir: {}", e))?;
        Some(d)
    } else {
        None
    };
    let pivot_plan = match root_stage_dir {
        Some(ref d) => Some(
            PivotRootPlan::prepare(d)
                .map_err(|e| format!("failed to prepare pivot_root plan: {}", e))?,
        ),
        None => None,
    };

    // Optional per-job cgroup v2 pids.max guard
    let cgroup_guard = CgroupJobGuard::create(profile);

    // Create stdout, stderr, and O_CLOEXEC status pipes
    const O_CLOEXEC: i32 = 0o2000000;
    let mut out_pipe = [0i32; 2];
    let mut err_pipe = [0i32; 2];
    let mut status_pipe = [0i32; 2];
    if unsafe { pipe2(out_pipe.as_mut_ptr(), O_CLOEXEC) } != 0
        || unsafe { pipe2(err_pipe.as_mut_ptr(), O_CLOEXEC) } != 0
        || unsafe { pipe2(status_pipe.as_mut_ptr(), O_CLOEXEC) } != 0
    {
        if let Some(ref d) = root_stage_dir {
            let _ = fs::remove_dir_all(d);
        }
        return Err(format!("pipe2 failed: {}", io::Error::last_os_error()));
    }

    let started = Instant::now();
    let pid = unsafe { fork() };
    if pid < 0 {
        let e = io::Error::last_os_error();
        unsafe {
            for fd in [
                out_pipe[0],
                out_pipe[1],
                err_pipe[0],
                err_pipe[1],
                status_pipe[0],
                status_pipe[1],
            ] {
                close(fd);
            }
        }
        if let Some(ref d) = root_stage_dir {
            let _ = fs::remove_dir_all(d);
        }
        return Err(format!("fork failed: {}", e));
    }

    if pid == 0 {
        // ====================================================================
        // CHILD PROCESS (async-signal-safe only — zero heap allocations!)
        // ====================================================================
        unsafe {
            close(out_pipe[0]);
            close(err_pipe[0]);
            close(status_pipe[0]);

            // Own process group so parent can SIGKILL -pgid on timeout
            setpgid(0, 0);

            // Wire stdin -> /dev/null, stdout -> out_pipe[1], stderr -> err_pipe[1]
            let devnull = open(c"/dev/null".as_ptr(), 0, 0);
            if devnull >= 0 {
                let _ = dup2(devnull, 0);
                if devnull > 2 {
                    close(devnull);
                }
            }
            let _ = dup2(out_pipe[1], 1);
            let _ = dup2(err_pipe[1], 2);
            if out_pipe[1] > 2 {
                close(out_pipe[1]);
            }
            if err_pipe[1] > 2 {
                close(err_pipe[1]);
            }

            let st_fd = status_pipe[1];

            match profile {
                IsolationProfile::CompilerTool => {
                    if chdir(workdir_c.as_ptr()) != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        report_child_err_and_exit(st_fd, 1, e);
                    }
                    if let Err(e) = apply_kernel_rlimits(false) {
                        report_child_err_and_exit(st_fd, 2, e.raw_os_error().unwrap_or(1));
                    }
                    if let Err(e) = apply_seccomp_compiler_tool_filter() {
                        report_child_err_and_exit(st_fd, 3, e.raw_os_error().unwrap_or(1));
                    }
                    execve(bin_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    report_child_err_and_exit(st_fd, 7, e);
                }
                IsolationProfile::UntrustedJob => {
                    const O_RDONLY: i32 = 0;
                    const F_DUPFD_CLOEXEC: i32 = 1030;
                    const CLONE_NEWNS: i32 = 0x0002_0000;
                    const CLONE_NEWUSER: i32 = 0x1000_0000;
                    const CLONE_NEWPID: i32 = 0x2000_0000;
                    const CLONE_NEWNET: i32 = 0x4000_0000;
                    #[cfg(target_arch = "x86_64")]
                    const SYS_EXECVEAT: i64 = 322;
                    #[cfg(target_arch = "aarch64")]
                    const SYS_EXECVEAT: i64 = 281;
                    const AT_EMPTY_PATH: usize = 0x1000;

                    // 1. Open target binary BEFORE pivot_root and park at EXEC_FD (O_CLOEXEC).
                    let raw_bin_fd = open(bin_c.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
                    if raw_bin_fd < 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        report_child_err_and_exit(st_fd, 1, e);
                    }
                    let exec_fd = fcntl(raw_bin_fd, F_DUPFD_CLOEXEC, EXEC_FD);
                    close(raw_bin_fd);
                    if exec_fd != EXEC_FD {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        report_child_err_and_exit(st_fd, 1, e);
                    }

                    // 2. Enter unprivileged namespace + minimal read-only pivot_root when supported.
                    let mut pivoted = false;
                    let mut in_pid_ns = false;
                    if use_userns
                        && unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID) == 0
                    {
                        let _ = write_proc_file(c"/proc/self/setgroups".as_ptr(), b"deny");
                        let uid_ok =
                            write_proc_file(c"/proc/self/uid_map".as_ptr(), uid_map_str.as_bytes())
                                .is_ok();
                        let gid_ok =
                            write_proc_file(c"/proc/self/gid_map".as_ptr(), gid_map_str.as_bytes())
                                .is_ok();
                        if uid_ok
                            && gid_ok
                            && let Some(ref plan) = pivot_plan
                            && plan.enter_minimal_rootfs(&workdir_c).is_ok()
                        {
                            pivoted = true;
                            in_pid_ns = true;
                        }
                    }

                    if !pivoted && chdir(workdir_c.as_ptr()) != 0 {
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                        report_child_err_and_exit(st_fd, 1, e);
                    }

                    // 3. If we entered CLONE_NEWPID, fork once so the untrusted job becomes PID 1
                    //    in its own PID namespace (kernel SIGKILLs all descendants when PID 1 exits).
                    if in_pid_ns {
                        let inner_pid = fork();
                        if inner_pid < 0 {
                            let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                            report_child_err_and_exit(st_fd, 4, e);
                        }
                        if inner_pid > 0 {
                            close(exec_fd);
                            close(st_fd);
                            let mut wstatus: i32 = 0;
                            while waitpid(inner_pid, &mut wstatus, 0) < 0 {
                                // Retry on EINTR
                                if io::Error::last_os_error().raw_os_error() != Some(4) {
                                    _exit(1);
                                }
                            }
                            if (wstatus & 0x7f) == 0 {
                                _exit((wstatus >> 8) & 0xff);
                            } else {
                                _exit(128 + (wstatus & 0x7f));
                            }
                        }
                    }

                    // 4. Apply Landlock LSM confinement (defense-in-depth when pivoted;
                    //    REQUIRED fail-closed fallback when userns/pivot_root is unavailable).
                    let ll_res = if pivoted {
                        apply_landlock_confinement(&work_pivoted_c, exec_fd, &ro_lib_dirs)
                    } else {
                        apply_landlock_confinement(&workdir_c, exec_fd, &ro_lib_dirs)
                    };
                    if !pivoted && let Err(code) = ll_res {
                        report_child_err_and_exit(st_fd, 5, code);
                    }

                    // 5. Fail-closed kernel rlimits (RLIMIT_NOFILE=64 < EXEC_FD=250).
                    if let Err(e) = apply_kernel_rlimits(true) {
                        report_child_err_and_exit(st_fd, 2, e.raw_os_error().unwrap_or(1));
                    }

                    // 6. Strict default-deny seccomp-bpf: denies execve(59) unconditionally,
                    //    permits execveat(322) ONLY for (fd == EXEC_FD, flags == AT_EMPTY_PATH).
                    if let Err(e) = apply_seccomp_untrusted_filter(Some(EXEC_FD)) {
                        report_child_err_and_exit(st_fd, 3, e.raw_os_error().unwrap_or(1));
                    }

                    // 7. Launch target binary via execveat(EXEC_FD, "", argv, envp, AT_EMPTY_PATH).
                    //    Kernel atomically closes EXEC_FD (O_CLOEXEC) and status_pipe[1] (O_CLOEXEC).
                    syscall(
                        SYS_EXECVEAT,
                        EXEC_FD as usize,
                        c"".as_ptr() as usize,
                        argv_ptrs.as_ptr() as usize,
                        env_ptrs.as_ptr() as usize,
                        AT_EMPTY_PATH,
                    );
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(1);
                    report_child_err_and_exit(st_fd, 7, e);
                }
            }
        }
    }

    // ========================================================================
    // PARENT PROCESS
    // ========================================================================
    cgroup_guard.attach_pid(pid);

    unsafe {
        close(out_pipe[1]);
        close(err_pipe[1]);
        close(status_pipe[1]);
    }

    // Read child setup status pipe: EOF means execve/execveat succeeded (O_CLOEXEC closed it).
    let mut err_buf = [0u8; 5];
    let mut err_n = 0usize;
    while err_n < err_buf.len() {
        let r = unsafe {
            read(
                status_pipe[0],
                err_buf[err_n..].as_mut_ptr() as *mut std::ffi::c_void,
                err_buf.len() - err_n,
            )
        };
        if r <= 0 {
            break;
        }
        err_n += r as usize;
    }
    unsafe {
        close(status_pipe[0]);
    }

    let out_file = unsafe { fs::File::from_raw_fd(out_pipe[0]) };
    let err_file = unsafe { fs::File::from_raw_fd(err_pipe[0]) };

    if err_n == 5 {
        // Child failed during OS isolation setup — fail closed!
        let stage = err_buf[0];
        let errno = i32::from_le_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]]);
        let mut wstatus: i32 = 0;
        unsafe {
            waitpid(pid, &mut wstatus, 0);
        }
        drop(out_file);
        drop(err_file);
        if let Some(ref d) = root_stage_dir {
            let _ = fs::remove_dir_all(d);
        }
        let stage_name = match stage {
            1 => "pre_exec_open_or_chdir",
            2 => "setrlimit_failed",
            3 => "seccomp_failed",
            4 => "pid_ns_fork_failed",
            5 => "os_fs_isolation_unavailable",
            7 => "exec_failed",
            _ => "isolation_setup_failed",
        };
        return Err(format!(
            "sandbox fail-closed ({}): {}",
            stage_name,
            io::Error::from_raw_os_error(errno)
        ));
    }

    let t_out = thread::spawn(move || read_bounded(out_file, max_output_bytes));
    let t_err = thread::spawn(move || read_bounded(err_file, max_output_bytes));

    const WNOHANG: i32 = 1;
    let mut timed_out = false;
    let mut wstatus: i32 = 0;
    loop {
        let r = unsafe { waitpid(pid, &mut wstatus, WNOHANG) };
        if r == pid {
            break;
        }
        if r < 0 {
            break;
        }
        if started.elapsed() >= timeout {
            unsafe {
                kill(-pid, 9);
                kill(pid, 9);
            }
            timed_out = true;
            unsafe {
                waitpid(pid, &mut wstatus, 0);
            }
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let out_bytes = t_out.join().unwrap_or_default();
    let err_bytes = t_err.join().unwrap_or_default();
    if let Some(ref d) = root_stage_dir {
        let _ = fs::remove_dir_all(d);
    }

    let exit_code = if !timed_out && (wstatus & 0x7f) == 0 {
        Some((wstatus >> 8) & 0xff)
    } else {
        None
    };

    Ok(IsolatedOutput {
        success: !timed_out && exit_code == Some(0),
        exit_code,
        timed_out,
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Fail-closed on non-Linux-x86_64 platforms: refuses untrusted execution.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn run_isolated_command(
    _bin: &Path,
    _args: &[&str],
    _workdir: &Path,
    _lang: &str,
    _timeout: Duration,
    _profile: IsolationProfile,
    _max_output_bytes: usize,
) -> Result<IsolatedOutput, String> {
    Err("sandbox fail-closed: OS-level isolation requires Linux x86_64 or aarch64".into())
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod redteam_tests {
    use super::*;
    use std::process::Command;

    fn compile_and_run_isolated(name: &str, c_code: &str) -> (bool, String) {
        let dir =
            std::env::temp_dir().join(format!("nokyma_redteam_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let c_path = dir.join("probe.c");
        let bin_path = dir.join("probe");
        fs::write(&c_path, c_code).unwrap();

        let cc = Command::new("gcc")
            .args([
                "-O2",
                c_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .status()
            .expect("gcc required for redteam tests");
        assert!(cc.success(), "gcc failed to compile redteam probe");

        let res = run_isolated_command(
            &bin_path,
            &[],
            &dir,
            "en",
            Duration::from_secs(5),
            IsolationProfile::UntrustedJob,
            256 * 1024,
        )
        .expect("isolated execution should launch cleanly");

        let combined = format!("{}{}", res.stdout, res.stderr);
        let _ = fs::remove_dir_all(&dir);
        (res.success, combined)
    }

    #[test]
    fn redteam_seccomp_blocks_network_egress_at_kernel() {
        let probe = r#"
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 && errno == EPERM) {
        printf("BLOCKED_EPERM\n");
        return 0;
    }
    printf("ESCAPED_FD=%d_ERRNO=%d\n", fd, errno);
    return 1;
}
"#;
        let (ok, out) = compile_and_run_isolated("net_egress", probe);
        assert!(
            ok && out.contains("BLOCKED_EPERM"),
            "network egress was not blocked: {}",
            out
        );
    }

    #[test]
    fn redteam_seccomp_blocks_fork_bomb_at_kernel() {
        let probe = r#"
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    pid_t p = fork();
    if (p < 0 && errno == EPERM) {
        printf("FORK_BLOCKED_EPERM\n");
        return 0;
    }
    if (p == 0) _exit(0);
    printf("FORK_ESCAPED_PID=%d_ERRNO=%d\n", (int)p, errno);
    return 1;
}
"#;
        let (ok, out) = compile_and_run_isolated("fork_bomb", probe);
        assert!(
            ok && out.contains("FORK_BLOCKED_EPERM"),
            "fork bomb was not blocked: {}",
            out
        );
    }

    #[test]
    fn redteam_rlimit_caps_file_size_at_kernel() {
        let probe = r#"
#include <signal.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    signal(SIGXFSZ, SIG_IGN);
    FILE *f = fopen("big.bin", "wb");
    if (!f) return 2;
    char buf[65536];
    memset(buf, 'A', sizeof(buf));
    for (int i = 0; i < 128; i++) { // tries to write 8 MiB (> 4 MiB RLIMIT_FSIZE)
        if (fwrite(buf, 1, sizeof(buf), f) < sizeof(buf) || fflush(f) != 0) break;
    }
    fseek(f, 0, SEEK_END);
    long actual = ftell(f);
    fclose(f);
    if (actual <= 4 * 1024 * 1024) {
        printf("FSIZE_CAPPED=%ld\n", actual);
        return 0;
    }
    printf("FSIZE_ESCAPED=%ld\n", actual);
    return 1;
}
"#;
        let (ok, out) = compile_and_run_isolated("fsize", probe);
        assert!(
            ok && out.contains("FSIZE_CAPPED="),
            "file size cap failed: {}",
            out
        );
    }

    #[test]
    fn redteam_post_startup_execve_is_blocked_at_kernel() {
        let probe = r#"
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    char *const argv[] = { "/bin/sh", "-c", "echo ESCAPED", NULL };
    char *const envp[] = { NULL };
    int rc = execve("/bin/sh", argv, envp);
    if (rc < 0 && errno == EPERM) {
        printf("EXECVE_BLOCKED_EPERM\n");
        return 0;
    }
    printf("EXECVE_UNEXPECTED_RC=%d_ERRNO=%d\n", rc, errno);
    return 1;
}
"#;
        let (ok, out) = compile_and_run_isolated("execve_block", probe);
        assert!(
            ok && out.contains("EXECVE_BLOCKED_EPERM"),
            "post-startup execve was not blocked: {}",
            out
        );
    }

    #[test]
    fn redteam_host_secret_read_and_escape_write_are_blocked() {
        let probe = r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    int fd1 = open("/etc/passwd", O_RDONLY);
    if (fd1 >= 0) {
        close(fd1);
        printf("READ_ESCAPED_ETC_PASSWD\n");
        return 1;
    }
    int fd2 = open("/tmp/nokyma_escape_probe.txt", O_CREAT | O_WRONLY, 0600);
    if (fd2 >= 0) {
        close(fd2);
        printf("WRITE_ESCAPED_TMP\n");
        return 1;
    }
    // Writing inside job scratch dir must still work
    int fd3 = open("local_ok.txt", O_CREAT | O_WRONLY, 0600);
    if (fd3 < 0) {
        printf("SCRATCH_WRITE_FAILED=%d\n", errno);
        return 2;
    }
    close(fd3);
    printf("FS_CONFINED_OK\n");
    return 0;
}
"#;
        let (ok, out) = compile_and_run_isolated("fs_escape", probe);
        assert!(
            ok && out.contains("FS_CONFINED_OK"),
            "filesystem confinement failed: {}",
            out
        );
    }
}
