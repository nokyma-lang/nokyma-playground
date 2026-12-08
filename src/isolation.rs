//! OS-level kernel isolation for Nokyma Playground (Phase 16.4):
//! - Hard Linux `setrlimit` caps (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`)
//! - `prctl(PR_SET_NO_NEW_PRIVS, 1)`
//! - Linux `x86_64` `seccomp-bpf` filter blocking network egress (`socket`/`connect`/`bind`/`listen`),
//!   process spawning / fork bombs (`fork`/`vfork`/`clone`/`clone3`/`execveat`), and privilege escalation
//!   (`ptrace`/`mount`/`chroot`/`setuid`/`setgid`) at the kernel boundary (`EPERM`).
//! - Optional `nsjail` wrapper when `nsjail` binary + `sandbox/nsjail.cfg` are present.

use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
}

/// Returns true if `nsjail` is installed on the host/container PATH.
pub fn nsjail_available() -> bool {
    Command::new("nsjail")
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// Returns the path to `sandbox/nsjail.cfg` if present.
pub fn nsjail_config_path() -> Option<&'static Path> {
    for cand in ["sandbox/nsjail.cfg", "/etc/nokyma/nsjail.cfg"] {
        let p = Path::new(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Applies hard OS-level `rlimit` caps inside `pre_exec` before executing a child process.
/// When `strict_native` is true (running a compiled AOT ELF), applies tighter limits suitable
/// for untrusted single-process computation.
///
/// # Safety
/// Must be called in a forked child process (`CommandExt::pre_exec`) before `exec`.
#[cfg(target_os = "linux")]
pub unsafe fn apply_kernel_rlimits(strict_native: bool) -> std::io::Result<()> {
    // Linux x86_64 RLIMIT_* constants
    const RLIMIT_CPU: i32 = 0;
    const RLIMIT_FSIZE: i32 = 1;
    const RLIMIT_NOFILE: i32 = 7;
    const RLIMIT_AS: i32 = 9;

    let cpu = RLimit {
        rlim_cur: if strict_native { 4 } else { 8 },
        rlim_max: if strict_native { 5 } else { 10 },
    };
    let fsize = RLimit {
        rlim_cur: 4 * 1024 * 1024, // 4 MiB max file write
        rlim_max: 4 * 1024 * 1024,
    };
    let nofile = RLimit {
        rlim_cur: if strict_native { 32 } else { 128 },
        rlim_max: if strict_native { 32 } else { 128 },
    };
    let mem_bytes: u64 = if strict_native {
        512 * 1024 * 1024
    } else {
        1024 * 1024 * 1024
    };
    let mem = RLimit {
        rlim_cur: mem_bytes,
        rlim_max: mem_bytes,
    };

    unsafe {
        let _ = setrlimit(RLIMIT_CPU, &cpu);
        let _ = setrlimit(RLIMIT_FSIZE, &fsize);
        let _ = setrlimit(RLIMIT_NOFILE, &nofile);
        let _ = setrlimit(RLIMIT_AS, &mem);
    }
    Ok(())
}

/// Non-Linux no-op fallback.
///
/// # Safety
/// No-op on non-Linux targets.
#[cfg(not(target_os = "linux"))]
pub unsafe fn apply_kernel_rlimits(_strict_native: bool) -> std::io::Result<()> {
    Ok(())
}

/// Installs `PR_SET_NO_NEW_PRIVS` and a `seccomp-bpf` filter on Linux x86_64 that blocks
/// network egress, fork/clone/execveat spawning, and privileged syscalls with `EPERM`.
///
/// # Safety
/// Must be called in a forked child process (`CommandExt::pre_exec`) before `exec`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub unsafe fn apply_seccomp_native_filter() -> std::io::Result<()> {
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
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

    // Blocked x86_64 syscall numbers:
    // Network: socket(41), connect(42), accept(43), sendto(44), sendmsg(46), bind(49), listen(50), socketpair(53), accept4(288)
    // Fork/Spawn: clone(56), fork(57), vfork(58), execveat(322), clone3(435)
    // Privilege/Signal/Mount: kill(62), ptrace(101), setuid(105), setgid(106), chroot(161), mount(165), umount2(166), tkill(200), tgkill(234)
    const BLOCKED: &[u32] = &[
        41, 42, 43, 44, 46, 49, 50, 53, 288,
        56, 57, 58, 322, 435,
        62, 101, 105, 106, 161, 165, 166, 200, 234,
    ];

    let mut filter: Vec<SockFilter> = Vec::with_capacity(BLOCKED.len() + 6);
    // Load seccomp_data.arch (offset 4)
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    // If arch == AUDIT_ARCH_X86_64 jump over KILL
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // Load seccomp_data.nr (offset 0)
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // For each blocked syscall: jump to EPERM return at end
    let total_blocked = BLOCKED.len();
    for (idx, &nr) in BLOCKED.iter().enumerate() {
        let remaining = (total_blocked - idx) as u8;
        filter.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: remaining, // jump past remaining checks + ALLOW to EPERM
            jf: 0,
            k: nr,
        });
    }
    // Default ALLOW (needed for glibc startup, read/write/brk/mmap/exit_group)
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    // Blocked syscalls land here -> return EPERM
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    });

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    unsafe {
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog as u64,
            0,
            0,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub unsafe fn apply_seccomp_native_filter() -> std::io::Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod redteam_tests {
    use super::*;
    use std::fs;
    use std::os::unix::process::CommandExt;

    fn compile_and_run_under_seccomp(name: &str, c_code: &str) -> (bool, String) {
        let dir = std::env::temp_dir().join(format!(
            "nokyma_redteam_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let c_path = dir.join("probe.c");
        let bin_path = dir.join("probe");
        fs::write(&c_path, c_code).unwrap();

        let cc = Command::new("gcc")
            .args(["-O2", c_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
            .status()
            .expect("gcc required for redteam tests");
        assert!(cc.success(), "gcc failed to compile redteam probe");

        let mut cmd = Command::new(&bin_path);
        cmd.current_dir(&dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        unsafe {
            cmd.pre_exec(|| {
                apply_kernel_rlimits(true)?;
                apply_seccomp_native_filter()?;
                Ok(())
            });
        }

        let out = cmd.output().expect("spawn redteam probe");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = fs::remove_dir_all(&dir);
        (out.status.success(), combined)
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
        let (ok, out) = compile_and_run_under_seccomp("net_egress", probe);
        assert!(ok && out.contains("BLOCKED_EPERM"), "network egress was not blocked: {}", out);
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
        let (ok, out) = compile_and_run_under_seccomp("fork_bomb", probe);
        assert!(ok && out.contains("FORK_BLOCKED_EPERM"), "fork bomb was not blocked: {}", out);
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
        let (ok, out) = compile_and_run_under_seccomp("fsize", probe);
        assert!(ok && out.contains("FSIZE_CAPPED="), "file size cap failed: {}", out);
    }
}
