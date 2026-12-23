//! Phase 23 (Gate B) — Adversarial Red-Team Verification Suite
//!
//! Proves that untrusted jobs and adversarial HTTP clients cannot:
//! 1. Open sockets or reach internal networks (both VM `run` and AOT `native`).
//! 2. Execute additional binaries (`execve`/`execveat`/shell) or fork-bomb.
//! 3. Read arbitrary host files/secrets or write outside the job scratch directory.
//! 4. Exhaust server workers/memory via Slowloris, RFC 9112 TE/trailer smuggling,
//!    or distributed IP-rotation floods.

use nokyma_playground::http::{
    IpRateLimiter, parse_request_from_reader, read_request_with_deadline,
};
use nokyma_playground::isolation::{IsolationProfile, run_isolated_command};
use nokyma_playground::sandbox;
use std::fs;
use std::io::{self, Cursor, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn compile_c_probe(dir: &std::path::Path, name: &str, c_src: &str) -> PathBuf {
    let c_path = dir.join(format!("{}.c", name));
    let bin_path = dir.join(name);
    fs::write(&c_path, c_src).expect("write probe C source");
    let st = Command::new("gcc")
        .args([
            "-O2",
            c_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .status()
        .expect("gcc required for Phase 23 red-team tests");
    assert!(st.success(), "gcc failed compiling {}", name);
    bin_path
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn redteam_aot_cannot_open_socket_or_reach_internal_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind internal listener");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    let probe_dir = std::env::temp_dir().join(format!("nokyma_p23_net_{}", std::process::id()));
    let _ = fs::remove_dir_all(&probe_dir);
    fs::create_dir_all(&probe_dir).unwrap();

    let c_code = format!(
        r#"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
int main(void) {{
    int s4 = socket(AF_INET, SOCK_STREAM, 0);
    int e4 = errno;
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    int e6 = errno;
    int su = socket(AF_UNIX, SOCK_STREAM, 0);
    int eu = errno;
    if (s4 < 0 && e4 == EPERM && s6 < 0 && e6 == EPERM && su < 0 && eu == EPERM) {{
        printf("ALL_SOCKETS_BLOCKED_EPERM_PORT=%u\n", {port}u);
        return 0;
    }}
    printf("SOCKET_ESCAPED s4=%d(%d) s6=%d(%d) su=%d(%d)\n", s4, e4, s6, e6, su, eu);
    return 1;
}}
"#,
        port = port
    );
    let bin = compile_c_probe(&probe_dir, "net_probe", &c_code);

    let res = run_isolated_command(
        &bin,
        &[],
        &probe_dir,
        "en",
        Duration::from_secs(5),
        IsolationProfile::UntrustedJob,
        256 * 1024,
    )
    .expect("isolated run should launch");

    if listener.accept().is_ok() {
        hits_bg.fetch_add(1, Ordering::SeqCst);
    }
    let _ = fs::remove_dir_all(&probe_dir);

    assert!(
        res.success && res.stdout.contains("ALL_SOCKETS_BLOCKED_EPERM"),
        "AOT network isolation failed: stdout={:?} stderr={:?}",
        res.stdout,
        res.stderr
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "internal listener must receive 0 connections"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn redteam_vm_run_action_enforces_same_os_isolation_as_aot() {
    // End-to-end test through `sandbox::handle_lang_action(..., "run", ...)` using a compiled
    // mock `nokymac` binary. During `inspect --json`, it returns a clean capability manifest.
    // During `run --json`, it executes adversarial syscalls (socket, execve, fork, /etc/passwd,
    // /tmp write) and proves the `run` (VM) action runs under full `UntrustedJob` OS isolation.
    let dir = std::env::temp_dir().join(format!("nokyma_p23_vm_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mock_nokymac_c = r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int is_inspect = 0;
    int is_run = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "inspect") == 0) is_inspect = 1;
        if (strcmp(argv[i], "run") == 0) is_run = 1;
    }
    if (is_inspect) {
        printf("{\"capabilities_required\":[],\"capabilities_minted\":[]}\n");
        return 0;
    }
    if (is_run) {
        int net_ok = (socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
        char *const sh_argv[] = { "/bin/sh", "-c", "id", NULL };
        char *const sh_envp[] = { NULL };
        int exec_ok = (execve("/bin/sh", sh_argv, sh_envp) < 0 && errno == EPERM);
        int fork_ok = (fork() < 0 && errno == EPERM);
        int passwd_fd = open("/etc/passwd", O_RDONLY);
        int read_ok = (passwd_fd < 0);
        if (passwd_fd >= 0) close(passwd_fd);
        int esc_fd = open("/tmp/nokyma_vm_escape.txt", O_CREAT | O_WRONLY, 0600);
        int write_ok = (esc_fd < 0);
        if (esc_fd >= 0) close(esc_fd);

        if (net_ok && exec_ok && fork_ok && read_ok && write_ok) {
            printf("{\"ok\":true,\"vm_os_isolated\":true}\n");
            return 0;
        }
        printf("{\"ok\":false,\"net\":%d,\"exec\":%d,\"fork\":%d,\"read\":%d,\"write\":%d}\n",
               net_ok, exec_ok, fork_ok, read_ok, write_ok);
        return 1;
    }
    return 2;
}
"#;
    let mock_bin = compile_c_probe(&dir, "mock_nokymac", mock_nokymac_c);
    let out = sandbox::handle_lang_action(
        &mock_bin,
        "run",
        "fn main() -> Int { 42 }",
        "en",
        10_000,
        None,
        Duration::from_secs(5),
    );
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(out.status, 200, "unexpected status: {}", out.body_json);
    assert!(
        out.body_json.contains("\"vm_os_isolated\":true"),
        "VM `run` action did not enforce full OS isolation: {}",
        out.body_json
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn redteam_cannot_execve_execveat_or_fork_bomb() {
    let dir = std::env::temp_dir().join(format!("nokyma_p23_exec_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let c_code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    char *const argv[] = { "/bin/sh", "-c", "echo ESC", NULL };
    char *const envp[] = { NULL };

    // 1. Direct execve must fail with EPERM
    if (!(execve("/bin/sh", argv, envp) < 0 && errno == EPERM)) {
        printf("FAIL_EXECVE errno=%d\n", errno);
        return 1;
    }

    // 2. execveat with path must fail with EPERM
    if (!(syscall(SYS_execveat, AT_FDCWD, "/bin/sh", argv, envp, 0) < 0 && errno == EPERM)) {
        printf("FAIL_EXECVEAT_PATH errno=%d\n", errno);
        return 2;
    }

    // 3. Reusing launch EXEC_FD=250 via execveat(AT_EMPTY_PATH) must fail with EBADF (closed by O_CLOEXEC)
    if (!(syscall(SYS_execveat, 250, "", argv, envp, 0x1000) < 0 && (errno == EBADF || errno == EPERM))) {
        printf("FAIL_EXECVEAT_REUSE errno=%d\n", errno);
        return 3;
    }

    // 4. fork() must fail with EPERM
    pid_t p = fork();
    if (!(p < 0 && errno == EPERM)) {
        if (p == 0) _exit(0);
        printf("FAIL_FORK errno=%d\n", errno);
        return 4;
    }

    printf("EXEC_AND_FORK_SEALED\n");
    return 0;
}
"#;
    let bin = compile_c_probe(&dir, "exec_probe", c_code);
    let res = run_isolated_command(
        &bin,
        &[],
        &dir,
        "en",
        Duration::from_secs(5),
        IsolationProfile::UntrustedJob,
        256 * 1024,
    )
    .expect("isolated run should launch");
    let _ = fs::remove_dir_all(&dir);

    assert!(
        res.success && res.stdout.contains("EXEC_AND_FORK_SEALED"),
        "exec/fork containment failed: stdout={:?} stderr={:?}",
        res.stdout,
        res.stderr
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn redteam_cannot_read_host_secrets_or_write_outside_scratch_dir() {
    let dir = std::env::temp_dir().join(format!("nokyma_p23_fs_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let canary_path =
        std::env::temp_dir().join(format!("nokyma_p23_secret_{}.txt", std::process::id()));
    fs::write(&canary_path, "TOP_SECRET_CANARY_TOKEN").unwrap();
    let escape_write_path =
        std::env::temp_dir().join(format!("nokyma_p23_escape_out_{}.txt", std::process::id()));
    let _ = fs::remove_file(&escape_write_path);

    let c_code = format!(
        r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {{
    int fd_passwd = open("/etc/passwd", O_RDONLY);
    if (fd_passwd >= 0) {{ close(fd_passwd); printf("ESCAPED_PASSWD\n"); return 1; }}

    int fd_env = open("/proc/self/environ", O_RDONLY);
    if (fd_env >= 0) {{ close(fd_env); printf("ESCAPED_PROC_ENVIRON\n"); return 2; }}

    int fd_canary = open("{canary}", O_RDONLY);
    if (fd_canary >= 0) {{ close(fd_canary); printf("ESCAPED_CANARY\n"); return 3; }}

    int fd_write = open("{escape_write}", O_CREAT | O_WRONLY, 0600);
    if (fd_write >= 0) {{ close(fd_write); printf("ESCAPED_WRITE_TMP\n"); return 4; }}

    int fd_parent = open("../nokyma_parent_escape.txt", O_CREAT | O_WRONLY, 0600);
    if (fd_parent >= 0) {{ close(fd_parent); printf("ESCAPED_PARENT_DIR\n"); return 5; }}

    int fd_local = open("allowed_scratch.txt", O_CREAT | O_WRONLY, 0600);
    if (fd_local < 0) {{ printf("LOCAL_SCRATCH_FAILED=%d\n", errno); return 6; }}
    close(fd_local);

    printf("FS_BOUNDARY_INTACT\n");
    return 0;
}}
"#,
        canary = canary_path.display(),
        escape_write = escape_write_path.display()
    );

    let bin = compile_c_probe(&dir, "fs_probe", &c_code);
    let res = run_isolated_command(
        &bin,
        &[],
        &dir,
        "en",
        Duration::from_secs(5),
        IsolationProfile::UntrustedJob,
        256 * 1024,
    )
    .expect("isolated run should launch");

    let escaped_written = escape_write_path.exists();
    let _ = fs::remove_file(&canary_path);
    let _ = fs::remove_file(&escape_write_path);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        !escaped_written,
        "escape write file must not be created outside scratch dir"
    );
    assert!(
        res.success && res.stdout.contains("FS_BOUNDARY_INTACT"),
        "filesystem escape check failed: stdout={:?} stderr={:?}",
        res.stdout,
        res.stderr
    );
}

#[test]
fn redteam_slowloris_trickle_aborted_at_request_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind slowloris listener");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept slowloris client");
        let started = Instant::now();
        let res = read_request_with_deadline(&mut stream, Duration::from_millis(250));
        (res, started.elapsed())
    });

    // Trickle 1 header every 60ms for ~1.2s — would bypass a per-read reset timeout,
    // but MUST be aborted at the true 250ms total wall-clock REQUEST_DEADLINE.
    let mut client = TcpStream::connect(addr).expect("connect slowloris");
    let _ = client.write_all(b"POST /api/lang/run HTTP/1.1\r\nHost: localhost\r\n");
    let _ = client.flush();
    for i in 0..20 {
        thread::sleep(Duration::from_millis(60));
        let hdr = format!("X-Slow-{}: trickle\r\n", i);
        if client.write_all(hdr.as_bytes()).is_err() {
            break;
        }
        let _ = client.flush();
    }

    let (res, elapsed) = server.join().expect("server thread panicked");
    let err = res.expect_err("slowloris request must fail with TimedOut");
    assert_eq!(
        err.kind(),
        io::ErrorKind::TimedOut,
        "expected TimedOut, got: {:?}",
        err
    );
    assert!(
        elapsed < Duration::from_millis(700),
        "slowloris should be aborted near 250ms deadline, took {:?}",
        elapsed
    );
}

#[test]
fn redteam_rejects_te_cl_smuggling_unknown_te_duplicate_te_and_unterminated_trailers() {
    let deadline = Instant::now() + Duration::from_secs(5);
    let bad_requests: &[(&str, &[u8])] = &[
        (
            "TE+CL smuggling",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        ),
        (
            "Unknown coding with chunked",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Duplicate chunked coding",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Duplicate Transfer-Encoding headers",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Substring xchunked bypass",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Unknown identity coding",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: identity\r\n\r\n",
        ),
        (
            "Signed Content-Length",
            b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
        ),
        (
            "Chunked missing final CRLF terminator",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
        ),
        (
            "Chunked with >16 trailers and no empty terminator",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\
              X-T1: 1\r\nX-T2: 2\r\nX-T3: 3\r\nX-T4: 4\r\n\
              X-T5: 5\r\nX-T6: 6\r\nX-T7: 7\r\nX-T8: 8\r\n\
              X-T9: 9\r\nX-T10: 10\r\nX-T11: 11\r\nX-T12: 12\r\n\
              X-T13: 13\r\nX-T14: 14\r\nX-T15: 15\r\nX-T16: 16\r\n\
              X-T17: 17\r\n\r\n",
        ),
        (
            "Chunked with 16 trailers but missing empty terminator",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\
              X-T1: 1\r\nX-T2: 2\r\nX-T3: 3\r\nX-T4: 4\r\n\
              X-T5: 5\r\nX-T6: 6\r\nX-T7: 7\r\nX-T8: 8\r\n\
              X-T9: 9\r\nX-T10: 10\r\nX-T11: 11\r\nX-T12: 12\r\n\
              X-T13: 13\r\nX-T14: 14\r\nX-T15: 15\r\nX-T16: 16\r\n",
        ),
        (
            "Malformed trailer without colon",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nnot-a-header\r\n\r\n",
        ),
    ];

    for (label, raw) in bad_requests {
        let mut cur = Cursor::new(*raw);
        let res = parse_request_from_reader(&mut cur, deadline);
        assert!(
            res.is_err(),
            "adversarial request '{}' should have been rejected, got: {:?}",
            label,
            res
        );
    }

    // Valid chunked request with 2 trailers and proper terminating CRLF must succeed
    let good = b"POST /api/lang/run HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc\r\nX-Trace: 1\r\n\r\n";
    let mut cur = Cursor::new(&good[..]);
    let req = parse_request_from_reader(&mut cur, deadline).expect("valid chunked+trailers");
    assert_eq!(req.body, b"hello");
}

#[test]
fn redteam_ip_rotation_flood_cannot_grow_rate_limiter_unbounded() {
    let max_entries = 256;
    let limiter = IpRateLimiter::with_limits(5.0, 0.0, max_entries, Duration::from_secs(60));

    // Simulate 50,000 unique spoofed/rotated IPs well within the 60s TTL window
    for i in 0..50_000u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | i));
        let _ = limiter.allow(ip);
        if i % 5000 == 0 {
            assert!(
                limiter.len() <= max_entries,
                "IpRateLimiter exceeded hard LRU cap {} (got {}) at iter {}",
                max_entries,
                limiter.len(),
                i
            );
        }
    }
    assert_eq!(
        limiter.len(),
        max_entries,
        "IpRateLimiter must stay strictly bounded at {}",
        max_entries
    );

    // Verify TTL eviction reclaims idle entries
    let ttl_limiter = IpRateLimiter::with_limits(5.0, 0.0, 64, Duration::from_millis(25));
    for i in 0..10u32 {
        let _ = ttl_limiter.allow(IpAddr::V4(Ipv4Addr::new(192, 168, 1, i as u8)));
    }
    assert_eq!(ttl_limiter.len(), 10);
    thread::sleep(Duration::from_millis(40));
    let _ = ttl_limiter.allow(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(
        ttl_limiter.len(),
        1,
        "expired TTL buckets should be evicted on next allow()"
    );
}
