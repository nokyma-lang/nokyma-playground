//! Subprocess sandbox for running `nokymac` safely from the Playground web API.
//!
//! Security model:
//! - Source capped at 64 KiB; captured stdout/stderr bounded to 256 KiB via streaming readers.
//! - Runs in a fresh unique `0700` temporary directory cleaned up on exit.
//! - Cleared environment (`PATH`, `NOKYMA_LANG`, `HOME=tempdir` only).
//! - Hard wall-clock timeout killing the entire child process group (`-pgid` `SIGKILL`).
//! - Fail-closed capability audit via `nokymac inspect --json`: malformed or incomplete manifests
//!   are rejected; any capability outside `{"ClockCap"}` returns `HTTP 403 capability_denied`.
//! - Native ELF compilation/execution (`native`) is disabled by default unless
//!   `NOKYMA_PLAYGROUND_ALLOW_NATIVE=1` is explicitly set in an isolated host/container.

use crate::json::{self, Json};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
unsafe extern "C" {
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

pub const MAX_SOURCE_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Result of a sandboxed compiler invocation.
#[derive(Debug, Clone)]
pub struct SandboxOutput {
    pub status: u16,
    pub body_json: String,
}

fn fresh_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nokyma_pg_{}_{}_{}",
        prefix,
        std::process::id(),
        id
    ));
    fs::create_dir(&dir).map_err(|e| format!("failed to create sandbox dir: {}", e))?;
    #[cfg(unix)]
    {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 sandbox dir: {}", e))?;
    }
    Ok(dir)
}

/// Returns true only when native AOT execution is explicitly opted-in via environment.
pub fn native_execution_enabled() -> bool {
    std::env::var("NOKYMA_PLAYGROUND_ALLOW_NATIVE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Checks if a C compiler (`gcc` or `cc`) is available for Native AOT mode.
pub fn native_compiler_available() -> bool {
    Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Evaluates the playground capability policy on a parsed `inspect --json` manifest (fail-closed).
/// Returns `Ok(())` if allowed, or `Err(disallowed_caps)` if the schema is missing/malformed or
/// any capability outside `ClockCap` is required or minted.
pub fn check_manifest_capabilities(manifest: &Json) -> Result<(), Vec<String>> {
    let mut denied = Vec::new();
    for field in ["capabilities_required", "capabilities_minted"] {
        let Some(arr) = manifest.get(field).and_then(|v| v.as_arr()) else {
            return Err(vec![format!("invalid_manifest_missing_{}", field)]);
        };
        for item in arr {
            let Some(cap) = item.as_str() else {
                return Err(vec![format!("invalid_manifest_entry_in_{}", field)]);
            };
            if cap != "ClockCap" && !denied.iter().any(|c| c == cap) {
                denied.push(cap.to_string());
            }
        }
    }
    if denied.is_empty() {
        Ok(())
    } else {
        Err(denied)
    }
}

struct CmdResult {
    success: bool,
    timed_out: bool,
    stdout: String,
    stderr: String,
    elapsed_ms: f64,
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(limit as u64).read_to_end(&mut buf);
    // Drain any excess bytes without storing them so the child never blocks on a full pipe
    let mut sink = [0u8; 4096];
    while let Ok(n) = reader.read(&mut sink) {
        if n == 0 {
            break;
        }
    }
    buf
}

fn run_with_timeout(
    bin: &Path,
    args: &[&str],
    workdir: &Path,
    lang: &str,
    timeout: Duration,
) -> Result<CmdResult, String> {
    run_with_timeout_isolated(bin, args, workdir, lang, timeout, false)
}

fn run_with_timeout_isolated(
    bin: &Path,
    args: &[&str],
    workdir: &Path,
    lang: &str,
    timeout: Duration,
    strict_native: bool,
) -> Result<CmdResult, String> {
    let path_env = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let started = Instant::now();
    let use_nsjail = strict_native && crate::isolation::nsjail_available();
    let use_seccomp = strict_native && !use_nsjail;
    let mut cmd = if use_nsjail {
        if let Some(cfg) = crate::isolation::nsjail_config_path() {
            let mut c = Command::new("nsjail");
            c.arg("--config")
                .arg(cfg)
                .arg("--")
                .arg(bin)
                .args(args);
            c
        } else {
            let mut c = Command::new(bin);
            c.args(args);
            c
        }
    } else {
        let mut c = Command::new(bin);
        c.args(args);
        c
    };
    cmd.current_dir(workdir)
        .env_clear()
        .env("PATH", path_env)
        .env("NOKYMA_LANG", lang)
        .env("HOME", workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(move || {
            setpgid(0, 0);
            crate::isolation::apply_kernel_rlimits(strict_native)?;
            if use_seccomp {
                crate::isolation::apply_seccomp_native_filter()?;
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {}", bin.display(), e))?;

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let t_out = thread::spawn(move || {
        stdout_pipe
            .map(|p| read_bounded(p, MAX_OUTPUT_BYTES))
            .unwrap_or_default()
    });
    let t_err = thread::spawn(move || {
        stderr_pipe
            .map(|p| read_bounded(p, MAX_OUTPUT_BYTES))
            .unwrap_or_default()
    });

    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    #[cfg(unix)]
                    unsafe {
                        kill(-(child_pid as i32), 9);
                    }
                    let _ = child.kill();
                    timed_out = true;
                    break child
                        .wait()
                        .map_err(|e| format!("wait after kill error: {}", e))?;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("wait error: {}", e)),
        }
    };

    let out_bytes = t_out.join().unwrap_or_default();
    let err_bytes = t_err.join().unwrap_or_default();
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&err_bytes).into_owned();

    Ok(CmdResult {
        success: !timed_out && status.success(),
        timed_out,
        stdout,
        stderr,
        elapsed_ms,
    })
}

fn audit_capabilities(
    nokymac: &Path,
    src_file: &Path,
    workdir: &Path,
    lang: &str,
    timeout: Duration,
) -> Result<(), SandboxOutput> {
    let insp = match run_with_timeout(
        nokymac,
        &[
            "--lang",
            lang,
            "inspect",
            "--json",
            src_file.to_str().unwrap_or("main.nk"),
        ],
        workdir,
        lang,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => {
            return Err(SandboxOutput {
                status: 500,
                body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
            })
        }
    };
    if insp.timed_out {
        return Err(SandboxOutput {
            status: 200,
            body_json: "{\"ok\":false,\"error\":\"timeout\"}".into(),
        });
    }
    if !insp.success {
        // Compile/typecheck failed during inspect — surface the diagnostic directly
        let raw = insp.stdout.trim();
        let out_field = if json::parse(raw).is_ok() {
            raw.to_string()
        } else {
            json::escape_str(if !raw.is_empty() {
                raw
            } else {
                insp.stderr.trim()
            })
        };
        return Err(SandboxOutput {
            status: 200,
            body_json: format!(
                "{{\"ok\":false,\"elapsed_ms\":{:.2},\"output\":{}}}",
                insp.elapsed_ms, out_field
            ),
        });
    }
    // Fail-closed: if inspect JSON cannot be parsed or lacks capability fields, deny execution.
    let manifest = match json::parse(insp.stdout.trim()) {
        Ok(m) => m,
        Err(_) => {
            return Err(SandboxOutput {
                status: 500,
                body_json: "{\"ok\":false,\"error\":\"capability_audit_parse_failed\"}".into(),
            });
        }
    };
    if let Err(denied) = check_manifest_capabilities(&manifest) {
        let caps_json: Vec<String> = denied.iter().map(|c| json::escape_str(c)).collect();
        return Err(SandboxOutput {
            status: 403,
            body_json: format!(
                "{{\"ok\":false,\"error\":\"capability_denied\",\"capabilities\":[{}]}}",
                caps_json.join(",")
            ),
        });
    }
    Ok(())
}

/// Dispatches `/api/lang/<action>` safely in a sandboxed subprocess.
pub fn handle_lang_action(
    nokymac: &Path,
    action: &str,
    source: &str,
    lang: &str,
    max_steps: u64,
    explain_code: Option<&str>,
    timeout: Duration,
) -> SandboxOutput {
    if action == "explain" {
        let workdir = match fresh_temp_dir("exp") {
            Ok(d) => d,
            Err(e) => {
                return SandboxOutput {
                    status: 500,
                    body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
                }
            }
        };
        let args: Vec<&str> = match explain_code {
            Some(c) if !c.is_empty() => vec!["--lang", lang, "explain", "--json", c],
            _ => vec!["--lang", lang, "explain", "--list", "--json"],
        };
        let res = run_with_timeout(nokymac, &args, &workdir, lang, timeout);
        let _ = fs::remove_dir_all(&workdir);
        return match res {
            Ok(r) => {
                let raw = r.stdout.trim();
                let payload = if json::parse(raw).is_ok() {
                    raw.to_string()
                } else {
                    json::escape_str(raw)
                };
                SandboxOutput {
                    status: 200,
                    body_json: format!(
                        "{{\"ok\":{},\"elapsed_ms\":{:.2},\"output\":{}}}",
                        r.success, r.elapsed_ms, payload
                    ),
                }
            }
            Err(e) => SandboxOutput {
                status: 500,
                body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
            },
        };
    }

    if source.len() > MAX_SOURCE_BYTES {
        return SandboxOutput {
            status: 413,
            body_json: "{\"ok\":false,\"error\":\"source_too_large\"}".into(),
        };
    }

    let workdir = match fresh_temp_dir(action) {
        Ok(d) => d,
        Err(e) => {
            return SandboxOutput {
                status: 500,
                body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
            }
        }
    };
    let src_file = workdir.join("playground.nk");
    if let Err(e) = fs::write(&src_file, source) {
        let _ = fs::remove_dir_all(&workdir);
        return SandboxOutput {
            status: 500,
            body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e.to_string())),
        };
    }

    let out = match action {
        "check" => run_simple_json(
            nokymac,
            &["--lang", lang, "check", "--json", src_file.to_str().unwrap()],
            &workdir,
            lang,
            timeout,
        ),
        "inspect" => run_simple_json(
            nokymac,
            &["--lang", lang, "inspect", "--json", src_file.to_str().unwrap()],
            &workdir,
            lang,
            timeout,
        ),
        "disasm" => run_simple_text(
            nokymac,
            &["--lang", lang, "disasm", src_file.to_str().unwrap()],
            &workdir,
            lang,
            timeout,
        ),
        "emit-c" => run_simple_text(
            nokymac,
            &["--lang", lang, "build", "--emit-c", src_file.to_str().unwrap()],
            &workdir,
            lang,
            timeout,
        ),
        "run" => match audit_capabilities(nokymac, &src_file, &workdir, lang, timeout) {
            Err(denied) => denied,
            Ok(()) => {
                let steps_s = max_steps.to_string();
                run_simple_json(
                    nokymac,
                    &[
                        "--lang",
                        lang,
                        "run",
                        "--json",
                        "--max-steps",
                        &steps_s,
                        "--max-alloc",
                        "2000000",
                        src_file.to_str().unwrap(),
                    ],
                    &workdir,
                    lang,
                    timeout,
                )
            }
        },
        "native" => {
            if !native_execution_enabled() {
                SandboxOutput {
                    status: 403,
                    body_json: "{\"ok\":false,\"error\":\"native_disabled_in_public_sandbox\",\"hint\":\"Set NOKYMA_PLAYGROUND_ALLOW_NATIVE=1 only inside an isolated container/VM\"}".into(),
                }
            } else {
                match audit_capabilities(nokymac, &src_file, &workdir, lang, timeout) {
                    Err(denied) => denied,
                    Ok(()) => {
                        run_native_vs_vm(nokymac, &src_file, &workdir, lang, max_steps, timeout)
                    }
                }
            }
        }
        _ => SandboxOutput {
            status: 404,
            body_json: "{\"ok\":false,\"error\":\"unknown_action\"}".into(),
        },
    };

    let _ = fs::remove_dir_all(&workdir);
    out
}

fn run_simple_json(
    nokymac: &Path,
    args: &[&str],
    workdir: &Path,
    lang: &str,
    timeout: Duration,
) -> SandboxOutput {
    match run_with_timeout(nokymac, args, workdir, lang, timeout) {
        Ok(r) if r.timed_out => SandboxOutput {
            status: 200,
            body_json: "{\"ok\":false,\"error\":\"timeout\"}".into(),
        },
        Ok(r) => {
            let raw = r.stdout.trim();
            let out_field = if !raw.is_empty() && json::parse(raw).is_ok() {
                raw.to_string()
            } else {
                let txt = if !raw.is_empty() { raw } else { r.stderr.trim() };
                json::escape_str(txt)
            };
            SandboxOutput {
                status: 200,
                body_json: format!(
                    "{{\"ok\":{},\"elapsed_ms\":{:.2},\"output\":{}}}",
                    r.success, r.elapsed_ms, out_field
                ),
            }
        }
        Err(e) => SandboxOutput {
            status: 500,
            body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
        },
    }
}

fn run_simple_text(
    nokymac: &Path,
    args: &[&str],
    workdir: &Path,
    lang: &str,
    timeout: Duration,
) -> SandboxOutput {
    match run_with_timeout(nokymac, args, workdir, lang, timeout) {
        Ok(r) if r.timed_out => SandboxOutput {
            status: 200,
            body_json: "{\"ok\":false,\"error\":\"timeout\"}".into(),
        },
        Ok(r) => {
            let text = if r.success { r.stdout } else { format!("{}{}", r.stdout, r.stderr) };
            SandboxOutput {
                status: 200,
                body_json: format!(
                    "{{\"ok\":{},\"elapsed_ms\":{:.2},\"output\":{}}}",
                    r.success,
                    r.elapsed_ms,
                    json::escape_str(&text)
                ),
            }
        }
        Err(e) => SandboxOutput {
            status: 500,
            body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
        },
    }
}

fn run_native_vs_vm(
    nokymac: &Path,
    src_file: &Path,
    workdir: &Path,
    lang: &str,
    max_steps: u64,
    timeout: Duration,
) -> SandboxOutput {
    let bin_path = workdir.join("prog_native");
    let build = match run_with_timeout(
        nokymac,
        &[
            "--lang",
            lang,
            "build",
            "--native",
            "-o",
            bin_path.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ],
        workdir,
        lang,
        timeout,
    ) {
        Ok(r) => r,
        Err(e) => {
            return SandboxOutput {
                status: 500,
                body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
            }
        }
    };
    if build.timed_out {
        return SandboxOutput {
            status: 200,
            body_json: "{\"ok\":false,\"error\":\"timeout\"}".into(),
        };
    }
    if !build.success {
        let msg = format!("{}{}", build.stdout, build.stderr);
        return SandboxOutput {
            status: 200,
            body_json: format!(
                "{{\"ok\":false,\"compile_ms\":{:.2},\"output\":{}}}",
                build.elapsed_ms,
                json::escape_str(msg.trim())
            ),
        };
    }

    let native_run = match run_with_timeout_isolated(&bin_path, &[], workdir, lang, timeout, true) {
        Ok(r) => r,
        Err(e) => {
            return SandboxOutput {
                status: 500,
                body_json: format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e)),
            }
        }
    };
    if native_run.timed_out {
        return SandboxOutput {
            status: 200,
            body_json: "{\"ok\":false,\"error\":\"timeout\"}".into(),
        };
    }

    let steps_s = max_steps.to_string();
    let vm_run = run_with_timeout(
        nokymac,
        &[
            "--lang",
            lang,
            "run",
            "--json",
            "--max-steps",
            &steps_s,
            "--max-alloc",
            "2000000",
            src_file.to_str().unwrap(),
        ],
        workdir,
        lang,
        timeout,
    );

    let (vm_ms, vm_json) = match vm_run {
        Ok(r) if !r.timed_out => {
            let parsed_ms = json::parse(r.stdout.trim())
                .ok()
                .and_then(|v| v.get("elapsed_us").and_then(|e| e.as_u64()))
                .map(|us| (us as f64) / 1000.0)
                .unwrap_or(r.elapsed_ms);
            let raw = r.stdout.trim();
            let vj = if json::parse(raw).is_ok() {
                raw.to_string()
            } else {
                json::escape_str(raw)
            };
            (parsed_ms, vj)
        }
        _ => (0.0, "null".into()),
    };

    SandboxOutput {
        status: 200,
        body_json: format!(
            "{{\"ok\":{},\"compile_ms\":{:.2},\"run_ms\":{:.2},\"vm_ms\":{:.2},\"stdout\":{},\"vm_output\":{}}}",
            native_run.success,
            build.elapsed_ms,
            native_run.elapsed_ms,
            vm_ms,
            json::escape_str(native_run.stdout.trim()),
            vm_json
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_with_timeout_streams_large_output_without_deadlock() {
        let dir = fresh_temp_dir("pipe_stream").unwrap();
        // Emit 300 KiB (> 64 KiB pipe buffer and > 256 KiB MAX_OUTPUT_BYTES)
        let res = run_with_timeout(
            Path::new("sh"),
            &["-c", "head -c 307200 /dev/zero | tr '\\0' 'A'"],
            &dir,
            "en",
            Duration::from_secs(5),
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            res.success,
            "expected large stdout stream to finish cleanly; stderr={:?}",
            res.stderr
        );
        assert!(!res.timed_out);
        assert_eq!(res.stdout.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn test_run_with_timeout_streams_simultaneous_stdout_and_stderr_without_deadlock() {
        let dir = fresh_temp_dir("pipe_both").unwrap();
        // Emit > 256 KiB to BOTH stdout and stderr concurrently so either pipe would deadlock
        // if reader threads were not draining both streams simultaneously.
        let res = run_with_timeout(
            Path::new("sh"),
            &[
                "-c",
                "(head -c 307200 /dev/zero | tr '\\0' 'O') & (head -c 307200 /dev/zero | tr '\\0' 'E' >&2) & wait",
            ],
            &dir,
            "en",
            Duration::from_secs(5),
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            res.success,
            "expected simultaneous stdout+stderr streaming to succeed; stderr_len={}",
            res.stderr.len()
        );
        assert!(!res.timed_out);
        assert_eq!(res.stdout.len(), MAX_OUTPUT_BYTES);
        assert_eq!(res.stderr.len(), MAX_OUTPUT_BYTES);
        assert!(res.stdout.bytes().all(|b| b == b'O'));
        assert!(res.stderr.bytes().all(|b| b == b'E'));
    }

    #[test]
    fn test_run_with_timeout_kills_process_group_on_timeout() {
        let dir = fresh_temp_dir("pgid_kill").unwrap();
        let started = Instant::now();
        // Spawn a background grandchild holding stdout/stderr open for 30s.
        // If only the immediate child were killed (without -pgid SIGKILL), joining the
        // stdout/stderr reader threads would hang for 30s until the grandchild exited.
        let res = run_with_timeout(
            Path::new("sh"),
            &["-c", "sleep 30 & wait"],
            &dir,
            "en",
            Duration::from_millis(200),
        )
        .unwrap();
        let elapsed = started.elapsed();
        let _ = fs::remove_dir_all(&dir);
        assert!(res.timed_out, "expected command to time out");
        assert!(!res.success, "timed-out command must not report success");
        assert!(
            elapsed < Duration::from_secs(3),
            "process-group kill should reap grandchild promptly, took {:?}",
            elapsed
        );
    }
}
