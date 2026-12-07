//! # `nokyma-playground` — Web Playground, Sandboxed Compiler API & PetShop Reverse Proxy
//!
//! Zero-dependency HTTP/1.1 server exposing:
//! - An embedded 8-language web UI (`PetShop Live`, `Scenario Runner`, `Language Lab`, `i18n Studio`).
//! - A sandboxed subprocess API (`/api/lang/*`) for `nokymac` with capability audit, wall-clock
//!   timeouts, and Native AOT vs Bytecode VM benchmarking.
//! - A reverse proxy (`/api/petshop/*`) forwarding `Accept-Language` and optional server-side
//!   `X-Nokyma-Token` substitution (`__server__`).

pub mod assets;
pub mod http;
pub mod json;
pub mod sandbox;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Configuration for starting a [`PlaygroundHandle`] instance.
#[derive(Debug, Clone)]
pub struct PlaygroundConfig {
    pub bind: String,
    pub nokymac_bin: PathBuf,
    pub petshop_url: String,
    pub token_env: String,
    pub web_dir: Option<PathBuf>,
    pub timeout: Duration,
    pub max_concurrency: usize,
}

impl Default for PlaygroundConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8090".into(),
            nokymac_bin: PathBuf::from(
                std::env::var("NOKYMAC_BIN").unwrap_or_else(|_| "nokymac".into()),
            ),
            petshop_url: std::env::var("PETSHOP_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into()),
            token_env: "PETSHOP_TOKEN".into(),
            web_dir: None,
            timeout: Duration::from_secs(5),
            max_concurrency: 32,
        }
    }
}

/// Running playground server handle supporting graceful shutdown and ephemeral port discovery.
pub struct PlaygroundHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl PlaygroundHandle {
    /// Actual bound socket address (useful when binding to `127.0.0.1:0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals the accept loop to stop and waits for it to exit.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for PlaygroundHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Starts the Nokyma Playground HTTP server in a background thread.
pub fn start(config: PlaygroundConfig) -> io::Result<PlaygroundHandle> {
    let listener = TcpListener::bind(&config.bind)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let cfg = Arc::new(config);

    let stop_bg = Arc::clone(&stop);
    let join = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = incoming else {
                continue;
            };
            if active.load(Ordering::Relaxed) >= cfg.max_concurrency {
                let _ = http::write_response(
                    &mut stream,
                    503,
                    "application/json",
                    &[],
                    b"{\"ok\":false,\"error\":\"too_many_requests\"}",
                );
                continue;
            }
            let cfg_c = Arc::clone(&cfg);
            let active_c = Arc::clone(&active);
            active_c.fetch_add(1, Ordering::Relaxed);
            thread::spawn(move || {
                handle_connection(&mut stream, &cfg_c);
                active_c.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });

    Ok(PlaygroundHandle {
        addr,
        stop,
        join: Some(join),
    })
}

fn handle_connection(stream: &mut TcpStream, cfg: &PlaygroundConfig) {
    let req = match http::read_request(stream) {
        Ok(r) => r,
        Err(_) => {
            let _ = http::write_response(
                stream,
                400,
                "application/json",
                &[],
                b"{\"ok\":false,\"error\":\"bad_request\"}",
            );
            return;
        }
    };

    if req.method == "GET" && req.path == "/api/meta" {
        let reachable = http::check_upstream_reachable(&cfg.petshop_url);
        let token_configured = std::env::var(&cfg.token_env)
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let native_ok = sandbox::native_compiler_available();
        let body = format!(
            "{{\"version\":\"{}\",\"langs\":[\"en\",\"es\",\"fr\",\"de\",\"pt\",\"it\",\"ja\",\"zh\"],\"snippets\":{},\"petshop\":{{\"url\":{},\"reachable\":{},\"token_configured\":{}}},\"native_available\":{}}}",
            env!("CARGO_PKG_VERSION"),
            assets::snippets_json(),
            json::escape_str(&cfg.petshop_url),
            reachable,
            token_configured,
            native_ok
        );
        let _ = http::write_response(stream, 200, "application/json", &[], body.as_bytes());
        return;
    }

    if let Some(action) = req.path.strip_prefix("/api/lang/") {
        if req.method != "POST" {
            let _ = http::write_response(
                stream,
                405,
                "application/json",
                &[],
                b"{\"ok\":false,\"error\":\"method_not_allowed\"}",
            );
            return;
        }
        let body_str = String::from_utf8_lossy(&req.body);
        let parsed = match json::parse(&body_str) {
            Ok(v) => v,
            Err(e) => {
                let b = format!("{{\"ok\":false,\"error\":{}}}", json::escape_str(&e));
                let _ = http::write_response(stream, 400, "application/json", &[], b.as_bytes());
                return;
            }
        };
        let source = parsed.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let lang = parsed.get("lang").and_then(|v| v.as_str()).unwrap_or("en");
        let max_steps = parsed
            .get("max_steps")
            .and_then(|v| v.as_u64())
            .unwrap_or(50_000_000)
            .min(100_000_000);
        let code = parsed.get("code").and_then(|v| v.as_str());

        let out = sandbox::handle_lang_action(
            &cfg.nokymac_bin,
            action,
            source,
            lang,
            max_steps,
            code,
            cfg.timeout,
        );
        let _ = http::write_response(
            stream,
            out.status,
            "application/json",
            &[],
            out.body_json.as_bytes(),
        );
        return;
    }

    if let Some(rest) = req.path.strip_prefix("/api/petshop") {
        let upstream_path = if rest.is_empty() { "/" } else { rest };
        if upstream_path == "/__shutdown" {
            let _ = http::write_response(
                stream,
                403,
                "application/json",
                &[],
                b"{\"error\":\"shutdown_forbidden_in_playground\"}",
            );
            return;
        }
        let client_tok = req.header("x-nokyma-token");
        let resolved_tok = match client_tok {
            Some("__server__") => std::env::var(&cfg.token_env).ok(),
            Some(other) => Some(other.to_string()),
            None => None,
        };
        let accept_lang = req.header("accept-language");
        match http::proxy_request(
            &cfg.petshop_url,
            &req.method,
            upstream_path,
            &req.query,
            resolved_tok.as_deref(),
            accept_lang,
            &req.body,
        ) {
            Ok(resp) => {
                let elapsed_s = resp.elapsed_us.to_string();
                let _ = http::write_response(
                    stream,
                    resp.status,
                    &resp.content_type,
                    &[("X-Upstream-Elapsed-Us", &elapsed_s)],
                    &resp.body,
                );
            }
            Err(_) => {
                let _ = http::write_response(
                    stream,
                    502,
                    "application/json",
                    &[],
                    b"{\"error\":\"petshop_unreachable\"}",
                );
            }
        }
        return;
    }

    if req.method == "GET" {
        if let Some((ct, bytes)) = assets::load_static_asset(&req.path, cfg.web_dir.as_deref()) {
            let _ = http::write_response(stream, 200, ct, &[], &bytes);
            return;
        }
    }

    let _ = http::write_response(
        stream,
        404,
        "application/json",
        &[],
        b"{\"error\":\"not_found\"}",
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn test_sandbox_capability_policy_and_path_traversal() {
        let pure = json::parse(r#"{"capabilities_required":[],"capabilities_minted":["ClockCap"]}"#).unwrap();
        assert!(sandbox::check_manifest_capabilities(&pure).is_ok());

        let bad = json::parse(r#"{"capabilities_required":[],"capabilities_minted":["FsCap","NetCap"]}"#).unwrap();
        let err = sandbox::check_manifest_capabilities(&bad).unwrap_err();
        assert_eq!(err, vec!["FsCap".to_string(), "NetCap".to_string()]);

        assert!(assets::load_static_asset("/../Cargo.toml", None).is_none());
        assert!(assets::load_static_asset("/", None).is_some());
    }

    #[test]
    fn test_playground_static_and_reverse_proxy_token_substitution() {
        // Fake PetShop upstream echoing received X-Nokyma-Token and Accept-Language
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let req = http::read_request(&mut s).unwrap();
                let tok = req.header("x-nokyma-token").unwrap_or("");
                let lang = req.header("accept-language").unwrap_or("");
                let body = format!("{{\"tok\":\"{}\",\"lang\":\"{}\"}}", tok, lang);
                let _ = http::write_response(&mut s, 200, "application/json", &[], body.as_bytes());
            }
        });

        let env_key = "NOKYMA_TEST_PG_TOKEN_UNIT";
        // SAFETY: unique test-only env variable
        unsafe { std::env::set_var(env_key, "secret-xyz") };

        let handle = start(PlaygroundConfig {
            bind: "127.0.0.1:0".into(),
            petshop_url: format!("http://{}", up_addr),
            token_env: env_key.into(),
            ..PlaygroundConfig::default()
        })
        .unwrap();

        // 1. Static index.html
        let mut s1 = TcpStream::connect(handle.local_addr()).unwrap();
        s1.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
        let mut out1 = String::new();
        s1.read_to_string(&mut out1).unwrap();
        assert!(out1.contains("200 OK"));
        assert!(out1.contains("Nokyma Playground"));

        // 2. Proxy with __server__ token substitution + Accept-Language
        let mut s2 = TcpStream::connect(handle.local_addr()).unwrap();
        s2.write_all(
            b"GET /api/petshop/pets HTTP/1.1\r\nHost: localhost\r\nX-Nokyma-Token: __server__\r\nAccept-Language: es\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut out2 = String::new();
        s2.read_to_string(&mut out2).unwrap();
        assert!(out2.contains("X-Upstream-Elapsed-Us:"), "got: {}", out2);
        assert!(out2.contains("\"tok\":\"secret-xyz\""), "got: {}", out2);
        assert!(out2.contains("\"lang\":\"es\""), "got: {}", out2);

        handle.shutdown();
        let _ = up_thread.join();
    }
}
