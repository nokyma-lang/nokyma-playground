//! # `nokyma-playground` — Web Playground, Sandboxed Compiler API & PetShop Reverse Proxy
//!
//! Zero-dependency HTTP/1.1 server exposing:
//! - An embedded 8-language web UI (`PetShop Live`, `Scenario Runner`, `Language Lab`, `i18n Studio`).
//! - A sandboxed subprocess API (`/api/lang/*`) for `nokymac` with capability audit, wall-clock
//!   timeouts, and Native AOT vs Bytecode VM benchmarking.
//! - A read-only reverse proxy (`/api/petshop/*`) forwarding `Accept-Language` for public `GET` routes.

pub mod assets;
pub mod http;
pub mod isolation;
pub mod json;
pub mod sandbox;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Configuration for starting a [`PlaygroundHandle`] instance.
#[derive(Debug, Clone)]
pub struct PlaygroundConfig {
    pub bind: String,
    pub nokymac_bin: PathBuf,
    pub petshop_url: String,
    pub web_dir: Option<PathBuf>,
    pub timeout: Duration,
    pub max_concurrency: usize,
}

impl Default for PlaygroundConfig {
    fn default() -> Self {
        let bind = std::env::var("PLAYGROUND_BIND").unwrap_or_else(|_| {
            if let Ok(port) = std::env::var("PORT") {
                format!("0.0.0.0:{}", port)
            } else {
                "127.0.0.1:8090".into()
            }
        });
        Self {
            bind,
            nokymac_bin: PathBuf::from(
                std::env::var("NOKYMAC_BIN").unwrap_or_else(|_| "nokymac".into()),
            ),
            petshop_url: std::env::var("PETSHOP_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into()),
            web_dir: None,
            timeout: Duration::from_secs(5),
            max_concurrency: 32,
        }
    }
}

/// Checks whether a `(method, path)` pair is allowed through `/api/petshop` in public read-only mode.
pub fn is_petshop_route_allowed(method: &str, path: &str) -> bool {
    if method != "GET" {
        return false;
    }
    if path == "/health" || path == "/pets" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/pets/") {
        if rest.is_empty() || rest.contains("..") {
            return false;
        }
        if !rest.contains('/') {
            return true;
        }
        if let Some((id, tail)) = rest.split_once('/') {
            return !id.is_empty() && tail == "quote";
        }
    }
    false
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
    let limiter = Arc::new(http::IpRateLimiter::new(60.0, 2.0));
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
            if let Ok(peer) = stream.peer_addr()
                && !limiter.allow(peer.ip())
            {
                let _ = http::write_response(
                    &mut stream,
                    429,
                    "application/json",
                    &[],
                    b"{\"ok\":false,\"error\":\"rate_limit_exceeded\"}",
                );
                continue;
            }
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
        if !stop_bg.load(Ordering::SeqCst) {
            eprintln!("[nokyma-playground] accept loop exited unexpectedly");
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
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            let _ = http::write_response(
                stream,
                408,
                "application/json",
                &[],
                b"{\"ok\":false,\"error\":\"request_timeout\"}",
            );
            return;
        }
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
        let native_ok = sandbox::native_execution_enabled() && sandbox::native_compiler_available();
        let body = format!(
            "{{\"version\":\"{}\",\"langs\":[\"en\",\"es\",\"fr\",\"de\",\"pt\",\"it\",\"ja\",\"zh\"],\"snippets\":{},\"petshop\":{{\"url\":{},\"reachable\":{},\"read_only_proxy\":true}},\"native_available\":{}}}",
            env!("CARGO_PKG_VERSION"),
            assets::snippets_json(),
            json::escape_str(&cfg.petshop_url),
            reachable,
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
        let ops = parsed.get("ops").and_then(|v| v.as_str());

        let out = sandbox::handle_lang_action_with_ops(
            &cfg.nokymac_bin,
            action,
            source,
            lang,
            max_steps,
            code,
            ops,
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
        if req.header("x-nokyma-token") == Some("__server__") {
            let _ = http::write_response(
                stream,
                403,
                "application/json",
                &[],
                b"{\"ok\":false,\"error\":\"server_token_injection_removed\"}",
            );
            return;
        }
        if !is_petshop_route_allowed(&req.method, upstream_path) {
            let _ = http::write_response(
                stream,
                403,
                "application/json",
                &[],
                b"{\"ok\":false,\"error\":\"route_not_allowed_in_playground\"}",
            );
            return;
        }
        let client_tok = req.header("x-nokyma-token");
        let accept_lang = req.header("accept-language");
        match http::proxy_request(
            &cfg.petshop_url,
            &req.method,
            upstream_path,
            &req.query,
            client_tok,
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

    if req.method == "GET"
        && let Some((ct, bytes)) = assets::load_static_asset(&req.path, cfg.web_dir.as_deref())
    {
        let _ = http::write_response(stream, 200, ct, &[], &bytes);
        return;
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
    fn test_sandbox_capability_policy_fail_closed_and_path_traversal() {
        let pure =
            json::parse(r#"{"capabilities_required":[],"capabilities_minted":["ClockCap"]}"#)
                .unwrap();
        assert!(sandbox::check_manifest_capabilities(&pure).is_ok());

        let bad =
            json::parse(r#"{"capabilities_required":[],"capabilities_minted":["FsCap","NetCap"]}"#)
                .unwrap();
        let err = sandbox::check_manifest_capabilities(&bad).unwrap_err();
        assert_eq!(err, vec!["FsCap".to_string(), "NetCap".to_string()]);

        // Fail-closed on missing capability arrays
        let missing = json::parse(r#"{"capabilities_required":[]}"#).unwrap();
        assert!(sandbox::check_manifest_capabilities(&missing).is_err());

        let empty_obj = json::parse(r#"{}"#).unwrap();
        assert!(sandbox::check_manifest_capabilities(&empty_obj).is_err());

        // Native action disabled by default
        let native_resp = sandbox::handle_lang_action(
            std::path::Path::new("nokymac"),
            "native",
            "fn main() -> Int { return 0 }",
            "en",
            1000,
            None,
            Duration::from_secs(2),
        );
        assert_eq!(native_resp.status, 403);
        assert!(
            native_resp
                .body_json
                .contains("native_disabled_in_public_sandbox")
        );

        assert!(assets::load_static_asset("/../Cargo.toml", None).is_none());
        assert!(assets::load_static_asset("/", None).is_some());
    }

    #[test]
    fn test_playground_static_security_headers_and_petshop_allowlist() {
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

        let handle = start(PlaygroundConfig {
            bind: "127.0.0.1:0".into(),
            petshop_url: format!("http://{}", up_addr),
            ..PlaygroundConfig::default()
        })
        .unwrap();

        let send_raw = |raw: &[u8]| -> String {
            let mut s = TcpStream::connect(handle.local_addr()).unwrap();
            s.write_all(raw).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Static index.html includes CSP & security headers
        let out1 = send_raw(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert!(out1.contains("200 OK"));
        assert!(out1.contains("Nokyma Playground"));
        assert!(out1.contains("X-Content-Type-Options: nosniff"));
        assert!(out1.contains("X-Frame-Options: DENY"));
        assert!(out1.contains("Content-Security-Policy:"));

        // 2. __server__ token injection is strictly rejected with 403
        let out2 = send_raw(
            b"GET /api/petshop/pets HTTP/1.1\r\nHost: localhost\r\nX-Nokyma-Token: __server__\r\nConnection: close\r\n\r\n",
        );
        assert!(out2.contains("403 Forbidden"), "got: {}", out2);
        assert!(
            out2.contains("server_token_injection_removed"),
            "got: {}",
            out2
        );

        // 3. Disallowed routes (DELETE, POST, /admin/stats, /__shutdown) rejected with 403
        for req in [
            b"DELETE /api/petshop/pets/pet-1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice(),
            b"POST /api/petshop/pets HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".as_slice(),
            b"GET /api/petshop/admin/stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice(),
            b"GET /api/petshop/__shutdown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice(),
        ] {
            let resp = send_raw(req);
            assert!(resp.contains("403 Forbidden"), "expected 403, got: {}", resp);
            assert!(resp.contains("route_not_allowed_in_playground"), "got: {}", resp);
        }

        // 4. RFC 9112 chunked transfer-encoding supported, while TE+CL smuggling is rejected with 400
        let out_smuggle = send_raw(
            b"POST /api/lang/check HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
        );
        assert!(
            out_smuggle.contains("400 Bad Request"),
            "got: {}",
            out_smuggle
        );

        // 5. Allowed read-only route (GET /api/petshop/pets) proxies cleanly without token injection
        let out_ok = send_raw(
            b"GET /api/petshop/pets HTTP/1.1\r\nHost: localhost\r\nAccept-Language: es\r\nConnection: close\r\n\r\n",
        );
        assert!(out_ok.contains("200 OK"), "got: {}", out_ok);
        assert!(out_ok.contains("X-Upstream-Elapsed-Us:"), "got: {}", out_ok);
        assert!(out_ok.contains("\"tok\":\"\""), "got: {}", out_ok);
        assert!(out_ok.contains("\"lang\":\"es\""), "got: {}", out_ok);

        handle.shutdown();
        let _ = up_thread.join();
    }

    #[test]
    fn test_nokyma_doc_portal_served_at_docs_route() {
        let (ct, bytes) =
            assets::load_static_asset("/docs/", None).expect("/docs/ must resolve to docs.html");
        assert!(ct.starts_with("text/html"));
        let html = String::from_utf8_lossy(&bytes);
        assert!(html.contains("nokyma-doc"));
        assert!(html.contains("Open in Playground"));
    }
}
