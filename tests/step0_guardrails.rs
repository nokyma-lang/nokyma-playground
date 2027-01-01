use nokyma_playground::assets::SNIPPETS;
use nokyma_playground::http::{parse_host_port, proxy_request, read_request};
use nokyma_playground::sandbox::handle_lang_action;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use std::time::Duration;

fn feed_read_request(raw: &'static [u8]) -> std::io::Result<nokyma_playground::http::HttpRequest> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let writer = thread::spawn(move || {
        let mut client = TcpStream::connect(addr).unwrap();
        let _ = client.write_all(raw);
    });
    let (mut server, _) = listener.accept().unwrap();
    let res = read_request(&mut server);
    let _ = writer.join();
    res
}

#[test]
fn test_web_ui_does_not_default_to_server_token_injection() {
    let html = fs::read_to_string("web/index.html").expect("web/index.html must exist");
    let js = fs::read_to_string("web/app.js").expect("web/app.js must exist");
    assert!(
        !html.contains("value=\"server\""),
        "web/index.html must not offer removed __server__ token mode"
    );
    assert!(
        !js.contains("tokenMode.value === \"server\""),
        "web/app.js must not default to __server__ header injection"
    );
}

#[test]
fn test_dead_nsjail_cfg_is_removed() {
    assert!(
        !Path::new("sandbox/nsjail.cfg").exists(),
        "dead sandbox/nsjail.cfg leftover must stay deleted"
    );
}

#[test]
fn test_all_disk_snippets_are_registered_in_assets_rs() {
    let disk: BTreeSet<String> = fs::read_dir("snippets")
        .expect("snippets/ directory must exist")
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("nk") {
                p.file_stem().and_then(|s| s.to_str()).map(str::to_string)
            } else {
                None
            }
        })
        .collect();
    let registered: BTreeSet<String> = SNIPPETS.iter().map(|s| s.id.to_string()).collect();
    assert_eq!(
        disk, registered,
        "snippets/*.nk on disk and src/assets.rs::SNIPPETS must match 1-to-1"
    );
}

#[test]
fn test_parse_host_port_ipv6_and_scheme_validation() {
    assert_eq!(
        parse_host_port("http://127.0.0.1:8080").unwrap(),
        "127.0.0.1:8080"
    );
    assert_eq!(parse_host_port("http://[::1]:8080").unwrap(), "[::1]:8080");
    assert_eq!(parse_host_port("[::1]").unwrap(), "[::1]:80");
    assert!(parse_host_port("https://example.com").is_err());
    assert!(parse_host_port("ftp://example.com").is_err());
    assert!(parse_host_port("http://user:pass@127.0.0.1:8080").is_err());
    assert!(parse_host_port("http://127.0.0.1:8080\r\nEvil: 1").is_err());
    assert!(parse_host_port("").is_err());
}

#[test]
fn test_request_line_strict_validation() {
    let bad_requests: &[&'static [u8]] = &[
        b"GET /health\r\nHost: localhost\r\n\r\n",
        b"GET /health HTTP/2.0\r\nHost: localhost\r\n\r\n",
        b"GET /health HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n",
        b"get /health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET no-leading-slash HTTP/1.1\r\nHost: localhost\r\n\r\n",
    ];
    for raw in bad_requests {
        assert!(
            feed_read_request(raw).is_err(),
            "expected malformed request line to be rejected: {:?}",
            std::str::from_utf8(raw)
        );
    }
    let req = feed_read_request(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("valid HTTP/1.1 GET must pass");
    assert_eq!(req.method, "GET");
    assert_eq!(req.path, "/health");
}

#[test]
fn test_explain_rejects_leading_dash_flag_injection() {
    let out = handle_lang_action(
        Path::new("nokymac"),
        "explain",
        "",
        "en",
        10_000,
        Some("--help"),
        Duration::from_secs(2),
    );
    assert_eq!(out.status, 400);
    assert!(out.body_json.contains("invalid_explain_code"));
}

#[test]
fn test_proxy_caps_unbounded_body_without_content_length() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = std::io::Read::read(&mut stream, &mut buf);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n");
        let chunk = vec![b'A'; 64 * 1024];
        // Write 3 MiB without Content-Length; proxy must cap at 2 MiB
        for _ in 0..48 {
            if stream.write_all(&chunk).is_err() {
                break;
            }
        }
    });
    let resp = proxy_request(&addr.to_string(), "GET", "/pets", "", None, None, &[]).unwrap();
    let _ = handle.join();
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.body.len(),
        2 * 1024 * 1024,
        "proxy must cap responses without Content-Length at 2 MiB"
    );
}

#[test]
fn test_in_app_docs_portal_matches_pinned_compiler_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dockerfile = fs::read_to_string(root.join("Dockerfile")).expect("read Dockerfile");
    let pinned_ver = dockerfile
        .lines()
        .find_map(|l| l.strip_prefix("ARG NOKYMA_VERSION="))
        .expect("Dockerfile must pin ARG NOKYMA_VERSION")
        .trim();
    let docs_html = fs::read_to_string(root.join("web/docs.html")).expect("read web/docs.html");
    assert!(
        docs_html.contains(pinned_ver),
        "web/docs.html must reference pinned compiler version {pinned_ver}"
    );
    for forbidden in [
        "v3.0.0",
        "Edition 2027 LTS",
        "349 stdlib primitives",
        "/.well-known/agent.json",
        "/a2a/tasks/send",
    ] {
        assert!(
            !docs_html.contains(forbidden),
            "web/docs.html must not contain stale claim: {forbidden}"
        );
    }
}
