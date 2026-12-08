//! Minimal std-only HTTP/1.1 request parser, response writer, and PetShop reverse proxy client.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Maximum accepted HTTP request body size (128 KiB).
pub const MAX_BODY_BYTES: usize = 128 * 1024;
/// Maximum accepted length of a single HTTP request/header line (8 KiB).
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Maximum number of HTTP headers per request.
pub const MAX_HEADERS: usize = 64;
/// Total wall-clock deadline to receive an entire HTTP request (defeats slowloris).
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// Parsed incoming HTTP/1.1 request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((limit + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP header line exceeds 8 KiB limit",
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Reads one HTTP/1.1 request from `stream` with bounded lines, headers, body, and total deadline.
pub fn read_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let _ = stream.set_read_timeout(Some(REQUEST_DEADLINE));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let req_line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)?;
    if req_line.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty request"));
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers = BTreeMap::new();
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request header deadline exceeded",
            ));
        }
        let line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)?;
        if line.is_empty() {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many HTTP headers",
            ));
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if let Some(te) = headers.get("transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "chunked transfer-encoding is not supported",
            ));
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body exceeds 128 KiB limit",
        ));
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request body deadline exceeded",
            ));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        reader.read_exact(&mut body)?;
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// Writes an HTTP/1.1 response with standard security headers and optional extra headers.
pub fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-cache\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'\r\n\
         Connection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Upstream proxy response.
#[derive(Debug, Clone)]
pub struct ProxyResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub elapsed_us: u128,
}

fn parse_host_port(base_url: &str) -> Result<String, String> {
    let stripped = base_url
        .trim()
        .strip_prefix("http://")
        .unwrap_or(base_url.trim());
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    if host_port.contains(':') {
        Ok(host_port.to_string())
    } else {
        Ok(format!("{}:80", host_port))
    }
}

/// Checks whether the upstream PetShop server responds to `GET /health`.
pub fn check_upstream_reachable(base_url: &str) -> bool {
    let Ok(hp) = parse_host_port(base_url) else {
        return false;
    };
    proxy_request(&hp, "GET", "/health", "", None, None, &[])
        .map(|r| r.status == 200)
        .unwrap_or(false)
}

/// Forwards an HTTP/1.1 request to an upstream `host:port` (such as the Nokyma PetShop API).
pub fn proxy_request(
    base_url: &str,
    method: &str,
    path: &str,
    query: &str,
    token: Option<&str>,
    accept_language: Option<&str>,
    body: &[u8],
) -> Result<ProxyResponse, String> {
    let hp = parse_host_port(base_url)?;
    let started = Instant::now();
    let mut stream = TcpStream::connect(&hp)
        .map_err(|e| format!("failed to connect to upstream '{}': {}", hp, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));

    let target = if query.is_empty() {
        path.to_string()
    } else {
        format!("{}?{}", path, query)
    };
    let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, target, hp);
    if let Some(t) = token {
        if !t.is_empty() {
            req.push_str(&format!(
                "X-Nokyma-Token: {}\r\n",
                t.replace(['\r', '\n'], "")
            ));
        }
    }
    if let Some(al) = accept_language {
        if !al.is_empty() {
            req.push_str(&format!(
                "Accept-Language: {}\r\n",
                al.replace(['\r', '\n'], "")
            ));
        }
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));

    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("upstream write error: {}", e))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("upstream read error: {}", e))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed upstream HTTP status".to_string())?;

    let mut content_len: Option<usize> = None;
    let mut content_type = "application/json".to_string();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            }
        }
    }

    let mut resp_body = Vec::new();
    if let Some(len) = content_len {
        let capped = len.min(2 * 1024 * 1024);
        resp_body.resize(capped, 0);
        reader
            .read_exact(&mut resp_body)
            .map_err(|e| format!("upstream body read error: {}", e))?;
    } else {
        let _ = reader.read_to_end(&mut resp_body);
    }

    Ok(ProxyResponse {
        status,
        content_type,
        body: resp_body,
        elapsed_us: started.elapsed().as_micros(),
    })
}
