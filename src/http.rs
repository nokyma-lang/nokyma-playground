//! Hardened zero-dependency HTTP/1.1 request parser (RFC 9112), response writer,
//! per-IP token-bucket rate limiter, and PetShop reverse proxy client (Phase 17.3).

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum accepted HTTP request body size (128 KiB).
pub const MAX_BODY_BYTES: usize = 128 * 1024;
/// Maximum accepted length of a single HTTP request/header line (8 KiB).
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
/// Maximum total size of all HTTP headers combined (32 KiB).
pub const MAX_TOTAL_HEADER_BYTES: usize = 32 * 1024;
/// Maximum number of HTTP headers per request.
pub const MAX_HEADERS: usize = 64;
/// Total wall-clock deadline to receive an entire HTTP request (defeats slowloris).
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// Thread-safe per-IP token-bucket rate limiter (prevents single-IP flood DoS).
pub struct IpRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl IpRateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.buckets.lock() else {
            return false;
        };
        if guard.len() > 8192 {
            // Bound memory under IP spoofing / distributed scan
            guard.retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(120));
        }
        let entry = guard.entry(ip).or_insert((self.capacity, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.refill_per_sec).min(self.capacity);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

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

fn read_chunked_body<R: BufRead>(reader: &mut R, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "chunked body deadline exceeded",
            ));
        }
        let size_line = read_bounded_line(reader, 256)?;
        if size_line.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunked stream",
            ));
        }
        let size_hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_hex.is_empty() || size_hex.len() > 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size",
            ));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-hex chunk size")
        })?;
        if chunk_len == 0 {
            // Drain optional trailer lines until empty line (capped to 16 trailers)
            for _ in 0..16 {
                let trailer = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)?;
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked request body exceeds 128 KiB limit",
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..])?;
        // Each chunk must be terminated by CRLF
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
    }
    Ok(out)
}

/// Parses an HTTP/1.1 request from any `BufRead` with RFC 9112 chunked support,
/// anti-smuggling checks, header caps, and absolute wall-clock deadline.
pub fn parse_request_from_reader<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
) -> io::Result<HttpRequest> {
    let req_line = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)?;
    if req_line.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty request"));
    }
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut total_hdr_bytes = req_line.len();
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request header deadline exceeded",
            ));
        }
        let line = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)?;
        if line.is_empty() {
            break;
        }
        total_hdr_bytes = total_hdr_bytes.saturating_add(line.len());
        if total_hdr_bytes > MAX_TOTAL_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "total HTTP headers exceed 32 KiB limit",
            ));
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
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                if let Some(prev) = headers.get(&key) {
                    if prev != &val {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "conflicting duplicate Content-Length headers",
                        ));
                    }
                }
            }
            headers.insert(key, val);
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|te| te.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    if is_chunked && headers.contains_key("content-length") {
        // RFC 9112 §6.3: reject TE + CL smuggling
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "both Transfer-Encoding and Content-Length present",
        ));
    }

    let body = if is_chunked {
        read_chunked_body(reader, deadline)?
    } else {
        let content_len = match headers.get("content-length") {
            Some(v) => v.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
            })?,
            None => 0,
        };
        if content_len > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body exceeds 128 KiB limit",
            ));
        }
        let mut buf = vec![0u8; content_len];
        if content_len > 0 {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request body deadline exceeded",
                ));
            }
            reader.read_exact(&mut buf)?;
        }
        buf
    };

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// Reads one HTTP/1.1 request from `stream` with bounded lines, headers, body, and total deadline.
pub fn read_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let _ = stream.set_read_timeout(Some(REQUEST_DEADLINE));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    parse_request_from_reader(&mut reader, deadline)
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
        429 => "Too Many Requests",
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::Ipv4Addr;

    #[test]
    fn test_http11_chunked_encoding_and_smuggling_rejection() {
        let raw = b"POST /api/lang/run HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cur = Cursor::new(&raw[..]);
        let req = parse_request_from_reader(&mut cur, Instant::now() + Duration::from_secs(5))
            .expect("valid chunked request");
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/api/lang/run");
        assert_eq!(req.body, b"hello world");

        // Reject TE + Content-Length request smuggling (RFC 9112 §6.3)
        let smuggle = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        let mut cur2 = Cursor::new(&smuggle[..]);
        assert!(parse_request_from_reader(&mut cur2, Instant::now() + Duration::from_secs(5)).is_err());

        // Reject conflicting duplicate Content-Length
        let dup_cl = b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello";
        let mut cur3 = Cursor::new(&dup_cl[..]);
        assert!(parse_request_from_reader(&mut cur3, Instant::now() + Duration::from_secs(5)).is_err());
    }

    #[test]
    fn test_per_ip_token_bucket_rate_limiter() {
        let rl = IpRateLimiter::new(3.0, 0.0);
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(rl.allow(ip));
        assert!(rl.allow(ip));
        assert!(rl.allow(ip));
        assert!(!rl.allow(ip), "4th request in burst must be rate-limited");
    }

    #[test]
    fn test_http11_parser_fuzz_100k_inputs_zero_panics() {
        let mut rng: u64 = 0xdead_beef_cafe_babe;
        let next = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        for _ in 0..100_000 {
            let len = (next(&mut rng) % 96) as usize;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = (next(&mut rng) & 0xff) as u8;
            }
            let mut cur = Cursor::new(&buf[..]);
            let _ = parse_request_from_reader(&mut cur, deadline);
        }
    }
}
