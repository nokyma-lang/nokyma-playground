//! Hardened zero-dependency HTTP/1.1 request parser (RFC 9112), response writer,
//! bounded LRU+TTL per-IP token-bucket rate limiter, and PetShop reverse proxy client
//! (Phase 17.3 / Phase 23 Gate B).

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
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
/// Maximum number of HTTP trailer lines after a `0\r\n` chunk.
pub const MAX_TRAILERS: usize = 16;
/// Total wall-clock deadline to receive an entire HTTP request (defeats slowloris).
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Default hard maximum number of tracked client IPs in [`IpRateLimiter`].
pub const DEFAULT_RATE_LIMIT_MAX_ENTRIES: usize = 8192;
/// Default idle TTL for tracked client IPs in [`IpRateLimiter`].
pub const DEFAULT_RATE_LIMIT_TTL: Duration = Duration::from_secs(120);

struct BucketEntry {
    tokens: f64,
    last_refill: Instant,
    last_seq: u64,
}

struct RateLimiterState {
    buckets: HashMap<IpAddr, BucketEntry>,
    lru: BTreeMap<u64, IpAddr>,
    seq: u64,
}

/// Thread-safe per-IP token-bucket rate limiter with hard LRU + TTL memory cap
/// (prevents both single-IP flood DoS and distributed IP-rotation OOM).
pub struct IpRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_entries: usize,
    ttl: Duration,
    state: Mutex<RateLimiterState>,
}

impl IpRateLimiter {
    /// Creates a rate limiter with the default hard cap (8,192 IPs) and 120s idle TTL.
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self::with_limits(
            capacity,
            refill_per_sec,
            DEFAULT_RATE_LIMIT_MAX_ENTRIES,
            DEFAULT_RATE_LIMIT_TTL,
        )
    }

    /// Creates a rate limiter with explicit `max_entries` LRU capacity and `ttl`.
    pub fn with_limits(
        capacity: f64,
        refill_per_sec: f64,
        max_entries: usize,
        ttl: Duration,
    ) -> Self {
        Self {
            capacity,
            refill_per_sec,
            max_entries: max_entries.max(1),
            ttl,
            state: Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
                lru: BTreeMap::new(),
                seq: 0,
            }),
        }
    }

    /// Returns the current number of tracked IP buckets (always `<= max_entries`).
    pub fn len(&self) -> usize {
        self.state.lock().map(|g| g.buckets.len()).unwrap_or(0)
    }

    /// Returns true if no IP buckets are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured hard maximum number of tracked IP buckets.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Checks and consumes one token for `ip`, evicting expired TTL and LRU entries first.
    pub fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut state) = self.state.lock() else {
            return false;
        };

        // 1. Evict expired entries from the oldest end of the LRU index (amortized O(1)).
        while let Some((&oldest_seq, &oldest_ip)) = state.lru.iter().next() {
            let expired = state
                .buckets
                .get(&oldest_ip)
                .map(|b| now.saturating_duration_since(b.last_refill) >= self.ttl)
                .unwrap_or(true);
            if expired {
                state.lru.remove(&oldest_seq);
                state.buckets.remove(&oldest_ip);
            } else {
                break;
            }
        }

        // 2. Allocate next monotonic LRU sequence number.
        state.seq = state.seq.wrapping_add(1);
        let new_seq = state.seq;

        if let Some(entry) = state.buckets.get_mut(&ip) {
            let old_seq = entry.last_seq;
            let elapsed = now
                .saturating_duration_since(entry.last_refill)
                .as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            entry.last_refill = now;
            entry.last_seq = new_seq;
            let allowed = if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                true
            } else {
                false
            };
            state.lru.remove(&old_seq);
            state.lru.insert(new_seq, ip);
            return allowed;
        }

        // 3. Hard LRU bound: evict least-recently-used IP(s) before inserting a new IP.
        while state.buckets.len() >= self.max_entries {
            if let Some((_, victim_ip)) = state.lru.pop_first() {
                state.buckets.remove(&victim_ip);
            } else {
                state.buckets.clear();
                break;
            }
        }

        let allowed = self.capacity >= 1.0;
        let initial_tokens = if allowed {
            self.capacity - 1.0
        } else {
            self.capacity
        };
        state.buckets.insert(
            ip,
            BucketEntry {
                tokens: initial_tokens,
                last_refill: now,
                last_seq: new_seq,
            },
        );
        state.lru.insert(new_seq, ip);
        allowed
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
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(|s| s.as_str())
    }
}

/// `Read` adapter over `TcpStream` that recomputes and applies the true remaining
/// [`REQUEST_DEADLINE`] as `SO_RCVTIMEO` before every underlying socket read,
/// preventing Slowloris trickle attacks from resetting the timeout.
struct DeadlineTcpReader {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineTcpReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let now = Instant::now();
        let Some(remaining) = self.deadline.checked_duration_since(now) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        // Clamp to at least 1ms because Linux treats 0s SO_RCVTIMEO as infinite timeout.
        let sock_timeout = remaining.max(Duration::from_millis(1));
        self.stream.set_read_timeout(Some(sock_timeout))?;
        match self.stream.read(buf) {
            Ok(n) => Ok(n),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request deadline exceeded",
                ))
            }
            Err(e) => Err(e),
        }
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

/// Strictly validates an RFC 9112 `Transfer-Encoding` header value.
/// Only a single `chunked` transfer coding is accepted; unknown codings,
/// empty list items, or duplicates are rejected with `InvalidData`.
fn parse_strict_transfer_encoding(value: &str) -> io::Result<()> {
    let mut codings = Vec::new();
    for part in value.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty coding in Transfer-Encoding header",
            ));
        }
        codings.push(token.to_ascii_lowercase());
    }
    if codings.len() != 1 || codings[0] != "chunked" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported or duplicate Transfer-Encoding coding",
        ));
    }
    Ok(())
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
        if size_line.is_empty() || !size_line.ends_with('\n') {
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
        if size_hex.is_empty()
            || size_hex.len() > 8
            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size",
            ));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-hex chunk size"))?;
        if chunk_len == 0 {
            // RFC 9112 §7.1: consume optional trailer-section (max 16 trailers) and REQUIRE
            // the terminating empty line (`\r\n`).
            let mut terminated = false;
            let mut trailers_seen = 0usize;
            for _ in 0..=MAX_TRAILERS {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "chunked trailer deadline exceeded",
                    ));
                }
                let trailer = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)?;
                if trailer.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "missing terminating empty line after chunked body",
                    ));
                }
                if trailer == "\r\n" {
                    terminated = true;
                    break;
                }
                if !trailer.ends_with("\r\n") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed chunked trailer line ending",
                    ));
                }
                let trimmed = trailer.trim_end_matches("\r\n");
                if !trimmed.contains(':') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed chunked trailer field",
                    ));
                }
                trailers_seen += 1;
                if trailers_seen > MAX_TRAILERS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many chunked trailers",
                    ));
                }
            }
            if !terminated {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing terminating empty line after chunked trailers",
                ));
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

/// Parses an HTTP/1.1 request from any `BufRead` with strict RFC 9112 chunked support,
/// anti-smuggling checks, header caps, and absolute wall-clock deadline.
pub fn parse_request_from_reader<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
) -> io::Result<HttpRequest> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "request deadline exceeded",
        ));
    }
    let req_line = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)?;
    if req_line.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    }
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?;
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?;
    let version = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected extra tokens in request line",
        ));
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported HTTP version",
        ));
    }
    if !method
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !target.starts_with('/')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP method or target",
        ));
    }
    let method = method.to_string();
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
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Content-Length header",
                    ));
                }
                if let Some(prev) = headers.get(&key)
                    && prev != &val
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting duplicate Content-Length headers",
                    ));
                }
            } else if key == "transfer-encoding" {
                if headers.contains_key(&key) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Transfer-Encoding header",
                    ));
                }
                parse_strict_transfer_encoding(&val)?;
            }
            headers.insert(key, val);
        }
    }

    let is_chunked = headers.contains_key("transfer-encoding");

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

/// Reads one HTTP/1.1 request from `stream` with bounded lines, headers, body, and
/// true per-read enforcement of [`REQUEST_DEADLINE`].
pub fn read_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    read_request_with_deadline(stream, REQUEST_DEADLINE)
}

/// Reads one HTTP/1.1 request from `stream` with an explicit total wall-clock `timeout`.
pub fn read_request_with_deadline(
    stream: &mut TcpStream,
    timeout: Duration,
) -> io::Result<HttpRequest> {
    let deadline = Instant::now() + timeout;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let deadline_reader = DeadlineTcpReader {
        stream: stream.try_clone()?,
        deadline,
    };
    let mut reader = BufReader::new(deadline_reader);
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
        408 => "Request Timeout",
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

const MAX_PROXY_BODY_BYTES: usize = 2 * 1024 * 1024;
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub fn parse_host_port(base_url: &str) -> Result<String, String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('@')
    {
        return Err("invalid upstream URL".to_string());
    }
    if trimmed.starts_with("https://") {
        return Err("https:// upstream is not supported by the plain HTTP proxy".to_string());
    }
    let stripped = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.contains("://") {
        return Err("unsupported upstream scheme".to_string());
    } else {
        trimmed
    };
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    if host_port.is_empty() {
        return Err("empty upstream host".to_string());
    }
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (addr, rest) = after_bracket
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 literal in upstream URL".to_string())?;
        if addr.is_empty() || addr.parse::<IpAddr>().is_err() {
            return Err("invalid IPv6 address in upstream URL".to_string());
        }
        if rest.is_empty() {
            Ok(format!("[{}]:80", addr))
        } else if let Some(port) = rest.strip_prefix(':') {
            port.parse::<u16>()
                .map(|p| format!("[{}]:{}", addr, p))
                .map_err(|_| "invalid port in upstream URL".to_string())
        } else {
            Err("invalid IPv6 host:port in upstream URL".to_string())
        }
    } else if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err("invalid host:port in upstream URL".to_string());
        }
        Ok(format!("{}:{}", host, port))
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
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || query.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid proxy request line component".to_string());
    }
    let hp = parse_host_port(base_url)?;
    let started = Instant::now();
    let sock_addr = hp
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve upstream '{}': {}", hp, e))?
        .next()
        .ok_or_else(|| format!("upstream '{}' resolved to no addresses", hp))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, PROXY_CONNECT_TIMEOUT)
        .map_err(|e| format!("failed to connect to upstream '{}': {}", hp, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));

    let target = if query.is_empty() {
        path.to_string()
    } else {
        format!("{}?{}", path, query)
    };
    let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, target, hp);
    if let Some(t) = token
        && !t.is_empty()
    {
        req.push_str(&format!(
            "X-Nokyma-Token: {}\r\n",
            t.replace(['\r', '\n'], "")
        ));
    }
    if let Some(al) = accept_language
        && !al.is_empty()
    {
        req.push_str(&format!(
            "Accept-Language: {}\r\n",
            al.replace(['\r', '\n'], "")
        ));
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
    let status_line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)
        .map_err(|e| format!("upstream read error: {}", e))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed upstream HTTP status".to_string())?;

    let mut content_len: Option<usize> = None;
    let mut content_type = "application/json".to_string();
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)
            .map_err(|e| format!("upstream header read error: {}", e))?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err("too many upstream headers".to_string());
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
        let capped = len.min(MAX_PROXY_BODY_BYTES);
        resp_body.resize(capped, 0);
        reader
            .read_exact(&mut resp_body)
            .map_err(|e| format!("upstream body read error: {}", e))?;
    } else {
        let mut limited = reader.take((MAX_PROXY_BODY_BYTES + 1) as u64);
        limited
            .read_to_end(&mut resp_body)
            .map_err(|e| format!("upstream body read error: {}", e))?;
        if resp_body.len() > MAX_PROXY_BODY_BYTES {
            resp_body.truncate(MAX_PROXY_BODY_BYTES);
        }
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
        let smuggle =
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        let mut cur2 = Cursor::new(&smuggle[..]);
        assert!(
            parse_request_from_reader(&mut cur2, Instant::now() + Duration::from_secs(5)).is_err()
        );

        // Reject conflicting duplicate Content-Length
        let dup_cl = b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello";
        let mut cur3 = Cursor::new(&dup_cl[..]);
        assert!(
            parse_request_from_reader(&mut cur3, Instant::now() + Duration::from_secs(5)).is_err()
        );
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
