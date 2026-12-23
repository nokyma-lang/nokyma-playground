//! Minimal zero-dependency JSON parser and serializer for `nokyma-playground`.

use std::collections::BTreeMap;

/// Dynamic JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 0.0 && n.is_finite() => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(v) => Some(v),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            _ => None,
        }
    }
}

/// Escapes a string into a quoted JSON string literal (`"..."`).
pub fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parses a UTF-8 JSON document.
pub fn parse(raw: &str) -> Result<Json, String> {
    let mut p = Parser {
        s: raw.as_bytes(),
        i: 0,
    };
    let v = p.parse_val()?;
    p.skip_ws();
    if p.i != p.s.len() {
        return Err("trailing characters in JSON".into());
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn parse_val(&mut self) -> Result<Json, String> {
        self.skip_ws();
        if self.i >= self.s.len() {
            return Err("unexpected end of JSON".into());
        }
        match self.s[self.i] {
            b'"' => self.parse_str().map(Json::Str),
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b't' => self.eat(b"true").map(|_| Json::Bool(true)),
            b'f' => self.eat(b"false").map(|_| Json::Bool(false)),
            b'n' => self.eat(b"null").map(|_| Json::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => Err(format!("unexpected byte '{}' in JSON", other as char)),
        }
    }

    fn eat(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn parse_num(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.s.len()
            && matches!(
                self.s[self.i],
                b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
            )
        {
            self.i += 1;
        }
        let slice = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "invalid utf8")?;
        slice
            .parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("invalid number '{}'", slice))
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.s[self.i] != b'"' {
            return Err("expected '\"'".into());
        }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.s.len() {
            let b = self.s[self.i];
            if b == b'"' {
                self.i += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.i += 1;
                if self.i >= self.s.len() {
                    return Err("unterminated escape".into());
                }
                match self.s[self.i] {
                    b'"' => {
                        out.push('"');
                        self.i += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.i += 1;
                    }
                    b'/' => {
                        out.push('/');
                        self.i += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.i += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.i += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.i += 1;
                    }
                    b'u' => {
                        if self.i + 4 >= self.s.len() {
                            return Err("truncated \\u escape".into());
                        }
                        let hex = std::str::from_utf8(&self.s[self.i + 1..self.i + 5])
                            .map_err(|_| "utf8")?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| "hex")?;
                        if let Some(c) = char::from_u32(cp) {
                            out.push(c);
                        }
                        self.i += 5;
                    }
                    other => {
                        out.push(other as char);
                        self.i += 1;
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.s[self.i..]).map_err(|_| "utf8")?;
                let ch = s.chars().next().unwrap();
                out.push(ch);
                self.i += ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }

    fn parse_arr(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.i < self.s.len() && self.s[self.i] == b']' {
            self.i += 1;
            return Ok(Json::Arr(arr));
        }
        loop {
            arr.push(self.parse_val()?);
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b',' {
                self.i += 1;
            } else if self.i < self.s.len() && self.s[self.i] == b']' {
                self.i += 1;
                return Ok(Json::Arr(arr));
            } else {
                return Err("expected ',' or ']' in JSON array".into());
            }
        }
    }

    fn parse_obj(&mut self) -> Result<Json, String> {
        self.i += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.i < self.s.len() && self.s[self.i] == b'}' {
            self.i += 1;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.i >= self.s.len() || self.s[self.i] != b':' {
                return Err("expected ':' in JSON object".into());
            }
            self.i += 1;
            let v = self.parse_val()?;
            map.insert(k, v);
            self.skip_ws();
            if self.i < self.s.len() && self.s[self.i] == b',' {
                self.i += 1;
            } else if self.i < self.s.len() && self.s[self.i] == b'}' {
                self.i += 1;
                return Ok(Json::Obj(map));
            } else {
                return Err("expected ',' or '}' in JSON object".into());
            }
        }
    }
}
