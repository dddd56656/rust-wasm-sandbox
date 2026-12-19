//! Strict RFC 8259 JSON parser and canonical serializer (zero dependencies).
//!
//! Security properties aligned with `rust-mcp-shield`:
//! - Rejects duplicate object keys (prevents parser-differential policy bypass).
//! - Rejects trailing non-whitespace bytes after the root value.
//! - Optional UTF-8 BOM safe stripping (`allow_bom`).
//! - Enforces payload byte size and nesting depth limits.
//! - Deterministic canonical key ordering via `BTreeMap` (required for SHA-256 audit chains).

use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct ParseOptions {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub allow_bom: bool,
    pub reject_duplicate_keys: bool,
    pub reject_trailing_junk: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            allow_bom: true,
            reject_duplicate_keys: true,
            reject_trailing_junk: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn object() -> Self {
        Self::Object(BTreeMap::new())
    }

    pub fn array() -> Self {
        Self::Array(Vec::new())
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) if n.is_finite() && n.fract() == 0.0 => {
                if *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) {
                    Some(*n as i64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if n.is_finite() && n.fract() == 0.0 && *n >= 0.0 => {
                if *n <= (u64::MAX as f64) {
                    Some(*n as u64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(m) => m.get(key),
            _ => None,
        }
    }

    pub fn insert(&mut self, key: impl Into<String>, value: JsonValue) {
        if let Self::Object(m) = self {
            m.insert(key.into(), value);
        }
    }

    pub fn push(&mut self, value: JsonValue) {
        if let Self::Array(v) = self {
            v.push(value);
        }
    }

    pub fn from_str_array(items: &[String]) -> Self {
        let mut arr = Vec::with_capacity(items.len());
        for s in items {
            arr.push(Self::String(s.clone()));
        }
        Self::Array(arr)
    }

    /// Compact canonical JSON with lexicographically sorted keys.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out, false, 0);
        out
    }

    /// Pretty-printed JSON with 2-space indentation and sorted keys.
    pub fn to_json_pretty(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out, true, 0);
        out
    }

    fn write_json(&self, out: &mut String, pretty: bool, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Number(n) => {
                if !n.is_finite() {
                    out.push_str("null");
                } else if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n < 1e15 {
                    out.push_str(&(*n as i64).to_string());
                } else if n.fract() == 0.0 && *n >= 0.0 && *n < 1e18 {
                    out.push_str(&(*n as u64).to_string());
                } else {
                    out.push_str(&n.to_string());
                }
            }
            Self::String(s) => write_escaped_string(s, out),
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        push_indent(out, indent + 1);
                    }
                    item.write_json(out, pretty, indent + 1);
                }
                if pretty {
                    out.push('\n');
                    push_indent(out, indent);
                }
                out.push(']');
            }
            Self::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        push_indent(out, indent + 1);
                    }
                    write_escaped_string(k, out);
                    out.push(':');
                    if pretty {
                        out.push(' ');
                    }
                    v.write_json(out, pretty, indent + 1);
                }
                if pretty {
                    out.push('\n');
                    push_indent(out, indent);
                }
                out.push('}');
            }
        }
    }
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonErrorKind {
    PayloadTooLarge,
    DepthExceeded,
    DuplicateKey,
    TrailingJunk,
    EmptyInput,
    UnexpectedBom,
    SyntaxError,
    InvalidUnicode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub message: String,
    pub offset: usize,
}

impl JsonError {
    fn new(kind: JsonErrorKind, message: impl Into<String>, offset: usize) -> Self {
        Self {
            kind,
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at byte {}: {}", self.kind, self.offset, self.message)
    }
}

impl std::error::Error for JsonError {}

#[derive(Debug, Clone)]
pub struct ParsedJson {
    pub value: JsonValue,
    pub had_bom: bool,
}

pub fn parse_strict(input: &str) -> Result<JsonValue, JsonError> {
    parse_with_options(input, ParseOptions::default()).map(|p| p.value)
}

pub fn parse_bytes_with_options(bytes: &[u8], opts: ParseOptions) -> Result<ParsedJson, JsonError> {
    if bytes.len() > opts.max_bytes {
        return Err(JsonError::new(
            JsonErrorKind::PayloadTooLarge,
            format!("payload {} bytes exceeds max {} bytes", bytes.len(), opts.max_bytes),
            0,
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        JsonError::new(
            JsonErrorKind::InvalidUnicode,
            format!("invalid UTF-8: {}", e),
            e.valid_up_to(),
        )
    })?;
    parse_with_options(text, opts)
}

pub fn parse_with_options(input: &str, opts: ParseOptions) -> Result<ParsedJson, JsonError> {
    if input.len() > opts.max_bytes {
        return Err(JsonError::new(
            JsonErrorKind::PayloadTooLarge,
            format!("payload {} bytes exceeds max {} bytes", input.len(), opts.max_bytes),
            0,
        ));
    }

    let mut had_bom = false;
    let mut slice = input;
    if let Some(stripped) = slice.strip_prefix('\u{FEFF}') {
        if !opts.allow_bom {
            return Err(JsonError::new(
                JsonErrorKind::UnexpectedBom,
                "UTF-8 BOM is disallowed by parser options",
                0,
            ));
        }
        had_bom = true;
        slice = stripped;
        while let Some(more) = slice.strip_prefix('\u{FEFF}') {
            slice = more;
        }
    }

    let mut parser = Parser {
        bytes: slice.as_bytes(),
        pos: 0,
        opts,
    };
    parser.skip_ws();
    if parser.pos >= parser.bytes.len() {
        return Err(JsonError::new(
            JsonErrorKind::EmptyInput,
            "empty JSON payload",
            parser.pos,
        ));
    }

    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if opts.reject_trailing_junk && parser.pos < parser.bytes.len() {
        return Err(JsonError::new(
            JsonErrorKind::TrailingJunk,
            "unexpected trailing bytes after root JSON value",
            parser.pos,
        ));
    }

    Ok(ParsedJson { value, had_bom })
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    opts: ParseOptions,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > self.opts.max_depth {
            return Err(JsonError::new(
                JsonErrorKind::DepthExceeded,
                format!("JSON nesting depth exceeded {}", self.opts.max_depth),
                self.pos,
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(JsonError::new(
                JsonErrorKind::SyntaxError,
                format!("unexpected byte 0x{:02x}", c),
                self.pos,
            )),
            None => Err(JsonError::new(
                JsonErrorKind::SyntaxError,
                "unexpected end of JSON input",
                self.pos,
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError::new(
                JsonErrorKind::SyntaxError,
                "invalid literal token",
                self.pos,
            ))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(JsonError::new(
                        JsonErrorKind::SyntaxError,
                        "expected ',' or ']' in array",
                        self.pos,
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::new(
                    JsonErrorKind::SyntaxError,
                    "expected quoted object key",
                    self.pos,
                ));
            }
            let key_offset = self.pos;
            let key = self.parse_string()?;
            if self.opts.reject_duplicate_keys && !seen.insert(key.clone()) {
                return Err(JsonError::new(
                    JsonErrorKind::DuplicateKey,
                    format!("duplicate JSON object key '{}'", key),
                    key_offset,
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::new(
                    JsonErrorKind::SyntaxError,
                    "expected ':' after object key",
                    self.pos,
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(JsonError::new(
                        JsonErrorKind::SyntaxError,
                        "expected ',' or '}' in object",
                        self.pos,
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        JsonError::new(
                            JsonErrorKind::SyntaxError,
                            "unterminated escape sequence",
                            self.pos,
                        )
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(JsonError::new(
                                        JsonErrorKind::InvalidUnicode,
                                        "unpaired UTF-16 high surrogate",
                                        self.pos,
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::new(
                                        JsonErrorKind::InvalidUnicode,
                                        "invalid UTF-16 low surrogate",
                                        self.pos,
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    JsonError::new(
                                        JsonErrorKind::InvalidUnicode,
                                        "invalid Unicode scalar value",
                                        self.pos,
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(JsonError::new(
                                    JsonErrorKind::InvalidUnicode,
                                    "unexpected UTF-16 low surrogate",
                                    self.pos,
                                ));
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    JsonError::new(
                                        JsonErrorKind::InvalidUnicode,
                                        "invalid Unicode escape",
                                        self.pos,
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(JsonError::new(
                                JsonErrorKind::SyntaxError,
                                "invalid escape character",
                                self.pos,
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(JsonError::new(
                        JsonErrorKind::SyntaxError,
                        "unescaped control character inside string",
                        self.pos,
                    ));
                }
                0x20..=0x7F => {
                    out.push(b as char);
                    self.pos += 1;
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        JsonError::new(
                            JsonErrorKind::InvalidUnicode,
                            "invalid UTF-8 byte sequence",
                            self.pos,
                        )
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        JsonError::new(
                            JsonErrorKind::InvalidUnicode,
                            "unexpected EOF in UTF-8 char",
                            self.pos,
                        )
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(JsonError::new(
            JsonErrorKind::SyntaxError,
            "unterminated string literal",
            self.pos,
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::new(
                JsonErrorKind::InvalidUnicode,
                "truncated \\uXXXX escape",
                self.pos,
            ));
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let d = match self.bytes[self.pos + i] {
                b'0'..=b'9' => (self.bytes[self.pos + i] - b'0') as u16,
                b'a'..=b'f' => (self.bytes[self.pos + i] - b'a' + 10) as u16,
                b'A'..=b'F' => (self.bytes[self.pos + i] - b'A' + 10) as u16,
                _ => {
                    return Err(JsonError::new(
                        JsonErrorKind::InvalidUnicode,
                        "non-hex digit in \\uXXXX escape",
                        self.pos + i,
                    ));
                }
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::new(
                        JsonErrorKind::SyntaxError,
                        "leading zeros are not permitted in JSON numbers",
                        self.pos,
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(JsonError::new(
                    JsonErrorKind::SyntaxError,
                    "invalid JSON number",
                    self.pos,
                ));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    JsonErrorKind::SyntaxError,
                    "expected digits after decimal point",
                    self.pos,
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    JsonErrorKind::SyntaxError,
                    "expected digits in exponent",
                    self.pos,
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            JsonError::new(JsonErrorKind::SyntaxError, "invalid number bytes", start)
        })?;
        let num = raw.parse::<f64>().map_err(|_| {
            JsonError::new(JsonErrorKind::SyntaxError, "number out of range", start)
        })?;
        if !num.is_finite() {
            return Err(JsonError::new(
                JsonErrorKind::SyntaxError,
                "non-finite number is not permitted",
                start,
            ));
        }
        Ok(JsonValue::Number(num))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bom_and_canonicalizes_keys() {
        let parsed = parse_with_options(
            "\u{FEFF}{\"b\":2,\"a\":1,\"msg\":\"你好\"}",
            ParseOptions::default(),
        )
        .unwrap();
        assert!(parsed.had_bom);
        assert_eq!(
            parsed.value.to_json_string(),
            "{\"a\":1,\"b\":2,\"msg\":\"你好\"}"
        );
    }

    #[test]
    fn rejects_duplicate_keys_trailing_junk_and_depth() {
        assert_eq!(
            parse_strict("{\"allow\":true,\"allow\":false}")
                .unwrap_err()
                .kind,
            JsonErrorKind::DuplicateKey
        );
        assert_eq!(
            parse_strict("{\"a\":1} garbage").unwrap_err().kind,
            JsonErrorKind::TrailingJunk
        );
        let deep = "[".repeat(70) + &"]".repeat(70);
        assert_eq!(parse_strict(&deep).unwrap_err().kind, JsonErrorKind::DepthExceeded);
    }

    #[test]
    fn supports_u64_and_surrogate_pairs() {
        let v = parse_strict("{\"fuel\":50000000,\"emoji\":\"\\uD83D\\uDE00\"}").unwrap();
        assert_eq!(v.get("fuel").and_then(|x| x.as_u64()), Some(50_000_000));
        assert_eq!(v.get("emoji").and_then(|x| x.as_str()), Some("😀"));
    }
}
