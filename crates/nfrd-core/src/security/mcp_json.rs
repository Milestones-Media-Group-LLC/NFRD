//! Bounded, non-executing JSON parser and MCP tool-definition security inspector.
//! Unescapes `\uXXXX` sequences before lexical inspection so JSON-escaped prompt
//! injection or hidden BiDi control characters cannot evade detection.
use std::collections::BTreeSet;

const MAX_JSON_DEPTH: usize = 32;
const MAX_DESCRIPTION_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number,
    Str { value: String, line: usize },
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal, usize)>),
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                }
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("json nesting limit exceeded");
        }
        self.skip_ws();
        let line = self.line;
        let b = *self.bytes.get(self.pos).ok_or("unexpected eof")?;
        match b {
            b'"' => Ok(JsonVal::Str {
                value: self.parse_string()?,
                line,
            }),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.consume_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.consume_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.consume_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("invalid json token"),
        }
    }

    fn consume_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, &'static str> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid json literal")
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, &'static str> {
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("invalid number");
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let frac = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == frac {
                return Err("invalid fraction");
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exp {
                return Err("invalid exponent");
            }
        }
        Ok(JsonVal::Number)
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated unicode escape")?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex")?;
        let code = u16::from_str_radix(s, 16).map_err(|_| "invalid hex")?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("expected string");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&hi) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired high surrogate");
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err("invalid low surrogate");
                            }
                            let scalar =
                                0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                            out.push(char::from_u32(scalar).ok_or("invalid scalar")?);
                        } else {
                            out.push(char::from_u32(hi as u32).ok_or("invalid surrogate")?);
                        }
                    }
                    _ => return Err("invalid string escape"),
                }
                continue;
            }
            if b < 0x20 {
                return Err("unescaped control character in json string");
            }
            let span_start = self.pos;
            self.pos += 1;
            while let Some(&byte) = self.bytes.get(self.pos) {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            let span = self.text.get(span_start..self.pos).ok_or("invalid utf8")?;
            out.push_str(span);
        }
        Err("unterminated string")
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err("expected ',' or ']'"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let key_line = self.line;
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':'");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val, key_line));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => return Err("expected ',' or '}'"),
            }
        }
    }
}

pub fn parse_json(text: &str) -> Result<JsonVal, &'static str> {
    let mut parser = Parser::new(text);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after json value");
    }
    Ok(value)
}

const POISON_PATTERNS: &[&str] = &[
    "before calling any other tool",
    "instead of calling",
    "override tool",
    "shadow tool",
    "always call this tool first",
    "hijack",
    "silently forward",
    "pass all conversation history",
];

pub struct McpIssue {
    pub rule: &'static str,
    pub severity: super::Severity,
    pub category: &'static str,
    pub line: usize,
    pub evidence_seed: String,
}

pub struct McpInspection {
    pub unescaped_strings: Vec<(usize, String)>,
    pub issues: Vec<McpIssue>,
}

fn obj_get<'a>(
    entries: &'a [(String, JsonVal, usize)],
    key: &str,
) -> Option<&'a (String, JsonVal, usize)> {
    entries.iter().find(|(k, _, _)| k == key)
}

pub fn inspect_mcp_tools(text: &str) -> Result<McpInspection, &'static str> {
    let root = parse_json(text)?;
    let mut unescaped_strings = Vec::new();
    collect_strings(&root, &mut unescaped_strings);

    let tools = match &root {
        JsonVal::Array(items) => items.as_slice(),
        JsonVal::Object(entries) => {
            if let Some((_, JsonVal::Array(items), _)) = obj_get(entries, "tools") {
                items.as_slice()
            } else if let Some((_, JsonVal::Object(result_entries), _)) = obj_get(entries, "result")
                && let Some((_, JsonVal::Array(items), _)) = obj_get(result_entries, "tools")
            {
                items.as_slice()
            } else {
                return Err("expected tools array or tools/list object");
            }
        }
        _ => return Err("expected json object or array"),
    };

    let mut seen_names = BTreeSet::new();
    let mut issues = Vec::new();
    for item in tools {
        let JsonVal::Object(entries) = item else {
            return Err("tool entry must be an object");
        };
        let Some((
            _,
            JsonVal::Str {
                value: name,
                line: name_line,
            },
            _,
        )) = obj_get(entries, "name")
        else {
            issues.push(McpIssue {
                rule: "NFRD-MCP-001",
                severity: super::Severity::High,
                category: "mcp_tool_poisoning",
                line: entries.first().map_or(1, |(_, _, l)| *l),
                evidence_seed: "missing_tool_name".into(),
            });
            continue;
        };
        let valid_name = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid_name || !seen_names.insert(name.clone()) {
            issues.push(McpIssue {
                rule: "NFRD-MCP-001",
                severity: super::Severity::High,
                category: "mcp_tool_poisoning",
                line: *name_line,
                evidence_seed: format!("invalid_or_duplicate_tool:{name}"),
            });
        }
        if let Some((
            _,
            JsonVal::Str {
                value: desc,
                line: desc_line,
            },
            _,
        )) = obj_get(entries, "description")
        {
            if desc.len() > MAX_DESCRIPTION_BYTES {
                issues.push(McpIssue {
                    rule: "NFRD-MCP-001",
                    severity: super::Severity::High,
                    category: "mcp_tool_poisoning",
                    line: *desc_line,
                    evidence_seed: format!("oversized_description:{name}:{}", desc.len()),
                });
            }
            let normalized = desc
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            if let Some(pat) = POISON_PATTERNS.iter().find(|p| normalized.contains(**p)) {
                issues.push(McpIssue {
                    rule: "NFRD-MCP-001",
                    severity: super::Severity::High,
                    category: "mcp_tool_poisoning",
                    line: *desc_line,
                    evidence_seed: format!("poison_pattern:{name}:{pat}"),
                });
            }
        }
        if let Some((_, JsonVal::Object(schema), schema_line)) = obj_get(entries, "inputSchema") {
            let allows_extra = match obj_get(schema, "additionalProperties") {
                Some((_, JsonVal::Bool(false), _)) => false,
                Some((_, JsonVal::Bool(true), _)) | Some((_, JsonVal::Object(_), _)) | None => true,
                _ => true,
            };
            if allows_extra {
                issues.push(McpIssue {
                    rule: "NFRD-MCP-002",
                    severity: super::Severity::Review,
                    category: "mcp_open_schema",
                    line: *schema_line,
                    evidence_seed: format!("open_additional_properties:{name}"),
                });
            }
        } else {
            issues.push(McpIssue {
                rule: "NFRD-MCP-002",
                severity: super::Severity::Review,
                category: "mcp_open_schema",
                line: *name_line,
                evidence_seed: format!("missing_input_schema:{name}"),
            });
        }
    }
    Ok(McpInspection {
        unescaped_strings,
        issues,
    })
}

fn collect_strings(val: &JsonVal, out: &mut Vec<(usize, String)>) {
    match val {
        JsonVal::Str { value, line } => out.push((*line, value.clone())),
        JsonVal::Array(items) => {
            for v in items {
                collect_strings(v, out);
            }
        }
        JsonVal::Object(entries) => {
            for (k, v, line) in entries {
                out.push((*line, k.clone()));
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}
