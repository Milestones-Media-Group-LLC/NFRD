//! Non-executing extraction of bounded, untrusted text into typed graph facts.
//! Evidence is a line number and digest, not a claim of authority or semantic completeness.
use super::{Graph, GraphError, MAX_NODES};
#[cfg(feature = "ast")]
use crate::hash::sha256_bytes;
use crate::security::{MAX_SCAN_BYTES, Verdict, scan_text};
use std::fmt::Write as _;

pub const MAX_AST_DEPTH: usize = 256;
pub const MAX_AST_VISITED: usize = 32768;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CodeLang {
    Rust,
    Python,
    TypeScript,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactKind {
    Markdown,
    SkillText,
    Rust,
    Python,
    TypeScript,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SymbolKind {
    Module,
    Function,
    TypeDef,
    Import,
    CallSite,
}

impl SymbolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Module => "mod",
            Self::Function => "fn",
            Self::TypeDef => "type",
            Self::Import => "import",
            Self::CallSite => "call",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum EffectKind {
    EnvSecret,
    ProcessExec,
    NetworkIo,
    FilesystemIo,
}

impl EffectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvSecret => "env",
            Self::ProcessExec => "exec",
            Self::NetworkIo => "net",
            Self::FilesystemIo => "fs",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    Document,
    Heading {
        level: u8,
    },
    Finding {
        rule: &'static str,
    },
    Symbol {
        kind: SymbolKind,
        fingerprint: [u8; 4],
    },
    Effect {
        kind: EffectKind,
        fingerprint: [u8; 4],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Relation {
    Contains,
    HasFinding,
    Imports,
    Calls,
    HasEffect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceNode {
    pub id: u32,
    pub kind: NodeKind,
    pub line: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    AtxHeadingsOnly,
    LexicalOnly,
    SyntacticAst,
    SyntaxWithErrors,
}

#[derive(Debug)]
pub struct Extraction {
    pub graph: Graph<u32, Relation>,
    pub nodes: Vec<EvidenceNode>,
    pub coverage: Coverage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExtractError {
    InputLimit,
    OutputLimit,
    UnsupportedKind(&'static str),
    Graph(GraphError<u32>),
}

impl From<GraphError<u32>> for ExtractError {
    fn from(error: GraphError<u32>) -> Self {
        Self::Graph(error)
    }
}

impl std::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ExtractError {}

/// Detailed AST signals used internally by `security` and `workspace` adapters.
#[derive(Clone, Debug)]
pub struct AstSymbolFact {
    pub kind: SymbolKind,
    pub name: String,
    pub line: usize,
    pub parent_index: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct AstEffectFact {
    pub kind: EffectKind,
    pub line: usize,
    pub scope_id: u32,
    pub evidence_seed: String,
}

#[derive(Debug)]
pub struct AstAnalysis {
    pub extraction: Extraction,
    pub symbols: Vec<AstSymbolFact>,
    pub effects: Vec<AstEffectFact>,
    pub has_syntax_errors: bool,
    pub flow_paths: Vec<(usize, EffectKind)>,
}

#[cfg(feature = "ast")]
fn fp4(s: &str) -> [u8; 4] {
    let d = sha256_bytes(s.as_bytes());
    [d[0], d[1], d[2], d[3]]
}

/// A closed factory: inputs cannot select arbitrary native code or load plugins.
pub fn extract(kind: ArtifactKind, text: &str) -> Result<Extraction, ExtractError> {
    if text.len() > MAX_SCAN_BYTES {
        return Err(ExtractError::InputLimit);
    }
    match kind {
        ArtifactKind::Markdown => MarkdownHeadings.extract(text),
        ArtifactKind::SkillText => SkillFindings.extract(text),
        ArtifactKind::Rust => analyze_code(CodeLang::Rust, text).map(|a| a.extraction),
        ArtifactKind::Python => analyze_code(CodeLang::Python, text).map(|a| a.extraction),
        ArtifactKind::TypeScript => analyze_code(CodeLang::TypeScript, text).map(|a| a.extraction),
    }
}

trait ExtractionStrategy {
    fn extract(&self, text: &str) -> Result<Extraction, ExtractError>;
}

struct Builder {
    nodes: Vec<EvidenceNode>,
    edges: Vec<(u32, Relation, u32)>,
}

impl Builder {
    fn new() -> Self {
        Self {
            nodes: vec![EvidenceNode {
                id: 0,
                kind: NodeKind::Document,
                line: 1,
            }],
            edges: vec![],
        }
    }
    fn append(
        &mut self,
        parent: u32,
        relation: Relation,
        kind: NodeKind,
        line: usize,
    ) -> Result<u32, ExtractError> {
        if self.nodes.len() >= MAX_NODES {
            return Err(ExtractError::InputLimit);
        }
        let id = self.nodes.len() as u32;
        self.nodes.push(EvidenceNode { id, kind, line });
        self.edges.push((parent, relation, id));
        Ok(id)
    }
    fn finish(self, coverage: Coverage) -> Result<Extraction, ExtractError> {
        let mut graph = Graph::new(self.nodes.iter().map(|n| n.id))?;
        for (from, relation, to) in self.edges {
            graph.add_edge(from, relation, to)?;
        }
        Ok(Extraction {
            graph,
            nodes: self.nodes,
            coverage,
        })
    }
}

struct MarkdownHeadings;
impl ExtractionStrategy for MarkdownHeadings {
    fn extract(&self, text: &str) -> Result<Extraction, ExtractError> {
        let mut b = Builder::new();
        let mut parents = vec![(0u8, 0u32)];
        let mut fence: Option<(u8, usize)> = None;
        for (i, line) in text.lines().enumerate() {
            let s = line.trim_start_matches(' ');
            if line.len() - s.len() > 3 {
                continue;
            }
            let bytes = s.as_bytes();
            if let Some((marker, width)) = fence {
                let count = bytes.iter().take_while(|&&c| c == marker).count();
                if count >= width && bytes[count..].iter().all(u8::is_ascii_whitespace) {
                    fence = None;
                }
                continue;
            }
            if let Some(marker) = bytes.first().copied().filter(|c| matches!(*c, b'`' | b'~')) {
                let count = bytes.iter().take_while(|&&c| c == marker).count();
                if count >= 3 {
                    fence = Some((marker, count));
                    continue;
                }
            }
            let level = bytes.iter().take_while(|&&c| c == b'#').count();
            if !(1..=6).contains(&level) || !bytes.get(level).is_none_or(u8::is_ascii_whitespace) {
                continue;
            }
            let level = level as u8;
            while parents.last().is_some_and(|(l, _)| *l >= level) {
                parents.pop();
            }
            let parent = parents.last().map_or(0, |(_, id)| *id);
            let id = b.append(
                parent,
                Relation::Contains,
                NodeKind::Heading { level },
                i + 1,
            )?;
            parents.push((level, id));
        }
        b.finish(Coverage::AtxHeadingsOnly)
    }
}

struct SkillFindings;
impl ExtractionStrategy for SkillFindings {
    fn extract(&self, text: &str) -> Result<Extraction, ExtractError> {
        let mut b = Builder::new();
        let report = scan_text(text);
        if report.verdict == Verdict::Incomplete {
            return Err(ExtractError::InputLimit);
        }
        for f in report.findings {
            b.append(
                0,
                Relation::HasFinding,
                NodeKind::Finding { rule: f.rule },
                f.line,
            )?;
        }
        b.finish(Coverage::LexicalOnly)
    }
}

#[cfg(not(feature = "ast"))]
pub fn analyze_code(_lang: CodeLang, text: &str) -> Result<AstAnalysis, ExtractError> {
    if text.len() > MAX_SCAN_BYTES {
        return Err(ExtractError::InputLimit);
    }
    Err(ExtractError::UnsupportedKind("ast feature disabled"))
}

#[cfg(feature = "ast")]
pub fn analyze_code(lang: CodeLang, text: &str) -> Result<AstAnalysis, ExtractError> {
    if text.len() > MAX_SCAN_BYTES {
        return Err(ExtractError::InputLimit);
    }
    let mut parser = tree_sitter::Parser::new();
    let ts_lang: tree_sitter::Language = match lang {
        CodeLang::Rust => tree_sitter_rust::LANGUAGE.into(),
        CodeLang::Python => tree_sitter_python::LANGUAGE.into(),
        CodeLang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    };
    parser
        .set_language(&ts_lang)
        .map_err(|_| ExtractError::UnsupportedKind("grammar initialization failed"))?;
    let tree = parser.parse(text, None).ok_or(ExtractError::InputLimit)?;
    let root = tree.root_node();
    let has_syntax_errors = root.has_error();

    let mut builder = Builder::new();
    let mut symbols: Vec<AstSymbolFact> = Vec::new();
    let mut effects: Vec<AstEffectFact> = Vec::new();
    // Stack of (ast_depth, graph_node_id, optional_symbol_index)
    let mut scopes: Vec<(usize, u32, Option<usize>)> = vec![(0, 0, None)];

    let mut cursor = root.walk();
    let mut depth = 0usize;
    let mut visited = 0usize;
    let bytes = text.as_bytes();

    loop {
        visited += 1;
        if visited > MAX_AST_VISITED || depth > MAX_AST_DEPTH {
            return Err(ExtractError::InputLimit);
        }
        while scopes.last().is_some_and(|(d, _, _)| *d > depth && *d != 0) {
            scopes.pop();
        }
        let (_, parent_node_id, parent_sym_idx) = scopes.last().copied().unwrap_or((0, 0, None));
        let node = cursor.node();
        let kind_str = node.kind();
        let line = node.start_position().row + 1;

        if let Some((sym_kind, rel)) = classify_symbol(lang, kind_str) {
            let name = extract_symbol_name(node, bytes);
            let fp = fp4(&name);
            let graph_id = builder.append(
                parent_node_id,
                rel,
                NodeKind::Symbol {
                    kind: sym_kind,
                    fingerprint: fp,
                },
                line,
            )?;
            let sym_idx = symbols.len();
            symbols.push(AstSymbolFact {
                kind: sym_kind,
                name,
                line,
                parent_index: parent_sym_idx,
            });
            if matches!(
                sym_kind,
                SymbolKind::Module | SymbolKind::Function | SymbolKind::TypeDef
            ) {
                scopes.push((depth + 1, graph_id, Some(sym_idx)));
            }
        } else if let Some((call_target, maybe_effect)) = classify_call_or_effect(lang, node, bytes)
        {
            if !call_target.is_empty() {
                let _ = builder.append(
                    parent_node_id,
                    Relation::Calls,
                    NodeKind::Symbol {
                        kind: SymbolKind::CallSite,
                        fingerprint: fp4(&call_target),
                    },
                    line,
                )?;
                symbols.push(AstSymbolFact {
                    kind: SymbolKind::CallSite,
                    name: call_target.clone(),
                    line,
                    parent_index: parent_sym_idx,
                });
            }
            if let Some(effect_kind) = maybe_effect {
                let seed = format!("{}:{}:{}", effect_kind.as_str(), call_target, line);
                let _ = builder.append(
                    parent_node_id,
                    Relation::HasEffect,
                    NodeKind::Effect {
                        kind: effect_kind,
                        fingerprint: fp4(&seed),
                    },
                    line,
                )?;
                effects.push(AstEffectFact {
                    kind: effect_kind,
                    line,
                    scope_id: parent_node_id,
                    evidence_seed: seed,
                });
            }
        }

        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                let coverage = if has_syntax_errors {
                    Coverage::SyntaxWithErrors
                } else {
                    Coverage::SyntacticAst
                };
                let extraction = builder.finish(coverage)?;
                let flow_paths = compute_scope_flows(&extraction, &effects)?;
                return Ok(AstAnalysis {
                    extraction,
                    symbols,
                    effects,
                    has_syntax_errors,
                    flow_paths,
                });
            }
            depth = depth.saturating_sub(1);
        }
    }
}

#[cfg(feature = "ast")]
fn compute_scope_flows(
    extraction: &Extraction,
    effects: &[AstEffectFact],
) -> Result<Vec<(usize, EffectKind)>, ExtractError> {
    use crate::security::flow::{Coverage as FlowCoverage, FlowRelation, secret_to_network};
    if effects.is_empty() {
        return Ok(Vec::new());
    }
    // Node IDs: 0..extraction.nodes.len() for scopes/nodes, plus synthetic IDs for effect instances.
    let base = extraction.nodes.len() as u32;
    let total = base as usize + effects.len();
    if total > MAX_NODES {
        return Err(ExtractError::InputLimit);
    }
    let mut fg = Graph::new(0..total as u32)?;
    let mut sources = Vec::new();
    let mut sinks = Vec::new();
    let mut sink_meta = std::collections::BTreeMap::new();

    for (idx, eff) in effects.iter().enumerate() {
        let eff_id = base + idx as u32;
        match eff.kind {
            EffectKind::EnvSecret => {
                fg.add_edge(eff_id, FlowRelation::DataFlow, eff.scope_id)?;
                if sources.len() < 32 {
                    sources.push(eff_id);
                }
            }
            EffectKind::NetworkIo | EffectKind::ProcessExec => {
                fg.add_edge(eff.scope_id, FlowRelation::DataFlow, eff_id)?;
                if sinks.len() < 32 {
                    sinks.push(eff_id);
                    sink_meta.insert(eff_id, (eff.line, eff.kind));
                }
            }
            EffectKind::FilesystemIo => {}
        }
    }
    if sources.is_empty() || sinks.is_empty() {
        return Ok(Vec::new());
    }
    let report = secret_to_network(&fg, &sources, &sinks, FlowCoverage::Partial)?;
    let mut matched = Vec::new();
    for path in report.paths {
        if let Some(last) = path.last()
            && let Some(&meta) = sink_meta.get(last)
            && !matched.contains(&meta)
        {
            matched.push(meta);
        }
    }
    Ok(matched)
}

#[cfg(feature = "ast")]
fn classify_symbol(lang: CodeLang, kind: &str) -> Option<(SymbolKind, Relation)> {
    match lang {
        CodeLang::Rust => match kind {
            "mod_item" => Some((SymbolKind::Module, Relation::Contains)),
            "function_item" => Some((SymbolKind::Function, Relation::Contains)),
            "struct_item" | "enum_item" | "trait_item" | "type_item" => {
                Some((SymbolKind::TypeDef, Relation::Contains))
            }
            "use_declaration" | "extern_crate_declaration" => {
                Some((SymbolKind::Import, Relation::Imports))
            }
            _ => None,
        },
        CodeLang::Python => match kind {
            "function_definition" => Some((SymbolKind::Function, Relation::Contains)),
            "class_definition" => Some((SymbolKind::TypeDef, Relation::Contains)),
            "import_statement" | "import_from_statement" => {
                Some((SymbolKind::Import, Relation::Imports))
            }
            _ => None,
        },
        CodeLang::TypeScript => match kind {
            "internal_module" | "module" => Some((SymbolKind::Module, Relation::Contains)),
            "function_declaration" | "method_definition" => {
                Some((SymbolKind::Function, Relation::Contains))
            }
            "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration" => Some((SymbolKind::TypeDef, Relation::Contains)),
            "import_statement" => Some((SymbolKind::Import, Relation::Imports)),
            _ => None,
        },
    }
}

#[cfg(feature = "ast")]
fn node_text<'a>(node: tree_sitter::Node<'_>, bytes: &'a [u8]) -> &'a str {
    let range = node.byte_range();
    let end = range.end.min(bytes.len());
    let start = range.start.min(end);
    std::str::from_utf8(&bytes[start..end]).unwrap_or("")
}

#[cfg(feature = "ast")]
fn extract_symbol_name(node: tree_sitter::Node<'_>, bytes: &[u8]) -> String {
    if let Some(name_node) = node.child_by_field_name("name") {
        let s = node_text(name_node, bytes).trim();
        if !s.is_empty() {
            return compact_ident(s);
        }
    }
    if let Some(arg_node) = node.child_by_field_name("argument") {
        let s = node_text(arg_node, bytes).trim();
        if !s.is_empty() {
            return compact_ident(s);
        }
    }
    compact_ident(node_text(node, bytes))
}

#[cfg(feature = "ast")]
fn compact_ident(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("").trim();
    first_line.chars().take(96).collect()
}

#[cfg(feature = "ast")]
fn classify_call_or_effect(
    lang: CodeLang,
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
) -> Option<(String, Option<EffectKind>)> {
    let k = node.kind();
    match lang {
        CodeLang::Rust => {
            if k == "call_expression" {
                let callee = node
                    .child_by_field_name("function")
                    .map(|n| compact_ident(node_text(n, bytes)))
                    .unwrap_or_default();
                let eff = detect_rust_effect(&callee);
                return Some((callee, eff));
            }
            if k == "macro_invocation" {
                let mac = node
                    .child_by_field_name("macro")
                    .map(|n| compact_ident(node_text(n, bytes)))
                    .unwrap_or_default();
                let eff = if matches!(mac.as_str(), "env" | "option_env" | "std::env") {
                    Some(EffectKind::EnvSecret)
                } else {
                    None
                };
                return Some((format!("{mac}!"), eff));
            }
            None
        }
        CodeLang::Python => {
            if k == "call" {
                let callee = node
                    .child_by_field_name("function")
                    .map(|n| compact_ident(node_text(n, bytes)))
                    .unwrap_or_default();
                let eff = detect_python_effect(&callee);
                return Some((callee, eff));
            }
            if k == "subscript" || k == "attribute" {
                let txt = compact_ident(node_text(node, bytes));
                if txt.starts_with("os.environ") {
                    return Some((String::new(), Some(EffectKind::EnvSecret)));
                }
            }
            None
        }
        CodeLang::TypeScript => {
            if k == "call_expression" || k == "new_expression" {
                let field = if k == "call_expression" {
                    "function"
                } else {
                    "constructor"
                };
                let callee = node
                    .child_by_field_name(field)
                    .map(|n| compact_ident(node_text(n, bytes)))
                    .unwrap_or_default();
                let eff = detect_ts_effect(&callee);
                return Some((callee, eff));
            }
            if k == "member_expression" {
                let txt = compact_ident(node_text(node, bytes));
                if txt == "process.env" || txt == "Deno.env" {
                    return Some((String::new(), Some(EffectKind::EnvSecret)));
                }
            }
            None
        }
    }
}

#[cfg(feature = "ast")]
fn detect_rust_effect(callee: &str) -> Option<EffectKind> {
    let s = callee.replace(' ', "");
    if s.contains("env::var") || s.contains("env::vars") {
        Some(EffectKind::EnvSecret)
    } else if s.contains("Command::new") || s.contains("process::Command") {
        Some(EffectKind::ProcessExec)
    } else if s.contains("TcpStream::")
        || s.contains("UdpSocket::")
        || s.contains("TcpListener::")
        || s.contains("reqwest::")
        || s.contains("ureq::")
    {
        Some(EffectKind::NetworkIo)
    } else if s.contains("fs::read")
        || s.contains("fs::write")
        || s.contains("fs::remove")
        || s.contains("File::open")
        || s.contains("File::create")
        || s.contains("OpenOptions::new")
    {
        Some(EffectKind::FilesystemIo)
    } else {
        None
    }
}

#[cfg(feature = "ast")]
fn detect_python_effect(callee: &str) -> Option<EffectKind> {
    let s = callee.replace(' ', "");
    if s.starts_with("os.getenv") || s.starts_with("os.environ.get") {
        Some(EffectKind::EnvSecret)
    } else if s.starts_with("subprocess.")
        || matches!(
            s.as_str(),
            "os.system" | "os.popen" | "pty.spawn" | "eval" | "exec"
        )
    {
        Some(EffectKind::ProcessExec)
    } else if s.starts_with("requests.")
        || s.starts_with("urllib.")
        || s.starts_with("httpx.")
        || s.starts_with("socket.")
        || s.starts_with("http.client.")
    {
        Some(EffectKind::NetworkIo)
    } else if s == "open"
        || s.starts_with("pathlib.Path")
        || s.starts_with("shutil.")
        || matches!(s.as_str(), "os.remove" | "os.unlink")
    {
        Some(EffectKind::FilesystemIo)
    } else {
        None
    }
}

#[cfg(feature = "ast")]
fn detect_ts_effect(callee: &str) -> Option<EffectKind> {
    let s = callee.replace(' ', "");
    if s.starts_with("Deno.env.") {
        Some(EffectKind::EnvSecret)
    } else if matches!(
        s.as_str(),
        "exec" | "execSync" | "spawn" | "spawnSync" | "execFile" | "eval" | "Function"
    ) || s.starts_with("child_process.")
        || s.contains("Deno.Command")
    {
        Some(EffectKind::ProcessExec)
    } else if matches!(s.as_str(), "fetch" | "WebSocket" | "XMLHttpRequest")
        || s.starts_with("http.")
        || s.starts_with("https.")
        || s.starts_with("axios.")
        || s.starts_with("net.")
    {
        Some(EffectKind::NetworkIo)
    } else if s.starts_with("fs.") || s.starts_with("Deno.read") || s.starts_with("Deno.write") {
        Some(EffectKind::FilesystemIo)
    } else {
        None
    }
}

impl Extraction {
    pub fn render_tsv(&self, budget: usize) -> Result<String, ExtractError> {
        let text = self.to_tsv();
        if text.len() > budget.min(MAX_SCAN_BYTES) {
            return Err(ExtractError::OutputLimit);
        }
        Ok(text)
    }

    /// No untrusted titles, identifiers, snippets or URLs are reflected in the output.
    pub fn to_tsv(&self) -> String {
        let mut out = format!(
            "trust: untrusted\ncoverage: {:?}; not a safety verdict\nid\tkind\tline\n",
            self.coverage
        );
        for node in &self.nodes {
            let kind = match node.kind {
                NodeKind::Document => "document".to_string(),
                NodeKind::Heading { level } => format!("heading-{level}"),
                NodeKind::Finding { rule } => format!("finding:{rule}"),
                NodeKind::Symbol { kind, fingerprint } => format!(
                    "symbol:{}:{:02x}{:02x}{:02x}{:02x}",
                    kind.as_str(),
                    fingerprint[0],
                    fingerprint[1],
                    fingerprint[2],
                    fingerprint[3]
                ),
                NodeKind::Effect { kind, fingerprint } => format!(
                    "effect:{}:{:02x}{:02x}{:02x}{:02x}",
                    kind.as_str(),
                    fingerprint[0],
                    fingerprint[1],
                    fingerprint[2],
                    fingerprint[3]
                ),
            };
            let _ = writeln!(out, "{}\t{}\t{}", node.id, kind, node.line);
        }
        out.push_str("source\trelation\ttarget\n");
        for node in &self.nodes {
            if let Ok(links) = self.graph.outgoing(&node.id) {
                for (relation, target) in links {
                    let _ = writeln!(out, "{}\t{:?}\t{}", node.id, relation, target);
                }
            }
        }
        out
    }
}
