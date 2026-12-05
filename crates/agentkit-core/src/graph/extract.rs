//! Non-executing extraction of bounded, untrusted text into typed graph facts.
//! Evidence is a line number, not a claim of authority or semantic completeness.
use super::{Graph, GraphError, MAX_NODES};
use crate::security::{scan_text, Verdict, MAX_SCAN_BYTES};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactKind { Markdown, SkillText }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind { Document, Heading { level: u8 }, Finding { rule: &'static str } }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Relation { Contains, HasFinding }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceNode { pub id: u32, pub kind: NodeKind, pub line: usize }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage { AtxHeadingsOnly, LexicalOnly }

#[derive(Debug)]
pub struct Extraction {
    pub graph: Graph<u32, Relation>,
    pub nodes: Vec<EvidenceNode>,
    pub coverage: Coverage,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExtractError { InputLimit, OutputLimit, Graph(GraphError<u32>) }
impl From<GraphError<u32>> for ExtractError {
    fn from(error: GraphError<u32>) -> Self { Self::Graph(error) }
}
impl std::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for ExtractError {}

/// A closed factory: inputs cannot select arbitrary native code or load plugins.
pub fn extract(kind: ArtifactKind, text: &str) -> Result<Extraction, ExtractError> {
    if text.len() > MAX_SCAN_BYTES { return Err(ExtractError::InputLimit); }
    match kind {
        ArtifactKind::Markdown => MarkdownHeadings.extract(text),
        ArtifactKind::SkillText => SkillFindings.extract(text),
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
        Self { nodes: vec![EvidenceNode { id: 0, kind: NodeKind::Document, line: 1 }], edges: vec![] }
    }
    fn append(&mut self, parent: u32, relation: Relation, kind: NodeKind, line: usize) -> Result<u32, ExtractError> {
        if self.nodes.len() >= MAX_NODES { return Err(ExtractError::InputLimit); }
        let id = self.nodes.len() as u32;
        self.nodes.push(EvidenceNode { id, kind, line });
        self.edges.push((parent, relation, id));
        Ok(id)
    }
    fn finish(self, coverage: Coverage) -> Result<Extraction, ExtractError> {
        let mut graph = Graph::new(self.nodes.iter().map(|n| n.id))?;
        for (from, relation, to) in self.edges { graph.add_edge(from, relation, to)?; }
        Ok(Extraction { graph, nodes: self.nodes, coverage })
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
            if line.len() - s.len() > 3 { continue; }
            let bytes = s.as_bytes();
            if let Some((marker, width)) = fence {
                let count = bytes.iter().take_while(|&&c| c == marker).count();
                if count >= width && bytes[count..].iter().all(|c| c.is_ascii_whitespace()) { fence = None; }
                continue;
            }
            if let Some(marker) = bytes.first().copied().filter(|c| matches!(*c, b'`' | b'~')) {
                let count = bytes.iter().take_while(|&&c| c == marker).count();
                if count >= 3 { fence = Some((marker, count)); continue; }
            }
            let level = bytes.iter().take_while(|&&c| c == b'#').count();
            if !(1..=6).contains(&level) || !bytes.get(level).is_none_or(|c| c.is_ascii_whitespace()) { continue; }
            let level = level as u8;
            while parents.last().is_some_and(|(l, _)| *l >= level) { parents.pop(); }
            // Root at level zero is never popped by a valid heading.
            let parent = parents.last().map(|(_, id)| *id).unwrap_or(0);
            let id = b.append(parent, Relation::Contains, NodeKind::Heading { level }, i + 1)?;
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
        if report.verdict == Verdict::Incomplete { return Err(ExtractError::InputLimit); }
        for f in report.findings {
            b.append(0, Relation::HasFinding, NodeKind::Finding { rule: f.rule }, f.line)?;
        }
        b.finish(Coverage::LexicalOnly)
    }
}

impl Extraction {
    pub fn render_tsv(&self, budget: usize) -> Result<String, ExtractError> {
        let text = self.to_tsv();
        if text.len() > budget.min(MAX_SCAN_BYTES) { return Err(ExtractError::OutputLimit); }
        Ok(text)
    }
    /// No untrusted titles, snippets or URLs are reflected in the output.
    pub fn to_tsv(&self) -> String {
        let mut out = format!("trust: untrusted\ncoverage: {:?}; not a safety verdict\nid\tkind\tline\n", self.coverage);
        for node in &self.nodes {
            let kind = match node.kind {
                NodeKind::Document => "document".to_string(),
                NodeKind::Heading { level } => format!("heading-{level}"),
                NodeKind::Finding { rule } => format!("finding:{rule}"),
            };
            let _ = writeln!(out, "{}\t{}\t{}", node.id, kind, node.line);
        }
        out.push_str("source\trelation\ttarget\n");
        for node in &self.nodes {
            if let Ok(links) = self.graph.outgoing(&node.id) {
                for (relation, target) in links { let _ = writeln!(out, "{}\t{:?}\t{}", node.id, relation, target); }
            }
        }
        out
    }
}
