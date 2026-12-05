//! Pure domain model and Graph<String, WorkspaceRelation> queries for user-authorized
//! CLI workspace snapshots. Delegates per-file extraction and cross-file resolution to
//! `lattice-extract` and `lattice-graph` while keeping all admission bounds and trust scoping
//! in `agentkit-core`. No filesystem I/O occurs here.
#[cfg(not(feature = "ast"))]
use super::extract::analyze_code;
#[cfg(feature = "ast")]
use super::extract::analyze_code_path;
use super::{
    Graph, GraphError,
    extract::CodeLang,
    strategy::{Direction, ImpactSet, Neighbors, ShortestPath, Strategy},
};
#[cfg(feature = "ast")]
use super::{MAX_EDGES, MAX_NODES};
use crate::hash::sha256_hex;
use crate::security::MAX_SCAN_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 2;
pub const MAX_WORKSPACE_FILES: usize = 512;
pub const MAX_WORKSPACE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(rename_all = "snake_case"))]
pub enum EdgeConfidence {
    Extracted,
    Inferred,
    Ambiguous,
}

impl EdgeConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Extracted => "extracted",
            Self::Inferred => "inferred",
            Self::Ambiguous => "ambiguous",
        }
    }

    #[cfg(feature = "ast")]
    const fn rank(self) -> u8 {
        match self {
            Self::Ambiguous => 0,
            Self::Inferred => 1,
            Self::Extracted => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(rename_all = "snake_case"))]
pub enum WorkspaceRelation {
    Contains,
    Imports,
    Calls,
    Inherits,
    Implements,
    References,
    HasEffect,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(deny_unknown_fields))]
pub struct WorkspaceFileRecord {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
    pub language: String,
    pub has_syntax_errors: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(deny_unknown_fields))]
pub struct WorkspaceNode {
    pub id: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(deny_unknown_fields))]
pub struct WorkspaceEdge {
    pub from: String,
    pub relation: WorkspaceRelation,
    pub confidence: EdgeConfidence,
    pub to: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(deny_unknown_fields))]
pub struct WorkspaceSnapshot {
    pub schema_version: u32,
    pub extractor_version: String,
    pub snapshot_sha256: String,
    pub files: Vec<WorkspaceFileRecord>,
    pub skipped_files: Vec<String>,
    pub unsupported_files: Vec<String>,
    pub nodes: Vec<WorkspaceNode>,
    pub edges: Vec<WorkspaceEdge>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkspaceError {
    Limit(&'static str),
    InvalidInput(String),
    BudgetExceeded { required: usize, budget: usize },
    Graph(String),
}

impl std::fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for WorkspaceError {}

pub struct RawWorkspaceFile {
    pub rel_path: String,
    pub content: String,
}

fn classify_ext(path: &str) -> Option<(CodeLang, &'static str)> {
    if path.ends_with(".rs") {
        Some((CodeLang::Rust, "rust"))
    } else if path.ends_with(".py") {
        Some((CodeLang::Python, "python"))
    } else if path.ends_with(".ts") || path.ends_with(".tsx") || path.ends_with(".js") {
        Some((CodeLang::TypeScript, "typescript"))
    } else {
        None
    }
}

fn sanitize_tsv(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn valid_rel_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.starts_with('\\')
        && !p.contains('\0')
        && !p
            .split(['/', '\\'])
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

#[cfg(feature = "ast")]
fn map_node_kind(kind: lattice_core::NodeKind) -> &'static str {
    match kind {
        lattice_core::NodeKind::File => "file",
        lattice_core::NodeKind::Module => "mod",
        lattice_core::NodeKind::Class => "class",
        lattice_core::NodeKind::Struct => "struct",
        lattice_core::NodeKind::Enum => "enum",
        lattice_core::NodeKind::Trait => "trait",
        lattice_core::NodeKind::Interface => "interface",
        lattice_core::NodeKind::Function => "fn",
        lattice_core::NodeKind::Method => "method",
        lattice_core::NodeKind::Message => "message",
        lattice_core::NodeKind::Service => "service",
        lattice_core::NodeKind::Rpc => "rpc",
        lattice_core::NodeKind::Document => "document",
        lattice_core::NodeKind::Heading => "heading",
        lattice_core::NodeKind::ConfigKey => "config_key",
    }
}

#[cfg(feature = "ast")]
fn map_edge_kind(rel: lattice_core::EdgeKind) -> WorkspaceRelation {
    match rel {
        lattice_core::EdgeKind::Contains => WorkspaceRelation::Contains,
        lattice_core::EdgeKind::Imports => WorkspaceRelation::Imports,
        lattice_core::EdgeKind::Calls => WorkspaceRelation::Calls,
        lattice_core::EdgeKind::Inherits => WorkspaceRelation::Inherits,
        lattice_core::EdgeKind::Implements => WorkspaceRelation::Implements,
        lattice_core::EdgeKind::References | lattice_core::EdgeKind::Documents => {
            WorkspaceRelation::References
        }
    }
}

#[cfg(feature = "ast")]
fn map_confidence(conf: lattice_core::Confidence) -> EdgeConfidence {
    match conf {
        lattice_core::Confidence::Extracted => EdgeConfidence::Extracted,
        lattice_core::Confidence::Inferred => EdgeConfidence::Inferred,
        lattice_core::Confidence::Ambiguous => EdgeConfidence::Ambiguous,
    }
}

/// Build an immutable, deterministic workspace snapshot from pre-read bounded files.
pub fn build_snapshot(
    mut inputs: Vec<RawWorkspaceFile>,
    mut skipped_files: Vec<String>,
    mut unsupported_files: Vec<String>,
) -> Result<WorkspaceSnapshot, WorkspaceError> {
    if inputs.len() > MAX_WORKSPACE_FILES {
        return Err(WorkspaceError::Limit("workspace file count limit exceeded"));
    }
    inputs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    skipped_files.sort();
    skipped_files.dedup();
    unsupported_files.sort();
    unsupported_files.dedup();

    let mut total_bytes = 0usize;
    let mut files = Vec::new();
    let mut nodes_map: BTreeMap<String, WorkspaceNode> = BTreeMap::new();
    let mut edges_map: BTreeMap<(String, WorkspaceRelation, String), EdgeConfidence> =
        BTreeMap::new();

    #[cfg(feature = "ast")]
    let registry = lattice_extract::ExtractorRegistry::default_builtin();
    #[cfg(feature = "ast")]
    let mut file_extractions = Vec::new();
    #[cfg(feature = "ast")]
    let mut file_effects = Vec::new();

    for item in inputs {
        if !valid_rel_path(&item.rel_path) {
            return Err(WorkspaceError::InvalidInput(format!(
                "invalid relative path: {}",
                item.rel_path
            )));
        }
        if item.content.len() > MAX_SCAN_BYTES {
            skipped_files.push(format!("{}:size_limit", item.rel_path));
            continue;
        }
        total_bytes = total_bytes.saturating_add(item.content.len());
        if total_bytes > MAX_WORKSPACE_BYTES {
            return Err(WorkspaceError::Limit(
                "workspace aggregate byte limit exceeded",
            ));
        }
        let Some((code_lang, lang_name)) = classify_ext(&item.rel_path) else {
            unsupported_files.push(item.rel_path);
            continue;
        };

        #[cfg(not(feature = "ast"))]
        {
            let _ = code_lang;
            let _ = lang_name;
            let _ = &mut files;
            let _ = &mut nodes_map;
            let _ = &mut edges_map;
            analyze_code(code_lang, &item.content)
                .map_err(|e| WorkspaceError::InvalidInput(format!("{}: {e:?}", item.rel_path)))?;
        }

        #[cfg(feature = "ast")]
        {
            // Enforce AgentKit's bounded AST limits and collect security effects first.
            let analysis = analyze_code_path(&item.rel_path, code_lang, &item.content)
                .map_err(|e| WorkspaceError::InvalidInput(format!("{}: {e:?}", item.rel_path)))?;
            let digest = sha256_hex(item.content.as_bytes());
            let extractor = registry.match_file(&item.rel_path).ok_or_else(|| {
                WorkspaceError::InvalidInput(format!(
                    "no compiled extractor matched {}",
                    item.rel_path
                ))
            })?;
            let ext = extractor
                .extract(&lattice_core::FileInput {
                    rel_path: &item.rel_path,
                    content_hash: &digest,
                    bytes: item.content.as_bytes(),
                })
                .map_err(|e| WorkspaceError::InvalidInput(format!("{}: {e}", item.rel_path)))?;

            files.push(WorkspaceFileRecord {
                path: item.rel_path.clone(),
                sha256: digest,
                bytes: item.content.len(),
                language: lang_name.into(),
                has_syntax_errors: analysis.has_syntax_errors,
            });
            let file_id = lattice_core::file_node_id(&item.rel_path);
            file_effects.push((file_id, item.rel_path, analysis.effects));
            file_extractions.push(ext);
        }
    }

    #[cfg(feature = "ast")]
    {
        if !file_extractions.is_empty() {
            let lattice_snap = lattice_graph::GraphPipeline::builder()
                .with_resolver(lattice_graph::LangAwareResolver)
                .with_resolver(lattice_graph::HeuristicResolver)
                .with_clustering(lattice_graph::BoundaryClusteringStrategy)
                .build()
                .build(".", &file_extractions);

            for node in lattice_snap.nodes {
                insert_node(
                    &mut nodes_map,
                    WorkspaceNode {
                        id: node.id,
                        kind: map_node_kind(node.kind).into(),
                        file: node.source_file,
                        line: node.line,
                    },
                )?;
            }

            for link in lattice_snap.links {
                if !nodes_map.contains_key(&link.source) || !nodes_map.contains_key(&link.target) {
                    continue;
                }
                let rel = map_edge_kind(link.relation);
                let conf = map_confidence(link.confidence);
                insert_edge(&mut edges_map, link.source, rel, link.target, conf)?;
            }
        }

        for (file_id, rel_path, effects) in file_effects {
            for eff in effects {
                let eff_id = format!("effect:{}:{}@{}", eff.kind.as_str(), rel_path, eff.line);
                insert_node(
                    &mut nodes_map,
                    WorkspaceNode {
                        id: eff_id.clone(),
                        kind: format!("effect:{}", eff.kind.as_str()),
                        file: rel_path.clone(),
                        line: eff.line,
                    },
                )?;
                insert_edge(
                    &mut edges_map,
                    file_id.clone(),
                    WorkspaceRelation::HasEffect,
                    eff_id,
                    EdgeConfidence::Extracted,
                )?;
            }
        }
    }

    let nodes: Vec<WorkspaceNode> = nodes_map.into_values().collect();
    let edges: Vec<WorkspaceEdge> = edges_map
        .into_iter()
        .map(|((from, relation, to), confidence)| WorkspaceEdge {
            from,
            relation,
            confidence,
            to,
        })
        .collect();

    // Validate with shared Graph kernel before publishing snapshot.
    let mut snapshot = WorkspaceSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        extractor_version: format!(
            "agentkit-{}+lattice-schema-{}",
            env!("CARGO_PKG_VERSION"),
            lattice_core::GRAPH_SCHEMA_VERSION
        ),
        snapshot_sha256: String::new(),
        files,
        skipped_files,
        unsupported_files,
        nodes,
        edges,
    };
    let _ = snapshot.to_graph()?;
    snapshot.snapshot_sha256 = snapshot.compute_digest();
    Ok(snapshot)
}

#[cfg(feature = "ast")]
fn insert_node(
    map: &mut BTreeMap<String, WorkspaceNode>,
    node: WorkspaceNode,
) -> Result<(), WorkspaceError> {
    if !map.contains_key(&node.id) && map.len() >= MAX_NODES {
        return Err(WorkspaceError::Limit("workspace node limit exceeded"));
    }
    map.insert(node.id.clone(), node);
    Ok(())
}

#[cfg(feature = "ast")]
fn insert_edge(
    map: &mut BTreeMap<(String, WorkspaceRelation, String), EdgeConfidence>,
    from: String,
    relation: WorkspaceRelation,
    to: String,
    confidence: EdgeConfidence,
) -> Result<(), WorkspaceError> {
    let key = (from, relation, to);
    match map.get_mut(&key) {
        Some(existing) => {
            if confidence.rank() > existing.rank() {
                *existing = confidence;
            }
        }
        None => {
            if map.len() >= MAX_EDGES {
                return Err(WorkspaceError::Limit("workspace edge limit exceeded"));
            }
            map.insert(key, confidence);
        }
    }
    Ok(())
}

impl WorkspaceSnapshot {
    pub fn compute_digest(&self) -> String {
        let mut canonical = format!(
            "v={}\nextractor={}\n",
            self.schema_version, self.extractor_version
        );
        for f in &self.files {
            let _ = writeln!(canonical, "file:{}:{}:{}", f.path, f.sha256, f.bytes);
        }
        for n in &self.nodes {
            let _ = writeln!(canonical, "node:{}:{}:{}:{}", n.id, n.kind, n.file, n.line);
        }
        for e in &self.edges {
            let _ = writeln!(
                canonical,
                "edge:{}:{:?}:{}:{}",
                e.from,
                e.relation,
                e.confidence.as_str(),
                e.to
            );
        }
        sha256_hex(canonical.as_bytes())
    }

    pub fn verify_integrity(&self) -> Result<Graph<String, WorkspaceRelation>, WorkspaceError> {
        if self.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(WorkspaceError::InvalidInput(format!(
                "unsupported snapshot schema version: {}",
                self.schema_version
            )));
        }
        if self.compute_digest() != self.snapshot_sha256 {
            return Err(WorkspaceError::InvalidInput(
                "snapshot digest mismatch".into(),
            ));
        }
        self.to_graph()
    }

    pub fn to_graph(&self) -> Result<Graph<String, WorkspaceRelation>, WorkspaceError> {
        let mut g = Graph::new(self.nodes.iter().map(|n| n.id.clone()))
            .map_err(|e| WorkspaceError::Graph(format!("{e:?}")))?;
        for edge in &self.edges {
            g.add_edge(edge.from.clone(), edge.relation, edge.to.clone())
                .map_err(|e| WorkspaceError::Graph(format!("{e:?}")))?;
        }
        Ok(g)
    }

    /// Build a kernel graph containing only `Extracted` edges (`Inferred`/`Ambiguous` omitted).
    pub fn to_extracted_graph(&self) -> Result<Graph<String, WorkspaceRelation>, WorkspaceError> {
        let mut g = Graph::new(self.nodes.iter().map(|n| n.id.clone()))
            .map_err(|e| WorkspaceError::Graph(format!("{e:?}")))?;
        for edge in self
            .edges
            .iter()
            .filter(|e| e.confidence == EdgeConfidence::Extracted)
        {
            g.add_edge(edge.from.clone(), edge.relation, edge.to.clone())
                .map_err(|e| WorkspaceError::Graph(format!("{e:?}")))?;
        }
        Ok(g)
    }

    pub fn query_symbols(
        &self,
        needle: &str,
        limit: usize,
        budget: usize,
    ) -> Result<String, WorkspaceError> {
        let _ = self.verify_integrity()?;
        let q = needle.trim().to_lowercase();
        let mut out = format!(
            "snapshot: {}\ntrust: untrusted\nfiles: {}\nskipped: {}\nunsupported: {}\nid\tkind\tfile\tline\n",
            &self.snapshot_sha256[..16],
            self.files.len(),
            self.skipped_files.len(),
            self.unsupported_files.len()
        );
        let mut count = 0usize;
        for n in &self.nodes {
            if (q.is_empty()
                || n.id.to_lowercase().contains(&q)
                || n.kind.to_lowercase().contains(&q))
                && count < limit.min(200)
            {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    sanitize_tsv(&n.id),
                    sanitize_tsv(&n.kind),
                    sanitize_tsv(&n.file),
                    n.line
                );
                count += 1;
            }
        }
        bounded_ws(out, budget)
    }

    pub fn query_neighbors(
        &self,
        root: &str,
        depth: usize,
        budget: usize,
    ) -> Result<String, WorkspaceError> {
        let g = self.verify_integrity()?;
        let relations: BTreeSet<_> = [
            WorkspaceRelation::Contains,
            WorkspaceRelation::Imports,
            WorkspaceRelation::Calls,
            WorkspaceRelation::Inherits,
            WorkspaceRelation::Implements,
            WorkspaceRelation::References,
            WorkspaceRelation::HasEffect,
        ]
        .into_iter()
        .collect();
        let view = (Neighbors {
            root: root.to_string(),
            direction: Direction::Both,
            relations,
            max_depth: depth.min(8),
            max_nodes: 256,
            max_edges: 512,
        })
        .execute(&g)
        .map_err(ws_graph_err)?;
        let conf_map: BTreeMap<(&str, WorkspaceRelation, &str), EdgeConfidence> = self
            .edges
            .iter()
            .map(|e| ((e.from.as_str(), e.relation, e.to.as_str()), e.confidence))
            .collect();
        let mut out = String::from(
            "trust: untrusted; inferred/ambiguous edges are non-authoritative\nsource\trelation\tconfidence\ttarget\n",
        );
        for (from, rel, to) in view.edges {
            let conf = conf_map
                .get(&(from.as_str(), rel, to.as_str()))
                .copied()
                .unwrap_or(EdgeConfidence::Ambiguous);
            let _ = writeln!(
                out,
                "{}\t{:?}\t{}\t{}",
                sanitize_tsv(&from),
                rel,
                conf.as_str(),
                sanitize_tsv(&to)
            );
        }
        bounded_ws(out, budget)
    }

    pub fn query_impact(&self, root: &str, budget: usize) -> Result<String, WorkspaceError> {
        let g = self.verify_integrity()?;
        let impacted = (ImpactSet {
            roots: vec![root.to_string()],
            relation: WorkspaceRelation::Calls,
            max_nodes: 256,
        })
        .execute(&g)
        .map_err(ws_graph_err)?;
        let mut out = String::from(
            "trust: untrusted; inferred/ambiguous call edges are non-authoritative\nimpacted_symbol\n",
        );
        for id in impacted {
            let _ = writeln!(out, "{}", sanitize_tsv(&id));
        }
        bounded_ws(out, budget)
    }

    pub fn query_path(
        &self,
        from: &str,
        to: &str,
        relation: WorkspaceRelation,
        budget: usize,
    ) -> Result<String, WorkspaceError> {
        let g = self.verify_integrity()?;
        let path = (ShortestPath {
            from: from.to_string(),
            to: to.to_string(),
            relation,
        })
        .execute(&g)
        .map_err(ws_graph_err)?;
        let mut out = String::from(
            "trust: untrusted; inferred/ambiguous edges are non-authoritative\nstep\tsymbol\n",
        );
        if let Some(nodes) = path {
            for (idx, sym) in nodes.into_iter().enumerate() {
                let _ = writeln!(out, "{idx}\t{}", sanitize_tsv(&sym));
            }
        }
        bounded_ws(out, budget)
    }
}

fn ws_graph_err(err: GraphError<String>) -> WorkspaceError {
    WorkspaceError::Graph(format!("{err:?}"))
}

fn bounded_ws(out: String, budget: usize) -> Result<String, WorkspaceError> {
    let budget = budget.min(MAX_SCAN_BYTES);
    if out.len() > budget {
        Err(WorkspaceError::BudgetExceeded {
            required: out.len(),
            budget,
        })
    } else {
        Ok(out)
    }
}
