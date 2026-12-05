//! Pure domain model and Graph<String, WorkspaceRelation> queries for user-authorized
//! CLI workspace snapshots. No filesystem I/O occurs in `agentkit-core`.
use super::{
    Graph, GraphError, MAX_EDGES, MAX_NODES,
    extract::{CodeLang, EffectKind, SymbolKind, analyze_code},
    strategy::{Direction, ImpactSet, Neighbors, ShortestPath, Strategy},
};
use crate::hash::sha256_hex;
use crate::security::MAX_SCAN_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const MAX_WORKSPACE_FILES: usize = 512;
pub const MAX_WORKSPACE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[cfg_attr(feature = "ast", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ast", serde(rename_all = "snake_case"))]
pub enum WorkspaceRelation {
    Contains,
    Imports,
    Calls,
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
    let mut raw_calls: Vec<(String, String)> = Vec::new();
    let mut edges_set: BTreeSet<(String, WorkspaceRelation, String)> = BTreeSet::new();
    let mut short_name_defs: BTreeMap<String, Vec<String>> = BTreeMap::new();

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
        let Some((lang, lang_name)) = classify_ext(&item.rel_path) else {
            unsupported_files.push(item.rel_path);
            continue;
        };

        let analysis = analyze_code(lang, &item.content)
            .map_err(|e| WorkspaceError::InvalidInput(format!("{}: {e:?}", item.rel_path)))?;
        let digest = sha256_hex(item.content.as_bytes());
        files.push(WorkspaceFileRecord {
            path: item.rel_path.clone(),
            sha256: digest,
            bytes: item.content.len(),
            language: lang_name.into(),
            has_syntax_errors: analysis.has_syntax_errors,
        });

        let file_node_id = format!("file:{}", item.rel_path);
        insert_node(
            &mut nodes_map,
            WorkspaceNode {
                id: file_node_id.clone(),
                kind: "file".into(),
                file: item.rel_path.clone(),
                line: 1,
            },
        )?;

        let mut sym_ids: Vec<String> = Vec::with_capacity(analysis.symbols.len());
        for sym in &analysis.symbols {
            let parent_id = sym
                .parent_index
                .and_then(|idx| sym_ids.get(idx))
                .cloned()
                .unwrap_or_else(|| file_node_id.clone());
            match sym.kind {
                SymbolKind::Module | SymbolKind::Function | SymbolKind::TypeDef => {
                    let sym_id = format!("{}::{}@{}", item.rel_path, sym.name, sym.line);
                    insert_node(
                        &mut nodes_map,
                        WorkspaceNode {
                            id: sym_id.clone(),
                            kind: sym.kind.as_str().into(),
                            file: item.rel_path.clone(),
                            line: sym.line,
                        },
                    )?;
                    edges_set.insert((parent_id, WorkspaceRelation::Contains, sym_id.clone()));
                    short_name_defs
                        .entry(sym.name.clone())
                        .or_default()
                        .push(sym_id.clone());
                    sym_ids.push(sym_id);
                }
                SymbolKind::Import => {
                    let imp_id = format!("import:{}::{}@{}", item.rel_path, sym.name, sym.line);
                    insert_node(
                        &mut nodes_map,
                        WorkspaceNode {
                            id: imp_id.clone(),
                            kind: "import".into(),
                            file: item.rel_path.clone(),
                            line: sym.line,
                        },
                    )?;
                    edges_set.insert((parent_id, WorkspaceRelation::Imports, imp_id.clone()));
                    sym_ids.push(imp_id);
                }
                SymbolKind::CallSite => {
                    raw_calls.push((parent_id.clone(), sym.name.clone()));
                    sym_ids.push(parent_id);
                }
            }
        }

        for eff in &analysis.effects {
            let eff_id = format!(
                "effect:{}:{}@{}",
                eff.kind.as_str(),
                item.rel_path,
                eff.line
            );
            insert_node(
                &mut nodes_map,
                WorkspaceNode {
                    id: eff_id.clone(),
                    kind: format!("effect:{}", eff.kind.as_str()),
                    file: item.rel_path.clone(),
                    line: eff.line,
                },
            )?;
            edges_set.insert((file_node_id.clone(), WorkspaceRelation::HasEffect, eff_id));
        }
    }

    // Conservatively link unambiguous symbol call targets; never invent ambiguous edges.
    for (caller_id, callee_expr) in raw_calls {
        let short = callee_expr
            .rsplit([':', '.'])
            .next()
            .unwrap_or(&callee_expr)
            .trim();
        if let Some(targets) = short_name_defs.get(short)
            && targets.len() == 1
            && nodes_map.contains_key(&caller_id)
        {
            edges_set.insert((caller_id, WorkspaceRelation::Calls, targets[0].clone()));
        }
    }

    if edges_set.len() > MAX_EDGES {
        return Err(WorkspaceError::Limit("workspace edge limit exceeded"));
    }

    let nodes: Vec<WorkspaceNode> = nodes_map.into_values().collect();
    let edges: Vec<WorkspaceEdge> = edges_set
        .into_iter()
        .map(|(from, relation, to)| WorkspaceEdge { from, relation, to })
        .collect();

    // Validate with shared Graph kernel before publishing snapshot.
    let mut snapshot = WorkspaceSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        extractor_version: env!("CARGO_PKG_VERSION").into(),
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
            let _ = writeln!(canonical, "edge:{}:{:?}:{}", e.from, e.relation, e.to);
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

    pub fn query_symbols(
        &self,
        needle: &str,
        limit: usize,
        budget: usize,
    ) -> Result<String, WorkspaceError> {
        let _ = self.verify_integrity()?;
        let q = needle.trim().to_lowercase();
        let mut out = format!(
            "snapshot: {}\nfiles: {}\nskipped: {}\nunsupported: {}\nid\tkind\tfile\tline\n",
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
        let mut out = String::from("source\trelation\ttarget\n");
        for (from, rel, to) in view.edges {
            let _ = writeln!(
                out,
                "{}\t{:?}\t{}",
                sanitize_tsv(&from),
                rel,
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
        let mut out = String::from("impacted_symbol\n");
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
        let mut out = String::from("step\tsymbol\n");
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

#[allow(dead_code)]
const _: fn(EffectKind) = |_| {};
