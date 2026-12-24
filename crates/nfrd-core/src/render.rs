mod projected;
pub use projected::{
    get_projected, get_projected_with_stats, prime_projected, prime_projected_with_stats,
    render_nodes_at_tier, render_projected, render_projected_with_stats,
};

use crate::economy::{LedgerStats, ProjectionTier, append_search_meter};
use crate::{Capability, Error, Registry, Relation, Resolved};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Format {
    #[default]
    Markdown,
    Yaml,
    Tsv,
}

/// A hard byte budget, NOT a token estimate. Never truncate mandatory content.
pub fn render(resolved: &Resolved<'_>, format: Format, budget: usize) -> Result<String, Error> {
    let (output, _) = projected::render_nodes_at_tier(resolved, format, ProjectionTier::Full);
    bounded(output, budget)
}

fn section_limit(node: &Capability, tier: ProjectionTier) -> usize {
    match tier {
        ProjectionTier::Full => node.sections.len(),
        ProjectionTier::Compact => node.sections.len().min(1),
        ProjectionTier::Index | ProjectionTier::ReferenceOnly => 0,
    }
}

fn render_markdown_node(output: &mut String, node: &Capability, tier: ProjectionTier) {
    let requires_only = tier != ProjectionTier::Full;
    if tier == ProjectionTier::Index {
        let _ = writeln!(
            output,
            "## {} [{}@{} ({})]\n{}",
            node.title,
            node.id,
            node.version,
            node.content.kind(),
            node.summary
        );
    } else {
        let _ = writeln!(
            output,
            "## {} [{}@{}]\n{}",
            node.title, node.id, node.version, node.summary
        );
    }
    for section in node.sections.iter().take(section_limit(node, tier)) {
        let _ = writeln!(output, "### {}\n{}", section.id, section.text);
    }
    for link in node.links.iter() {
        if !requires_only || link.relation == Relation::Requires {
            let _ = writeln!(output, "- {:?}: {}", link.relation, link.target);
        }
    }
}

fn render_yaml_node(output: &mut String, node: &Capability, tier: ProjectionTier) {
    let requires_only = tier != ProjectionTier::Full;
    let limit = section_limit(node, tier);
    let _ = writeln!(
        output,
        "- id: {}\n  version: {}\n  kind: {}\n  summary: {}",
        quoted(&node.id),
        quoted(&node.version),
        node.content.kind(),
        quoted(&node.summary)
    );
    if limit > 0 {
        output.push_str("  sections:\n");
        for section in node.sections.iter().take(limit) {
            let _ = writeln!(
                output,
                "    {}: {}",
                quoted(&section.id),
                quoted(&section.text)
            );
        }
    }
    let has_visible_links = node
        .links
        .iter()
        .any(|l| !requires_only || l.relation == Relation::Requires);
    if has_visible_links {
        output.push_str("  links:\n");
        for link in node.links.iter() {
            if requires_only && link.relation != Relation::Requires {
                continue;
            }
            let relation = match link.relation {
                Relation::Requires => "requires",
                Relation::Recommends => "recommends",
            };
            let _ = writeln!(output, "    - {}: {}", relation, quoted(&link.target));
        }
    }
}

fn render_tsv_node(output: &mut String, node: &Capability, tier: ProjectionTier) {
    let requires_only = tier != ProjectionTier::Full;
    let _ = writeln!(
        output,
        "{}\t{}\tsummary\t{}",
        field(&node.id),
        node.content.kind(),
        field(&node.summary)
    );
    for section in node.sections.iter().take(section_limit(node, tier)) {
        let _ = writeln!(
            output,
            "{}\t{}\t{}\t{}",
            field(&node.id),
            node.content.kind(),
            field(&section.id),
            field(&section.text)
        );
    }
    for link in node.links.iter() {
        if !requires_only || link.relation == Relation::Requires {
            let _ = writeln!(
                output,
                "{}\t{}\t{:?}\t{}",
                field(&node.id),
                node.content.kind(),
                link.relation,
                field(&link.target)
            );
        }
    }
}

fn quoted(s: &str) -> String {
    // JSON-compatible YAML double-quoted scalar; preserves line breaks.
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn bounded(output: String, budget: usize) -> Result<String, Error> {
    let budget = budget.min(crate::security::MAX_SCAN_BYTES);
    if output.len() > budget {
        Err(Error::BudgetExceeded {
            required: output.len(),
            budget,
        })
    } else {
        Ok(output)
    }
}

fn index_with_count<'a>(nodes: impl IntoIterator<Item = &'a Capability>) -> (String, usize) {
    let mut output = String::from("id\tkind\taliases\tsummary\n");
    let mut count = 0usize;
    for node in nodes {
        count += 1;
        let aliases = node
            .aliases
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            output,
            "{}\t{}\t{}\t{}",
            field(&node.id),
            node.content.kind(),
            field(&aliases),
            field(&node.summary)
        );
    }
    (output, count)
}

pub fn index<'a>(nodes: impl IntoIterator<Item = &'a Capability>) -> String {
    index_with_count(nodes).0
}

pub fn bounded_index<'a>(
    nodes: impl IntoIterator<Item = &'a Capability>,
    budget: usize,
) -> Result<String, Error> {
    bounded_index_with_stats(nodes, budget, None)
}

pub fn bounded_index_with_stats<'a>(
    nodes: impl IntoIterator<Item = &'a Capability>,
    budget: usize,
    stats: Option<&LedgerStats>,
) -> Result<String, Error> {
    let (body, matches) = index_with_count(nodes);
    bounded(append_search_meter(&body, matches, stats), budget)
}

fn append_collapsed_upstreams(result: &mut String, registry: &Registry) {
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for node in registry.enabled_nodes() {
        if let Some(upstream_id) = node.feature.upstream_id() {
            *counts.entry(upstream_id).or_insert(0) += 1;
        }
    }
    if counts.is_empty() {
        return;
    }
    result.push_str(
        "\n# upstream_catalogs (collapsed; discover with search, hydrate with get/resolve)\nupstream\ttools\thint\n",
    );
    for (upstream_id, count) in counts {
        let _ = writeln!(
            result,
            "{}\t{count}\tsearch \"upstream.{}\"",
            field(upstream_id),
            field(upstream_id)
        );
    }
}

fn prime_base(registry: &Registry) -> String {
    let features = registry
        .features()
        .map(|f| f.name())
        .collect::<Vec<_>>()
        .join(", ");
    let mut result = format!(
        "# nfrd bootstrap\nEnabled: {features} | Ruleset: {}\nTools: search, get, links, resolve, run, scan, extract (CLI: nfrd --help)\nGates: nfrd scan; barberism.audit; design.ui-audit. Context is non-authoritative.\n",
        crate::security::RULESET_VERSION
    );
    result.push_str(&index(
        registry
            .enabled_nodes()
            .filter(|n| n.feature.upstream_id().is_none()),
    ));
    append_collapsed_upstreams(&mut result, registry);
    result
}

pub fn prime(registry: &Registry, budget: usize) -> Result<String, Error> {
    bounded(prime_base(registry), budget)
}

/// Explicit hydration of one node or one section. Use resolve for dependencies.
pub fn get(
    registry: &Registry,
    id: &str,
    section: Option<&str>,
    format: Format,
    budget: usize,
) -> Result<String, Error> {
    let node = registry.get(id)?;
    registry.resolve(crate::Request {
        ids: &[node.id.as_ref()],
    })?;
    match section {
        None => render(&Resolved { nodes: vec![node] }, format, budget),
        Some("summary") => bounded(node.summary.to_string(), budget),
        Some(id) => {
            let section = node
                .sections
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(|| Error::NotFound(format!("{}#{id}", node.id)))?;
            bounded(section.text.to_string(), budget)
        }
    }
}
