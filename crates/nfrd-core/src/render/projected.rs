#![forbid(unsafe_code)]

use super::{
    Format, field, prime_base, quoted, render_markdown_node, render_tsv_node, render_yaml_node,
};
use crate::economy::{
    LedgerStats, MAX_WORKSPACE_FACTS, ProjectedOutput, ProjectionReport, ProjectionTier,
    TokenBudget, WorkspaceFact, append_projection_meter, estimate_tokens, validate_workspace_fact,
};
use crate::{Capability, Error, Registry, Relation, Resolved};
use std::fmt::Write as _;

fn push_unique_omitted(omitted: &mut Vec<String>, entry: String) {
    if !omitted.contains(&entry) {
        omitted.push(entry);
    }
}

fn collect_omitted_optional(node: &Capability, tier: ProjectionTier, omitted: &mut Vec<String>) {
    let limit = match tier {
        ProjectionTier::Full => None,
        ProjectionTier::Compact => Some(1),
        ProjectionTier::Index | ProjectionTier::ReferenceOnly => Some(0),
    };
    if let Some(limit) = limit {
        for section in node.sections.iter().skip(limit) {
            push_unique_omitted(omitted, format!("{}#{}", node.id, section.id));
        }
    }
    if tier != ProjectionTier::Full {
        for link in node.links.iter() {
            if link.relation == Relation::Recommends {
                push_unique_omitted(omitted, link.target.to_string());
            }
        }
    }
}

fn render_reference_only_node(output: &mut String, node: &Capability, format: Format) {
    let reqs: Vec<&str> = node
        .links
        .iter()
        .filter(|l| l.relation == Relation::Requires)
        .map(|l| l.target.as_ref())
        .collect();
    match format {
        Format::Markdown if reqs.is_empty() => {
            let _ = writeln!(
                output,
                "- {}@{} ({})",
                node.id,
                node.version,
                node.content.kind()
            );
        }
        Format::Markdown => {
            let _ = writeln!(
                output,
                "- {}@{} ({}) requires: {}",
                node.id,
                node.version,
                node.content.kind(),
                reqs.join(", ")
            );
        }
        Format::Yaml => {
            let _ = writeln!(
                output,
                "- id: {}\n  version: {}\n  kind: {}",
                quoted(&node.id),
                quoted(&node.version),
                node.content.kind()
            );
            if !reqs.is_empty() {
                output.push_str("  requires:\n");
                for req in reqs {
                    let _ = writeln!(output, "    - {}", quoted(req));
                }
            }
        }
        Format::Tsv => {
            let req_cell = if reqs.is_empty() {
                "-".to_string()
            } else {
                reqs.join(",")
            };
            let _ = writeln!(
                output,
                "{}@{}\t{}\t{}",
                field(&node.id),
                field(&node.version),
                node.content.kind(),
                field(&req_cell)
            );
        }
    }
}

pub fn render_nodes_at_tier(
    resolved: &Resolved<'_>,
    format: Format,
    tier: ProjectionTier,
) -> (String, Vec<String>) {
    let mut output = String::new();
    let mut omitted_optional = Vec::new();
    for node in &resolved.nodes {
        collect_omitted_optional(node, tier, &mut omitted_optional);
        if tier == ProjectionTier::ReferenceOnly {
            render_reference_only_node(&mut output, node, format);
            continue;
        }
        match format {
            Format::Markdown => render_markdown_node(&mut output, node, tier),
            Format::Yaml => render_yaml_node(&mut output, node, tier),
            Format::Tsv => render_tsv_node(&mut output, node, tier),
        }
    }
    (output, omitted_optional)
}

fn finalize_tier_output(
    body: String,
    omitted_optional: Vec<String>,
    tier: ProjectionTier,
    stats: Option<&LedgerStats>,
) -> (String, Vec<String>) {
    let text = append_projection_meter(&body, tier, omitted_optional.len(), stats);
    (text, omitted_optional)
}

fn build_projected_output(
    text: String,
    tier: ProjectionTier,
    omitted_optional: Vec<String>,
) -> ProjectedOutput {
    ProjectedOutput {
        report: ProjectionReport {
            tier,
            bytes: text.len(),
            estimated_tokens: estimate_tokens(&text),
            omitted_optional,
        },
        text,
    }
}

fn select_tier<F>(
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
    mut render_at: F,
) -> Result<ProjectedOutput, Error>
where
    F: FnMut(ProjectionTier) -> (String, Vec<String>),
{
    if let Some(tier) = requested_tier {
        let (text, omitted_optional) = render_at(tier);
        if !budget.fits(&text) {
            return Err(budget.excess_error(&text));
        }
        return Ok(build_projected_output(text, tier, omitted_optional));
    }

    let mut tier = Some(ProjectionTier::Full);
    let mut last_text = String::new();
    while let Some(current) = tier {
        let (text, omitted_optional) = render_at(current);
        if budget.fits(&text) {
            return Ok(build_projected_output(text, current, omitted_optional));
        }
        last_text = text;
        tier = current.step_down();
    }
    Err(budget.excess_error(&last_text))
}

/// Adaptive projection of resolved capabilities under a byte and optional token budget.
/// Mandatory closure nodes are never dropped.
pub fn render_projected(
    resolved: &Resolved<'_>,
    format: Format,
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
) -> Result<ProjectedOutput, Error> {
    render_projected_with_stats(resolved, format, budget, requested_tier, None)
}

/// Adaptive projection of resolved capabilities with optional session dedup stats on the meter.
pub fn render_projected_with_stats(
    resolved: &Resolved<'_>,
    format: Format,
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
    stats: Option<&LedgerStats>,
) -> Result<ProjectedOutput, Error> {
    select_tier(budget, requested_tier, |tier| {
        let (body, omitted) = render_nodes_at_tier(resolved, format, tier);
        finalize_tier_output(body, omitted, tier, stats)
    })
}

fn append_full_facts(out: &mut String, facts: &[WorkspaceFact]) {
    if facts.is_empty() {
        return;
    }
    out.push_str(
        "\n# workspace_facts (untrusted_repo_context; non_authoritative)\nid\tsummary\tcommand_hint\tsource_path\n",
    );
    for fact in facts {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}",
            field(&fact.id),
            field(&fact.summary),
            field(fact.command_hint.as_deref().unwrap_or("-")),
            field(fact.source_path.as_deref().unwrap_or("-")),
        );
    }
}

fn append_compact_facts(
    out: &mut String,
    facts: &[WorkspaceFact],
    omitted_optional: &mut Vec<String>,
) {
    if facts.is_empty() {
        return;
    }
    out.push_str("\n# workspace_facts (untrusted_repo_context; non_authoritative)\nid\tsummary\n");
    for fact in facts {
        let _ = writeln!(out, "{}\t{}", field(&fact.id), field(&fact.summary));
        if fact.command_hint.is_some() {
            omitted_optional.push(format!("fact:{}.command_hint", fact.id));
        }
        if fact.source_path.is_some() {
            omitted_optional.push(format!("fact:{}.source_path", fact.id));
        }
    }
}

fn render_reference_only_prime(registry: &Registry) -> String {
    let features = registry
        .features()
        .map(|f| f.name())
        .collect::<Vec<_>>()
        .join(", ");
    let enabled_ids = registry
        .enabled_nodes()
        .filter(|n| n.feature.upstream_id().is_none())
        .map(|n| n.id.as_ref())
        .collect::<Vec<_>>()
        .join(", ");
    let mut upstream_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for node in registry.enabled_nodes() {
        if let Some(id) = node.feature.upstream_id() {
            *upstream_counts.entry(id).or_insert(0) += 1;
        }
    }
    if upstream_counts.is_empty() {
        format!("Enabled: {features}\nCapabilities: {enabled_ids}\n")
    } else {
        let upstreams = upstream_counts
            .into_iter()
            .map(|(id, count)| format!("{id}({count})"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("Enabled: {features}\nCapabilities: {enabled_ids}\nUpstreams: {upstreams}\n")
    }
}

fn render_prime_tier(
    registry: &Registry,
    facts: &[WorkspaceFact],
    tier: ProjectionTier,
) -> (String, Vec<String>) {
    let mut omitted_optional = Vec::new();
    let body = match tier {
        ProjectionTier::Full => {
            let mut out = prime_base(registry);
            append_full_facts(&mut out, facts);
            out
        }
        ProjectionTier::Compact => {
            let mut out = prime_base(registry);
            append_compact_facts(&mut out, facts, &mut omitted_optional);
            out
        }
        ProjectionTier::Index => {
            for fact in facts {
                omitted_optional.push(format!("fact:{}", fact.id));
            }
            prime_base(registry)
        }
        ProjectionTier::ReferenceOnly => {
            for fact in facts {
                omitted_optional.push(format!("fact:{}", fact.id));
            }
            render_reference_only_prime(registry)
        }
    };
    (body, omitted_optional)
}

/// Adaptive `prime` projection with optional scanner-validated untrusted `workspace_facts`.
pub fn prime_projected(
    registry: &Registry,
    facts: &[WorkspaceFact],
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
) -> Result<ProjectedOutput, Error> {
    prime_projected_with_stats(registry, facts, budget, requested_tier, None)
}

/// Adaptive `prime` projection with optional session dedup stats on the 1-line meter.
pub fn prime_projected_with_stats(
    registry: &Registry,
    facts: &[WorkspaceFact],
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
    stats: Option<&LedgerStats>,
) -> Result<ProjectedOutput, Error> {
    if facts.len() > MAX_WORKSPACE_FACTS {
        return Err(Error::InputLimit);
    }
    for fact in facts {
        validate_workspace_fact(fact).map_err(Error::SecurityRejected)?;
    }

    select_tier(budget, requested_tier, |tier| {
        let (body, omitted) = render_prime_tier(registry, facts, tier);
        finalize_tier_output(body, omitted, tier, stats)
    })
}

/// Adaptive projection of a single node or explicit section under a byte and optional token budget.
pub fn get_projected(
    registry: &Registry,
    id: &str,
    section: Option<&str>,
    format: Format,
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
) -> Result<ProjectedOutput, Error> {
    get_projected_with_stats(registry, id, section, format, budget, requested_tier, None)
}

/// Adaptive single-node/section projection with optional session dedup stats on the 1-line meter.
pub fn get_projected_with_stats(
    registry: &Registry,
    id: &str,
    section: Option<&str>,
    format: Format,
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
    stats: Option<&LedgerStats>,
) -> Result<ProjectedOutput, Error> {
    let node = registry.get(id)?;
    registry.resolve(crate::Request {
        ids: &[node.id.as_ref()],
    })?;
    let body = match section {
        None => {
            return render_projected_with_stats(
                &Resolved { nodes: vec![node] },
                format,
                budget,
                requested_tier,
                stats,
            );
        }
        Some("summary") => node.summary.to_string(),
        Some(sec_id) => node
            .sections
            .iter()
            .find(|s| s.id == sec_id)
            .ok_or_else(|| Error::NotFound(format!("{}#{sec_id}", node.id)))?
            .text
            .to_string(),
    };
    let tier = requested_tier.unwrap_or(ProjectionTier::Full);
    let (text, omitted_optional) = finalize_tier_output(body, Vec::new(), tier, stats);
    if !budget.fits(&text) {
        return Err(budget.excess_error(&text));
    }
    Ok(build_projected_output(text, tier, omitted_optional))
}
