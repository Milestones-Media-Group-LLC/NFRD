use super::args::{GetArgs, ResolveArgs};
use crate::cli_types::DEFAULT_BUDGET;
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::{
    Capability, Error, Format, HydrationHit, HydrationLedger, ProjectionTier, Registry, Request,
    Resolved, TokenBudget, append_projection_meter, get_projected, get_projected_with_stats,
    render_nodes_at_tier, render_projected, render_projected_with_stats,
};
use std::sync::Mutex;

fn single_node_text(
    node: &Capability,
    format: Format,
    tier: ProjectionTier,
) -> Result<String, Error> {
    let probe = TokenBudget::bytes_only(MAX_SCAN_BYTES);
    render_projected(&Resolved { nodes: vec![node] }, format, probe, Some(tier)).map(|p| p.text)
}

enum TierOutcome {
    Fit {
        text: String,
        next_ledger: HydrationLedger,
    },
    Over {
        err: Error,
        can_step_down: bool,
    },
}

fn partition_tier_nodes<'a>(
    nodes: &[&'a Capability],
    ledger: &HydrationLedger,
    format: Format,
    tier: ProjectionTier,
) -> Result<(HydrationLedger, Vec<HydrationHit>, Vec<&'a Capability>), Error> {
    let mut next_ledger = ledger.clone();
    let mut already_hits = Vec::new();
    let mut fresh_nodes = Vec::new();
    for &node in nodes {
        let single = single_node_text(node, format, tier)?;
        match next_ledger.record_or_dedup(&node.id, None, &single, tier, false) {
            Some(hit) => already_hits.push(hit),
            None => fresh_nodes.push(node),
        }
    }
    Ok((next_ledger, already_hits, fresh_nodes))
}

fn append_already_hits(out: &mut String, hits: &[HydrationHit]) {
    if hits.is_empty() {
        return;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for hit in hits {
        out.push_str(&HydrationLedger::format_already_hydrated(hit));
        out.push('\n');
    }
}

fn try_resolve_tier(
    resolved: &Resolved<'_>,
    ledger: &HydrationLedger,
    format: Format,
    budget: TokenBudget,
    tier: ProjectionTier,
) -> TierOutcome {
    let (next_ledger, already_hits, fresh_nodes) =
        match partition_tier_nodes(&resolved.nodes, ledger, format, tier) {
            Ok(parts) => parts,
            Err(err) => {
                return TierOutcome::Over {
                    err,
                    can_step_down: true,
                };
            }
        };

    let fresh_empty = fresh_nodes.is_empty();
    let (mut combined, omitted_count) = if fresh_empty {
        (String::new(), 0)
    } else {
        let (body, omitted) = render_nodes_at_tier(&Resolved { nodes: fresh_nodes }, format, tier);
        (body, omitted.len())
    };
    append_already_hits(&mut combined, &already_hits);
    let stats = next_ledger.stats();
    let combined = append_projection_meter(&combined, tier, omitted_count, Some(&stats));

    if budget.fits(&combined) {
        TierOutcome::Fit {
            text: combined,
            next_ledger,
        }
    } else {
        TierOutcome::Over {
            err: budget.excess_error(&combined),
            can_step_down: !fresh_empty,
        }
    }
}

struct GetContext<'a> {
    node_id: &'a str,
    section: Option<&'a str>,
    format: Format,
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
    force: bool,
}

fn reproject_get_with_stats(
    registry: &Registry,
    ctx: &GetContext<'_>,
    base_tier: ProjectionTier,
    ledger: &mut HydrationLedger,
    next_ledger: HydrationLedger,
) -> Result<String, Error> {
    let current_stats = ledger.stats();
    let out = get_projected_with_stats(
        registry,
        ctx.node_id,
        ctx.section,
        ctx.format,
        ctx.budget,
        ctx.requested_tier,
        Some(&current_stats),
    )?;
    if out.report.tier != base_tier {
        let mut retry_ledger = ledger.clone();
        let retry_base = get_projected(
            registry,
            ctx.node_id,
            ctx.section,
            ctx.format,
            TokenBudget::bytes_only(MAX_SCAN_BYTES),
            Some(out.report.tier),
        )?;
        retry_ledger.record_or_dedup(
            ctx.node_id,
            ctx.section,
            &retry_base.text,
            out.report.tier,
            ctx.force,
        );
        *ledger = retry_ledger;
    } else {
        *ledger = next_ledger;
    }
    Ok(out.text)
}

pub(super) fn get_with_ledger(
    registry: &Registry,
    ledger_lock: &Mutex<HydrationLedger>,
    args: GetArgs,
) -> Result<String, Error> {
    let node = registry.get(&args.id)?;
    let ctx = GetContext {
        node_id: &node.id,
        section: args.section.as_deref(),
        format: args.format.unwrap_or_default().into(),
        budget: TokenBudget::new(args.budget.unwrap_or(DEFAULT_BUDGET), args.max_tokens),
        requested_tier: args.tier.map(Into::into),
        force: args.force.unwrap_or(false),
    };

    let base = get_projected(
        registry,
        ctx.node_id,
        ctx.section,
        ctx.format,
        ctx.budget,
        ctx.requested_tier,
    )?;
    let mut ledger = ledger_lock.lock().unwrap_or_else(|p| p.into_inner());
    let current_stats = ledger.stats();
    let mut next_ledger = ledger.clone();
    if let Some(hit) = next_ledger.record_or_dedup(
        ctx.node_id,
        ctx.section,
        &base.text,
        base.report.tier,
        ctx.force,
    ) {
        let stub = HydrationLedger::format_already_hydrated(&hit);
        let next_stats = next_ledger.stats();
        let final_text = append_projection_meter(&stub, base.report.tier, 0, Some(&next_stats));
        if !ctx.budget.fits(&final_text) {
            return Err(ctx.budget.excess_error(&final_text));
        }
        *ledger = next_ledger;
        return Ok(final_text);
    }

    if current_stats.dedup_hits > 0 {
        return reproject_get_with_stats(
            registry,
            &ctx,
            base.report.tier,
            &mut ledger,
            next_ledger,
        );
    }
    *ledger = next_ledger;
    Ok(base.text)
}

fn resolve_forced(
    resolved: &Resolved<'_>,
    ledger_lock: &Mutex<HydrationLedger>,
    format: Format,
    budget: TokenBudget,
    requested_tier: Option<ProjectionTier>,
) -> Result<String, Error> {
    let mut ledger = ledger_lock.lock().unwrap_or_else(|p| p.into_inner());
    let stats = ledger.stats();
    let out = render_projected_with_stats(resolved, format, budget, requested_tier, Some(&stats))?;
    let mut single_texts = Vec::with_capacity(resolved.nodes.len());
    for node in &resolved.nodes {
        single_texts.push(single_node_text(node, format, out.report.tier)?);
    }
    for (node, text) in resolved.nodes.iter().zip(single_texts.iter()) {
        ledger.record_or_dedup(&node.id, None, text, out.report.tier, true);
    }
    Ok(out.text)
}

pub(super) fn resolve_with_ledger(
    registry: &Registry,
    ledger_lock: &Mutex<HydrationLedger>,
    args: ResolveArgs,
) -> Result<String, Error> {
    let ids: Vec<&str> = args.ids.iter().map(String::as_str).collect();
    let resolved = registry.resolve(Request { ids: &ids })?;
    let format: Format = args.format.unwrap_or_default().into();
    let budget = TokenBudget::new(args.budget.unwrap_or(DEFAULT_BUDGET), args.max_tokens);
    let requested_tier = args.tier.map(Into::into);

    if resolved.nodes.is_empty() {
        let stats = ledger_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stats();
        return render_projected_with_stats(
            &resolved,
            format,
            budget,
            requested_tier,
            Some(&stats),
        )
        .map(|p| p.text);
    }
    if args.force.unwrap_or(false) {
        return resolve_forced(&resolved, ledger_lock, format, budget, requested_tier);
    }

    let mut ledger = ledger_lock.lock().unwrap_or_else(|p| p.into_inner());
    let mut tier_opt = Some(requested_tier.unwrap_or(ProjectionTier::Full));
    let mut last_err = None;
    while let Some(tier) = tier_opt {
        match try_resolve_tier(&resolved, &ledger, format, budget, tier) {
            TierOutcome::Fit { text, next_ledger } => {
                *ledger = next_ledger;
                return Ok(text);
            }
            TierOutcome::Over { err, can_step_down } => {
                last_err = Some(err);
                if requested_tier.is_some() || !can_step_down {
                    break;
                }
                tier_opt = tier.step_down();
            }
        }
    }
    Err(last_err.unwrap_or(Error::BudgetExceeded {
        required: 0,
        budget: budget.clamped_bytes(),
    }))
}
