use crate::hash::sha256_hex;
use crate::security::MAX_SCAN_BYTES;
use std::collections::{BTreeSet, VecDeque};

use super::{MAX_LEDGER_ENTRIES, MAX_PRUNE_SELECTORS, ProjectionTier, estimate_tokens};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SelectorKind {
    Exact(String),
    Prefix(String),
}

impl SelectorKind {
    pub fn matches(&self, cap_id: &str) -> bool {
        match self {
            Self::Exact(id) => cap_id == id,
            Self::Prefix(prefix) => {
                if prefix.ends_with('.') {
                    cap_id.starts_with(prefix)
                } else {
                    cap_id == prefix
                        || (cap_id.starts_with(prefix)
                            && cap_id.as_bytes().get(prefix.len()) == Some(&b'.'))
                }
            }
        }
    }
}

fn is_valid_selector_stem(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
}

fn parse_selector(raw: &str) -> Result<SelectorKind, String> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(format!("invalid selector length: {raw:?}"));
    }
    if let Some(stem) = raw.strip_suffix(".*") {
        if !is_valid_selector_stem(stem) {
            return Err(format!("invalid prefix selector: {raw:?}"));
        }
        Ok(SelectorKind::Prefix(format!("{stem}.")))
    } else if is_valid_selector_stem(raw) {
        Ok(SelectorKind::Exact(raw.to_string()))
    } else {
        Err(format!("invalid selector: {raw:?}"))
    }
}

fn parse_selector_list(raw: &[String], label: &str) -> Result<Vec<SelectorKind>, String> {
    if raw.len() > MAX_PRUNE_SELECTORS {
        return Err(format!(
            "{label} selector count {} exceeds limit {MAX_PRUNE_SELECTORS}",
            raw.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        if !seen.insert(item.as_str()) {
            return Err(format!("duplicate {label} selector: {item}"));
        }
        out.push(parse_selector(item)?);
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PruningPolicy {
    pub focus: Vec<SelectorKind>,
    pub exclude: Vec<SelectorKind>,
}

impl PruningPolicy {
    pub fn parse(focus: &[String], exclude: &[String]) -> Result<Self, String> {
        Ok(Self {
            focus: parse_selector_list(focus, "focus")?,
            exclude: parse_selector_list(exclude, "exclude")?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.focus.is_empty() && self.exclude.is_empty()
    }

    pub fn retains(&self, cap_id: &str) -> bool {
        let focused = self.focus.is_empty() || self.focus.iter().any(|sel| sel.matches(cap_id));
        let excluded = self.exclude.iter().any(|sel| sel.matches(cap_id));
        focused && !excluded
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct HydrationKey {
    pub capability_id: String,
    pub section_id: Option<String>,
    pub content_sha256: String,
    pub tier: ProjectionTier,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HydrationHit {
    pub capability_id: String,
    pub section_id: Option<String>,
    pub tier: ProjectionTier,
    pub content_sha256: String,
    pub saved_bytes: usize,
    pub saved_tokens: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LedgerStats {
    pub hydrated_entries: usize,
    pub dedup_hits: usize,
    pub saved_tokens: usize,
    pub saved_bytes: usize,
    pub loop_warnings: usize,
    pub assist_tokens_spent: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HydrationLedger {
    entries: BTreeSet<HydrationKey>,
    order: VecDeque<HydrationKey>,
    dedup_hits: usize,
    saved_tokens: usize,
    saved_bytes: usize,
    loop_warnings: usize,
    assist_tokens_spent: usize,
}

impl HydrationLedger {
    pub fn record_assist_event(&mut self, loop_warning: bool, assist_tokens: usize) {
        if loop_warning {
            self.loop_warnings = self.loop_warnings.saturating_add(1);
        }
        self.assist_tokens_spent = self.assist_tokens_spent.saturating_add(assist_tokens);
    }

    pub fn record_or_dedup(
        &mut self,
        capability_id: &str,
        section_id: Option<&str>,
        content: &str,
        tier: ProjectionTier,
        force: bool,
    ) -> Option<HydrationHit> {
        let content_sha256 = sha256_hex(content.as_bytes());
        let key = HydrationKey {
            capability_id: capability_id.to_string(),
            section_id: section_id.map(str::to_string),
            content_sha256: content_sha256.clone(),
            tier,
        };

        if !force && self.entries.contains(&key) {
            let saved_bytes = content.len();
            let saved_tokens = estimate_tokens(content);
            self.dedup_hits = self.dedup_hits.saturating_add(1);
            self.saved_bytes = self.saved_bytes.saturating_add(saved_bytes);
            self.saved_tokens = self.saved_tokens.saturating_add(saved_tokens);
            return Some(HydrationHit {
                capability_id: key.capability_id,
                section_id: key.section_id,
                tier,
                content_sha256,
                saved_bytes,
                saved_tokens,
            });
        }

        if !self.entries.contains(&key) {
            while self.entries.len() >= MAX_LEDGER_ENTRIES.min(MAX_SCAN_BYTES) {
                let Some(evicted) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&evicted);
            }
            if self.entries.insert(key.clone()) {
                self.order.push_back(key);
            }
        }
        None
    }

    pub fn format_already_hydrated(hit: &HydrationHit) -> String {
        let section = hit.section_id.as_deref().unwrap_or("*");
        let short_sha = hit.content_sha256.get(..16).unwrap_or(&hit.content_sha256);
        format!(
            "[already_hydrated] id={} section={} tier={} sha256={} saved_bytes={} saved_tokens={} hint=pass force=true to re-hydrate",
            hit.capability_id,
            section,
            hit.tier.as_str(),
            short_sha,
            hit.saved_bytes,
            hit.saved_tokens
        )
    }

    pub fn stats(&self) -> LedgerStats {
        LedgerStats {
            hydrated_entries: self.entries.len(),
            dedup_hits: self.dedup_hits,
            saved_tokens: self.saved_tokens,
            saved_bytes: self.saved_bytes,
            loop_warnings: self.loop_warnings,
            assist_tokens_spent: self.assist_tokens_spent,
        }
    }
}

pub const MAX_FAILURE_BUCKETS: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoopWarning {
    pub tool_id: String,
    pub repeats: usize,
    pub turn_failures: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FailureLoopTracker {
    buckets: std::collections::BTreeMap<(String, String, String), usize>,
    order: VecDeque<(String, String, String)>,
    turn_failures: usize,
    repeat_threshold: usize,
}

impl FailureLoopTracker {
    pub fn new(repeat_threshold: usize) -> Self {
        Self {
            buckets: std::collections::BTreeMap::new(),
            order: VecDeque::new(),
            turn_failures: 0,
            repeat_threshold: repeat_threshold.max(2),
        }
    }

    pub fn record_success(&mut self) {
        self.turn_failures = 0;
    }

    pub fn record_failure(
        &mut self,
        tool_id: &str,
        args_sha256: &str,
        error_sha256: &str,
    ) -> Option<LoopWarning> {
        self.turn_failures = self.turn_failures.saturating_add(1);
        let key = (
            tool_id.to_string(),
            args_sha256.to_string(),
            error_sha256.to_string(),
        );
        if !self.buckets.contains_key(&key) {
            while self.buckets.len() >= MAX_FAILURE_BUCKETS {
                let Some(evicted) = self.order.pop_front() else {
                    break;
                };
                self.buckets.remove(&evicted);
            }
            self.order.push_back(key.clone());
        }
        let count = self.buckets.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        if *count >= self.repeat_threshold {
            Some(LoopWarning {
                tool_id: tool_id.to_string(),
                repeats: *count,
                turn_failures: self.turn_failures,
            })
        } else {
            None
        }
    }

    pub fn format_loop_warning(warning: &LoopWarning) -> String {
        format!(
            "[loop_warning] tool={} repeats={} turn_failures={} hint=avoid repeating identical failing call; inspect schema or change approach",
            warning.tool_id, warning.repeats, warning.turn_failures
        )
    }
}
