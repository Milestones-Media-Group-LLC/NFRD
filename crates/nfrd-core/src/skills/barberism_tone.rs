//! Tone selection and blunt, zero-fluff, non-vulgar remediation directives for Barberism.

use super::barberism::AuditFinding;
use crate::Error;
use std::fmt::Write as _;

/// Output tone for Barberism audit reports.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BarberismTone {
    #[default]
    Standard,
    Barbaric,
}

impl BarberismTone {
    /// Canonical lowercase directive/report label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Barbaric => "barbaric",
        }
    }

    fn parse(spec: &str) -> Result<Self, Error> {
        match spec {
            "standard" => Ok(Self::Standard),
            "barbaric" => Ok(Self::Barbaric),
            _ => Err(Error::NotFound("unsupported tone directive".into())),
        }
    }
}

/// Strip an optional leading `tone:<name>` directive line.
/// Fails closed on unknown or empty tone values.
pub(crate) fn strip_tone_header(
    normalized: &str,
) -> Result<(Option<BarberismTone>, &str, usize), Error> {
    let (first_line, rest) = normalized.split_once('\n').unwrap_or((normalized, ""));
    let trimmed = first_line.trim();
    if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("tone:") {
        let spec = trimmed[5..].trim().to_ascii_lowercase();
        let tone = BarberismTone::parse(&spec)?;
        return Ok((Some(tone), rest, 1));
    }
    Ok((None, normalized, 0))
}

/// Emit tone metadata lines only for non-default tones so `Standard` output stays unchanged.
pub(crate) fn write_tone_header(out: &mut String, tone: BarberismTone, verdict: &str) {
    if tone != BarberismTone::Barbaric {
        return;
    }
    let note = match verdict {
        "Trim" => "Zero bloat found. Keep it this way. Do not touch what is already clean.",
        "Review" => {
            "Sloppy. Fix every finding below before you call this done. Cut fluff. No excuses."
        }
        _ => {
            "Disaster. Stop writing spaghetti and clean this up now. Every line below is your mess."
        }
    };
    let _ = writeln!(out, "tone: {}", tone.as_str());
    let _ = writeln!(out, "verdict_note: {note}");
}

const BARBARIC_ACTIONS: &[(&str, &str)] = &[
    (
        "BRB-000",
        "Stop dumping giant files. Split this monolith along top-level declarations before re-auditing.",
    ),
    (
        "BRB-001",
        "Function is absurdly long. Chop it into small, single-job helpers or delete the dead weight.",
    ),
    (
        "BRB-002",
        "Deep nesting makes you look lost. Flatten it with early returns and guard clauses now.",
    ),
    (
        "BRB-003",
        "Branch soup. Replace this tangled mess with a lookup table, enum match, or focused helpers.",
    ),
    (
        "BRB-004",
        "Too many parameters. Stop passing a grocery list. Bundle them into one typed struct.",
    ),
    (
        "BRB-005",
        "Useless single-method abstraction. Delete the wrapper trait or interface and use the concrete type.",
    ),
    (
        "BRB-006",
        "Pointless pass-through wrapper. Inline it. Indirection for zero reason is pure bloat.",
    ),
    (
        "BRB-007",
        "Comment bloat and noisy banners. Delete the obvious narration. Good code explains itself.",
    ),
    (
        "BRB-008",
        "Import sprawl. Stop dragging in half the world. Trim unused and fragmented imports.",
    ),
    (
        "BRB-009",
        "Bloated file. You let this grow way past the limit. Split it along domain boundaries.",
    ),
    (
        "BRB-010",
        "Lazy error swallowing or panic spam. Stop hiding failures. Return typed errors explicitly.",
    ),
    (
        "BRD-001",
        "Diff sprawl. Stop touching everything at once. Split this into small, focused patches.",
    ),
    (
        "BRD-002",
        "Massive diff dump. Cut speculative code and break this into minimal reviewable slices.",
    ),
    (
        "BRD-003",
        "Wall of new code with zero deletions and zero tests. Prune the fluff and add tests now.",
    ),
    (
        "BRD-004",
        "Mixed subsystems in one patch. Stop stapling unrelated edits together. Isolate concerns.",
    ),
    (
        "BRD-005",
        "Comment spam in your diff. Delete the narration and let clear names do the talking.",
    ),
    (
        "BRD-006",
        "Leftover debug junk and TODOs. Clean up after yourself before handing this back.",
    ),
];

/// Return the tone-specific action message for a Barberism rule ID.
pub(crate) fn action_for(
    rule: &'static str,
    default_action: &'static str,
    tone: BarberismTone,
) -> &'static str {
    if tone != BarberismTone::Barbaric {
        return default_action;
    }
    BARBARIC_ACTIONS
        .iter()
        .find_map(|&(id, msg)| (id == rule).then_some(msg))
        .unwrap_or(default_action)
}

pub(crate) fn render_findings_table(
    out: &mut String,
    findings: &[AuditFinding],
    tone: BarberismTone,
) {
    let _ = writeln!(out, "findings: {}", findings.len());
    let _ = writeln!(
        out,
        "rule\tseverity\tcategory\tline\tvalue\tthreshold\taction"
    );
    for f in findings {
        let action = action_for(f.rule, f.action, tone);
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            f.rule,
            f.severity.as_str(),
            f.category,
            f.line,
            f.value,
            f.threshold,
            action
        );
    }
}
