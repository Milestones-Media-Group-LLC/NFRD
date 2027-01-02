//! Pure golden baseline catalog manifest (`MANIFEST.tsv`), design-theory / surface
//! tag filtering, and held-out leakage protection.
#![forbid(unsafe_code)]

use super::baseline_check::{valid_baseline_tags, valid_source_url};
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use std::collections::BTreeSet;
use std::fmt::Write as _;

pub const GOLDEN_MANIFEST_HEADER: &str = "slug\tsplit\tsurface\ttags\turl\tcaptured_at\tpreset\tscene_file\tbaseline_file\tscene_sha256\tbaseline_sha256";
pub const MAX_GOLDEN_ENTRIES: usize = 256;

const VALID_SURFACES: &[&str] = &[
    "website",
    "web-app",
    "media",
    "news",
    "social",
    "docs",
    "civic",
    "ecommerce",
    "dashboard",
    "controlled",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum GoldenSplit {
    Reference,
    Heldout,
    Controlled,
}

impl GoldenSplit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reference => "reference",
            Self::Heldout => "heldout",
            Self::Controlled => "controlled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "reference" => Some(Self::Reference),
            "heldout" => Some(Self::Heldout),
            "controlled" => Some(Self::Controlled),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoldenManifestEntry {
    pub slug: String,
    pub split: GoldenSplit,
    pub surface: String,
    pub tags: Vec<String>,
    pub url: String,
    pub captured_at: String,
    pub preset: String,
    pub scene_file: String,
    pub baseline_file: String,
    pub scene_sha256: String,
    pub baseline_sha256: String,
}

fn err(msg: &'static str) -> Error {
    Error::InvalidCatalog(msg.into())
}

fn valid_slug(raw: &str) -> bool {
    let b = raw.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_rel_file(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 160
        && !raw.starts_with('/')
        && !raw.contains('\\')
        && !raw.contains(':')
        && !raw
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn valid_url_or_controlled(raw: &str) -> bool {
    valid_source_url(raw) || (raw.starts_with("controlled:") && valid_slug(&raw[11..]))
}

fn valid_date(raw: &str) -> bool {
    (10..=40).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'T' | b'Z' | b'+' | b'.'))
}

fn split_path_and_url_ok(e: &GoldenManifestEntry) -> bool {
    let prefix = format!("{}/", e.split.as_str());
    let paths_ok = e.scene_file.starts_with(&prefix) && e.baseline_file.starts_with(&prefix);
    let url_surface_ok = match e.split {
        GoldenSplit::Reference | GoldenSplit::Heldout => {
            valid_source_url(&e.url) && e.surface != "controlled"
        }
        GoldenSplit::Controlled => {
            e.url.starts_with("controlled:")
                && valid_slug(&e.url[11..])
                && e.surface == "controlled"
        }
    };
    paths_ok && url_surface_ok
}

pub fn validate_golden_entry(e: &GoldenManifestEntry) -> Result<(), Error> {
    let preset_ok = super::spec::valid_spec_id(&e.preset);
    let checks = [
        (valid_slug(&e.slug), "invalid golden slug"),
        (
            VALID_SURFACES.contains(&e.surface.as_str()),
            "invalid golden surface",
        ),
        (
            !e.tags.is_empty() && valid_baseline_tags(&e.tags),
            "invalid golden tags",
        ),
        (valid_url_or_controlled(&e.url), "invalid golden url"),
        (
            split_path_and_url_ok(e),
            "golden split/path/url contract violation",
        ),
        (valid_date(&e.captured_at), "invalid golden captured_at"),
        (preset_ok, "invalid golden preset"),
        (valid_rel_file(&e.scene_file), "invalid golden scene_file"),
        (
            valid_rel_file(&e.baseline_file),
            "invalid golden baseline_file",
        ),
        (valid_hex64(&e.scene_sha256), "invalid golden scene_sha256"),
        (
            valid_hex64(&e.baseline_sha256),
            "invalid golden baseline_sha256",
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, msg)) => Err(err(msg)),
        None => Ok(()),
    }
}

fn parse_entry_line(line: &str) -> Result<GoldenManifestEntry, Error> {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() != 11 {
        return Err(err(
            "golden manifest row must have 11 tab-separated columns",
        ));
    }
    let split = GoldenSplit::parse(cols[1]).ok_or_else(|| err("invalid golden split"))?;
    let mut tags: Vec<String> = cols[3]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    tags.sort();
    let entry = GoldenManifestEntry {
        slug: cols[0].trim().into(),
        split,
        surface: cols[2].trim().into(),
        tags,
        url: cols[4].trim().into(),
        captured_at: cols[5].trim().into(),
        preset: cols[6].trim().into(),
        scene_file: cols[7].trim().into(),
        baseline_file: cols[8].trim().into(),
        scene_sha256: cols[9].trim().into(),
        baseline_sha256: cols[10].trim().into(),
    };
    validate_golden_entry(&entry)?;
    Ok(entry)
}

pub fn parse_golden_manifest(tsv: &str) -> Result<Vec<GoldenManifestEntry>, Error> {
    if tsv.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let mut lines = tsv.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Err(err("empty golden manifest"));
    };
    if header.trim() != GOLDEN_MANIFEST_HEADER {
        return Err(err("unexpected golden manifest header"));
    }
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for line in lines {
        if entries.len() >= MAX_GOLDEN_ENTRIES {
            return Err(Error::InputLimit);
        }
        let entry = parse_entry_line(line)?;
        if !seen.insert((entry.split, entry.slug.clone())) {
            return Err(err("duplicate golden manifest entry"));
        }
        entries.push(entry);
    }
    Ok(entries)
}

pub fn render_golden_manifest(entries: &[GoldenManifestEntry]) -> String {
    let mut sorted: Vec<&GoldenManifestEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| (a.split, a.slug.as_str()).cmp(&(b.split, b.slug.as_str())));
    let mut out = format!("{GOLDEN_MANIFEST_HEADER}\n");
    for e in sorted {
        let mut tags = e.tags.clone();
        tags.sort();
        tags.dedup();
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            e.slug,
            e.split.as_str(),
            e.surface,
            tags.join(","),
            e.url,
            e.captured_at,
            e.preset,
            e.scene_file,
            e.baseline_file,
            e.scene_sha256,
            e.baseline_sha256,
        );
    }
    out
}

pub fn upsert_golden_entry(
    entries: &mut Vec<GoldenManifestEntry>,
    mut entry: GoldenManifestEntry,
) -> Result<(), Error> {
    entry.tags.sort();
    entry.tags.dedup();
    validate_golden_entry(&entry)?;
    if let Some(slot) = entries
        .iter_mut()
        .find(|e| e.split == entry.split && e.slug == entry.slug)
    {
        *slot = entry;
    } else {
        if entries.len() >= MAX_GOLDEN_ENTRIES {
            return Err(Error::InputLimit);
        }
        entries.push(entry);
    }
    entries.sort_by(|a, b| (a.split, a.slug.as_str()).cmp(&(b.split, b.slug.as_str())));
    Ok(())
}

/// Filter golden manifest entries by required tags (AND semantics) and optional split.
/// When `include_heldout` is `false`, `Heldout` entries are excluded.
pub fn filter_golden_entries<'a>(
    entries: &'a [GoldenManifestEntry],
    tags: &[String],
    split: Option<GoldenSplit>,
    include_heldout: bool,
) -> Vec<&'a GoldenManifestEntry> {
    entries
        .iter()
        .filter(|e| include_heldout || e.split != GoldenSplit::Heldout)
        .filter(|e| split.is_none_or(|s| e.split == s))
        .filter(|e| {
            tags.iter()
                .all(|t| e.tags.iter().any(|et| et == t) || e.surface == *t)
        })
        .collect()
}

/// Strictly select `GoldenSplit::Reference` entries for manifold/threshold fitting.
/// Both `Heldout` and `Controlled` datasets are unconditionally excluded.
pub fn select_reference_for_calibration<'a>(
    entries: &'a [GoldenManifestEntry],
    tags: &[String],
) -> Vec<&'a GoldenManifestEntry> {
    filter_golden_entries(entries, tags, Some(GoldenSplit::Reference), false)
}

/// Shared evidence-validation contract for recording, calibration, verification, and accuracy evaluation.
/// Requires non-empty viewports, non-empty nodes, explicit non-truncated coverage (`eligible_nodes > 0`,
/// `collected_nodes == eligible_nodes`), and non-degraded pixel provenance.
pub(super) fn validate_complete_evidence_scene(
    sc: &super::scene::ValidatedScene,
) -> Result<(), &'static str> {
    if sc.viewports.is_empty() {
        return Err("empty_viewports");
    }
    if !super::evidence_model::scene_has_canonical_tier_dims(sc) {
        return Err("viewport_tier_dims_mismatch");
    }
    let complete_dom = sc.viewports.iter().all(|vp| {
        !vp.nodes.is_empty()
            && vp.coverage.is_some_and(|c| {
                !c.truncated
                    && c.eligible_nodes > 0
                    && c.collected_nodes == c.eligible_nodes
                    && c.collected_nodes as usize == vp.nodes.len()
            })
    });
    if !complete_dom {
        return Err("incomplete_evidence");
    }
    let full_doc = sc.scope != super::scope::AnalysisScope::Viewport;
    let hybrid_req = sc
        .viewports
        .iter()
        .any(|vp| vp.source == super::scene::SceneSource::Hybrid);
    let px = super::pixel_gate::evaluate_pixel_coverage(&sc.viewports, full_doc, hybrid_req);
    if matches!(
        px.status,
        "unverified" | "mismatched" | "partial" | "viewport_only"
    ) {
        return Err("incomplete_evidence");
    }
    super::measurement::validate_scene_rule_evidence(sc, super::fit::profile_bands(sc.profile))
}

/// Validate a raw `UxSceneBundle` JSON payload against the shared complete-evidence contract.
pub fn validate_complete_ux_scene_json(scene_json: &str) -> Result<(), &'static str> {
    if scene_json.len() > MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    let sc = super::parse_scene_bundle(scene_json)
        .and_then(super::scene::validate_bundle)
        .map_err(|e| e.reason)?;
    validate_complete_evidence_scene(&sc)
}

/// Strict complete-evidence contract for controlled ground-truth scenes under an optional
/// preset and analysis scope: rejects partial contrast, uncertain animated/translucent
/// outcomes, unmeasured non-text interactive controls, and missing per-viewport evidence.
pub fn validate_complete_controlled_scene_for_preset(
    scene_json: &str,
    preset: Option<&str>,
    scope: Option<&str>,
) -> Result<(), &'static str> {
    if scene_json.len() > MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    let mut sc = super::parse_scene_bundle(scene_json)
        .and_then(super::scene::validate_bundle)
        .map_err(|e| e.reason)?;
    if let Some(raw_scope) = scope {
        let eff = super::scope::AnalysisScope::parse(raw_scope).ok_or("unsupported_scope")?;
        if sc.scope == super::scope::AnalysisScope::Viewport
            && eff == super::scope::AnalysisScope::FullDocument
        {
            return Err("insufficient_scope");
        }
        sc.scope = eff;
    }
    let bands = match preset {
        Some(p) => super::spec::canonical_preset_id(p)
            .and_then(super::spec::builtin_matrix_preset)
            .ok_or("unsupported_preset")?
            .to_profile_bands(),
        None => super::fit::profile_bands(sc.profile),
    };
    validate_complete_evidence_scene(&sc)?;
    super::measurement::validate_strict_scene_rule_evidence(&sc, bands)
}

/// Strict complete-evidence contract for controlled ground-truth scenes using the scene's
/// declared profile and scope.
pub fn validate_complete_controlled_scene_json(scene_json: &str) -> Result<(), &'static str> {
    if scene_json.len() > MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    let sc = super::parse_scene_bundle(scene_json)
        .and_then(super::scene::validate_bundle)
        .map_err(|e| e.reason)?;
    validate_complete_evidence_scene(&sc)?;
    let bands = super::fit::profile_bands(sc.profile);
    super::measurement::validate_strict_scene_rule_evidence(&sc, bands)
}
