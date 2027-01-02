#![forbid(unsafe_code)]

use nfrd_core::skills::design::{
    BaselineManifold, builtin_ux_manifold, manifold_config_digest, parse_ux_manifold,
};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn utc_today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) struct PreparedCustomManifold {
    pub(crate) id: String,
    pub(crate) digest: String,
    pub(crate) compact_json: String,
    pub(crate) pretty_json: String,
}

/// Load, validate, and digest a custom `UxManifold` JSON file before auditing/recording.
pub(crate) fn prepare_custom_manifold(
    curve_file: Option<&Path>,
) -> Result<Option<PreparedCustomManifold>, Box<dyn std::error::Error>> {
    let Some(path) = curve_file else {
        return Ok(None);
    };
    let raw = crate::golden_cli::read_bounded(path)?;
    let mut parsed = parse_ux_manifold(&raw).map_err(|_| "invalid UX manifold JSON")?;
    let digest = manifold_config_digest(&parsed);
    if parsed.config_digest.as_deref().is_some_and(|d| d != digest) {
        return Err("custom manifold config_digest mismatch".into());
    }
    parsed.config_digest = Some(digest.clone());
    let compact_json = serde_json::to_string(&parsed)?;
    let pretty_json = format!("{}\n", serde_json::to_string_pretty(&parsed)?);
    Ok(Some(PreparedCustomManifold {
        id: parsed.id,
        digest,
        compact_json,
        pretty_json,
    }))
}

/// Persist an immutable custom manifold definition under `<dir>/manifolds/<digest>.manifold.json`.
/// Refuses to overwrite an existing file if its parsed digest or id disagrees.
pub(crate) fn persist_custom_manifold(
    dir: &Path,
    prepared: &PreparedCustomManifold,
) -> Result<String, Box<dyn std::error::Error>> {
    let rel = format!("manifolds/{}.manifold.json", prepared.digest);
    let dst = dir.join(&rel);
    if let Ok(meta) = std::fs::symlink_metadata(&dst) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("refusing non-regular manifold target: {}", dst.display()).into());
        }
        let existing_raw = crate::golden_cli::read_bounded(&dst)?;
        let existing =
            parse_ux_manifold(&existing_raw).map_err(|_| "existing persisted manifold invalid")?;
        if manifold_config_digest(&existing) != prepared.digest || existing.id != prepared.id {
            return Err(format!(
                "immutable manifold digest collision or tampering at {}",
                dst.display()
            )
            .into());
        }
        return Ok(rel);
    }
    crate::golden_cli::write_regular(&dst, &prepared.pretty_json)?;
    Ok(rel)
}

pub(crate) type VerifiedManifoldResult<'a> =
    Result<(Option<&'a str>, Option<String>), (&'static str, String)>;

fn load_persisted_manifold(
    path: &Path,
    rel: &str,
    bm: &BaselineManifold,
) -> Result<String, (&'static str, String)> {
    let raw = crate::golden_cli::read_bounded(path)
        .map_err(|e| ("ManifoldInvalid", format!("manifold read failed: {e}")))?;
    let parsed = parse_ux_manifold(&raw).map_err(|err| match err {
        "digest_mismatch" => (
            "HashMismatch",
            format!("persisted manifold digest mismatch for {}", bm.id),
        ),
        _ => (
            "ManifoldInvalid",
            format!("persisted manifold invalid: {rel}"),
        ),
    })?;
    let mismatch = manifold_config_digest(&parsed) != bm.config_digest
        || parsed
            .config_digest
            .as_deref()
            .is_some_and(|d| d != bm.config_digest);
    if mismatch {
        return Err((
            "HashMismatch",
            format!("persisted manifold digest mismatch for {}", bm.id),
        ));
    }
    if parsed.id != bm.id {
        return Err((
            "ManifoldMismatch",
            format!(
                "persisted manifold id '{}' does not match baseline '{}'",
                parsed.id, bm.id
            ),
        ));
    }
    serde_json::to_string(&parsed)
        .map_err(|_| ("ManifoldInvalid", "manifold serialization failed".into()))
}

/// Resolve a baseline's manifold for replay during `ux-golden verify`:
/// uses built-in manifold only when BOTH `id` and `config_digest` match; otherwise
/// resolves by digest from `<dir>/manifolds/<config_digest>.manifold.json` and verifies integrity.
pub(crate) fn resolve_verified_manifold<'a>(
    dir: &Path,
    bm: &'a BaselineManifold,
) -> VerifiedManifoldResult<'a> {
    if let Some(builtin) = builtin_ux_manifold(&bm.id)
        && manifold_config_digest(&builtin) == bm.config_digest
    {
        return Ok((Some(bm.id.as_str()), None));
    }
    if !valid_hex64(&bm.config_digest) {
        return Err((
            "ManifoldInvalid",
            "invalid manifold config_digest in baseline".into(),
        ));
    }
    let rel = format!("manifolds/{}.manifold.json", bm.config_digest);
    let path = dir.join(&rel);
    if std::fs::symlink_metadata(&path).is_err() {
        return Err((
            "ManifoldMissing",
            format!("persisted manifold not found: {rel}"),
        ));
    }
    Ok((None, Some(load_persisted_manifold(&path, &rel, bm)?)))
}

fn verify_controlled_case_provenance(
    dir: &Path,
    entry: &nfrd_core::skills::design::GoldenManifestEntry,
    case: &nfrd_core::skills::design::GroundTruthCase,
    prov: &nfrd_core::skills::design::GroundTruthProvenance,
) -> Result<String, Box<dyn std::error::Error>> {
    use nfrd_core::hash::sha256_hex;
    use nfrd_core::skills::design::{
        validate_complete_controlled_scene_for_preset, validate_scene_capture_contract,
    };
    if entry.preset != prov.preset {
        return Err(format!(
            "controlled preset mismatch for {}: manifest='{}', provenance='{}'",
            entry.slug, entry.preset, prov.preset
        )
        .into());
    }
    let html_raw = crate::golden_cli::read_bounded(&dir.join(&case.html_file))?;
    if case.html_sha256.as_deref() != Some(sha256_hex(html_raw.as_bytes()).as_str()) {
        return Err(format!("controlled html fixture sha256 mismatch for {}", entry.slug).into());
    }
    if case.scene_file.as_deref() != Some(entry.scene_file.as_str())
        || case.scene_sha256.as_deref() != Some(entry.scene_sha256.as_str())
    {
        return Err(format!(
            "controlled scene binding mismatch between ground_truth.json and MANIFEST.tsv for {}",
            entry.slug
        )
        .into());
    }
    let scene_raw = crate::golden_cli::read_bounded(&dir.join(&entry.scene_file))?;
    if sha256_hex(scene_raw.as_bytes()) != entry.scene_sha256 {
        return Err(format!("controlled scene sha256 mismatch for {}", entry.slug).into());
    }
    validate_scene_capture_contract(&scene_raw, &prov.viewports, &prov.scope).map_err(
        |reason| {
            format!(
                "controlled scene '{}' failed declared provenance capture contract: {reason}",
                entry.slug
            )
        },
    )?;
    validate_complete_controlled_scene_for_preset(
        &scene_raw,
        Some(&prov.preset),
        Some(&prov.scope),
    )
    .map_err(|reason| {
        format!(
            "controlled scene '{}' failed evidence contract: {reason}",
            entry.slug
        )
    })?;
    Ok(scene_raw)
}

pub(crate) fn run_eval_accuracy(
    dir: &Path,
    gt_override: Option<&Path>,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    use nfrd_core::skills::design::{
        GROUND_TRUTH_SCHEMA_VERSION_V2, GoldenSplit, audit_ux_matrix,
        evaluate_ground_truth_accuracy, filter_golden_entries, parse_golden_manifest,
        parse_ground_truth_suite, render_ground_truth_accuracy_tsv,
    };
    let manifest =
        parse_golden_manifest(&crate::golden_cli::read_bounded(&dir.join("MANIFEST.tsv"))?)?;
    let controlled = filter_golden_entries(&manifest, &[], Some(GoldenSplit::Controlled), false);
    if controlled.is_empty() {
        return Err("no controlled entries found in MANIFEST.tsv".into());
    }
    let gt_path = gt_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("controlled/ground_truth.json"));
    let suite = parse_ground_truth_suite(&crate::golden_cli::read_bounded(&gt_path)?)?;
    let Some(prov) = suite
        .provenance
        .as_ref()
        .filter(|_| suite.schema_version == GROUND_TRUTH_SCHEMA_VERSION_V2)
    else {
        return Err(
            "ground_truth.json must use schema_version 2 with cryptographic provenance".into(),
        );
    };
    let cases_by_slug: std::collections::BTreeMap<&str, _> =
        suite.cases.iter().map(|c| (c.slug.as_str(), c)).collect();
    let mut reports = std::collections::BTreeMap::new();
    for entry in controlled {
        let Some(&case) = cases_by_slug.get(entry.slug.as_str()) else {
            return Err(format!(
                "ground_truth.json missing label for controlled fixture {}",
                entry.slug
            )
            .into());
        };
        let scene_raw = verify_controlled_case_provenance(dir, entry, case, prov)?;
        let input = format!(
            "format:json\nscope:{}\nmatrix:{}\n{scene_raw}",
            prov.scope, prov.preset
        );
        reports.insert(entry.slug.clone(), audit_ux_matrix(&input)?);
    }
    let rep = evaluate_ground_truth_accuracy(&suite, &reports)?;
    let label = gt_override.map_or_else(
        || "controlled/ground_truth.json".to_string(),
        |p| p.display().to_string(),
    );
    Ok((
        render_ground_truth_accuracy_tsv(&rep, &label),
        !rep.all_matched(),
    ))
}

/// If `<dir>/controlled/ground_truth.json` exists, enforce its declared capture contract
/// (`viewports`, `scope`, `preset`) on controlled golden record/verify operations.
pub(crate) fn verify_controlled_dir_provenance(
    dir: &Path,
    scene_raw: &str,
    preset: Option<&str>,
    scope: &str,
) -> Result<(), String> {
    use nfrd_core::skills::design::{
        GROUND_TRUTH_SCHEMA_VERSION_V2, parse_ground_truth_suite, validate_scene_capture_contract,
    };
    let gt_path = dir.join("controlled/ground_truth.json");
    if !gt_path.exists() {
        return Ok(());
    }
    let gt_raw = crate::golden_cli::read_bounded(&gt_path)
        .map_err(|e| format!("failed to read controlled/ground_truth.json: {e}"))?;
    let suite = parse_ground_truth_suite(&gt_raw)
        .map_err(|e| format!("invalid controlled/ground_truth.json: {e}"))?;
    let Some(prov) = suite
        .provenance
        .as_ref()
        .filter(|_| suite.schema_version == GROUND_TRUTH_SCHEMA_VERSION_V2)
    else {
        return Ok(());
    };
    if let Some(p) = preset
        && p != prov.preset
    {
        return Err(format!(
            "declared provenance preset mismatch: got '{p}', expected '{}'",
            prov.preset
        ));
    }
    if scope != prov.scope {
        return Err(format!(
            "declared provenance scope mismatch: got '{scope}', expected '{}'",
            prov.scope
        ));
    }
    validate_scene_capture_contract(scene_raw, &prov.viewports, &prov.scope)
        .map_err(|reason| format!("declared provenance capture contract failed: {reason}"))
}

pub(crate) fn validate_scene_for_split(
    controlled: bool,
    scene_raw: &str,
    preset: Option<&str>,
    scope: Option<&str>,
) -> Result<(), &'static str> {
    if controlled {
        nfrd_core::skills::design::validate_complete_controlled_scene_for_preset(
            scene_raw, preset, scope,
        )
    } else {
        nfrd_core::skills::design::validate_complete_ux_scene_json(scene_raw)
    }
}

pub(crate) fn validate_golden_scene_gate(
    dir: &Path,
    controlled: bool,
    scene_raw: &str,
    preset: Option<&str>,
    scope: &str,
) -> Result<(), (&'static str, String)> {
    validate_scene_for_split(controlled, scene_raw, preset, Some(scope))
        .map_err(|r| ("IncompleteEvidence", format!("incomplete coverage ({r})")))?;
    if controlled {
        verify_controlled_dir_provenance(dir, scene_raw, preset, scope)
            .map_err(|msg| ("ProvenanceMismatch", msg))?;
    }
    Ok(())
}
