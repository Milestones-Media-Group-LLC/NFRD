#![forbid(unsafe_code)]

use crate::cli_args::{Cli, Command};
use crate::cli_io::read_bounded_cli_bytes;
use crate::cli_types::ScopeArg;
use crate::ux_defaults_cli::{
    GoldenRecordArgs, GoldenSplitArg, ResolvedUxDefaults, UxGoldenCmd, load_ux_defaults,
};
use nfrd_core::hash::sha256_hex;
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::{
    GoldenManifestEntry, GoldenSplit, audit_ux_matrix, baseline_from_report_json,
    compare_ux_baseline, filter_golden_entries, parse_golden_manifest, parse_ux_baseline,
    render_golden_manifest, render_ux_baseline_json, upsert_golden_entry,
};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn read_bounded(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(Some(path), MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(String::from_utf8(bytes)?.replace("\r\n", "\n"))
}

pub(crate) fn write_regular(path: &Path, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.file_type().is_symlink()
    {
        return Err("symlink output path rejected".into());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content.replace("\r\n", "\n"))?;
    Ok(())
}

fn utc_today() -> String {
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

fn build_audit_input(
    scene_json: &str,
    preset: Option<&str>,
    scope: &str,
    curve_id: Option<&str>,
    curve_json: Option<&str>,
) -> String {
    let mut head = format!("format:json\nscope:{scope}\n");
    if let Some(p) = preset {
        let _ = writeln!(head, "matrix:{p}");
    }
    if let Some(c) = curve_id {
        let _ = writeln!(head, "curve:{c}");
    } else if let Some(cj) = curve_json {
        let _ = writeln!(head, "curve-json:{cj}");
    }
    format!("{head}{scene_json}")
}

fn resolve_dir(
    explicit: Option<&Path>,
    defs: Option<&ResolvedUxDefaults>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| defs.and_then(|d| d.goldens_dir.clone()))
        .ok_or_else(|| "specify --dir <goldens_dir> or set [ux].goldens_dir in --config".into())
}

fn load_or_empty_manifest(
    dir: &Path,
) -> Result<Vec<GoldenManifestEntry>, Box<dyn std::error::Error>> {
    let path = dir.join("MANIFEST.tsv");
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(parse_golden_manifest(&read_bounded(&path)?)?)
}

fn capture_or_read_scene(
    args: &GoldenRecordArgs,
    preset: &str,
    scope: ScopeArg,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(path) = &args.scene {
        return read_bounded(path);
    }
    #[cfg(feature = "design-vision")]
    {
        crate::ux_defaults_cli::capture_dom_scene_for_golden(args, Some(preset), scope)
    }
    #[cfg(not(feature = "design-vision"))]
    {
        let _ = (preset, scope);
        Err("live capture requires the `design-vision` feature; pass --scene <path.json>".into())
    }
}

fn resolve_tags(args: &GoldenRecordArgs, defs: Option<&ResolvedUxDefaults>) -> Vec<String> {
    let mut tags = if !args.tags.is_empty() {
        args.tags.clone()
    } else if let Some(d) = defs.filter(|d| !d.default_tags.is_empty()) {
        d.default_tags.clone()
    } else {
        vec![args.surface.clone()]
    };
    if !tags.iter().any(|t| t == &args.surface) {
        tags.push(args.surface.clone());
    }
    tags
}

fn write_golden_pair(
    dir: &Path,
    args: &GoldenRecordArgs,
    preset: &str,
    scene_raw: &str,
    baseline: &nfrd_core::skills::design::UxBaseline,
) -> Result<String, Box<dyn std::error::Error>> {
    let scene_lf = scene_raw.replace("\r\n", "\n");
    let baseline_json = render_ux_baseline_json(baseline)?.replace("\r\n", "\n");
    let split = args.split.to_core();
    let scene_rel = format!("{}/{}.scene.json", split.as_str(), args.slug);
    let base_rel = format!("{}/{}.baseline.json", split.as_str(), args.slug);
    write_regular(&dir.join(&scene_rel), &scene_lf)?;
    write_regular(&dir.join(&base_rel), &baseline_json)?;
    let entry = GoldenManifestEntry {
        slug: args.slug.clone(),
        split,
        surface: args.surface.clone(),
        tags: baseline.tags.clone(),
        url: args.url.clone(),
        captured_at: baseline.captured_at.clone().unwrap_or_else(utc_today),
        preset: preset.into(),
        scene_file: scene_rel.clone(),
        baseline_file: base_rel.clone(),
        scene_sha256: sha256_hex(scene_lf.as_bytes()),
        baseline_sha256: sha256_hex(baseline_json.as_bytes()),
    };
    let mut manifest = load_or_empty_manifest(dir)?;
    upsert_golden_entry(&mut manifest, entry)?;
    write_regular(
        &dir.join("MANIFEST.tsv"),
        &render_golden_manifest(&manifest),
    )?;
    Ok(format!(
        "golden_recorded: {}\nsplit: {}\nsurface: {}\ntags: {}\nverdict: {}\nscene: {}\nbaseline: {}\n",
        args.slug,
        split.as_str(),
        args.surface,
        baseline.tags.join(","),
        baseline.verdict,
        scene_rel,
        base_rel
    ))
}

fn run_record(
    args: &GoldenRecordArgs,
    defs: Option<&ResolvedUxDefaults>,
) -> Result<String, Box<dyn std::error::Error>> {
    let dir = resolve_dir(args.dir.as_deref(), defs)?;
    let (eff_preset, eff_scope, curve_id, curve_file) = ResolvedUxDefaults::merge_ux(
        defs,
        crate::ux_defaults_cli::UxOverrideFlags {
            preset: args.preset.as_deref(),
            suppress_preset: false,
            scope: args.scope,
            curve: args.curve.as_deref(),
            curve_file: args.curve_file.as_deref(),
        },
    );
    let preset = eff_preset.unwrap_or("wcag-2.2-aa");
    let scope = eff_scope.unwrap_or(ScopeArg::Viewport);
    let prepared_manifold = crate::golden_manifold_cli::prepare_custom_manifold(curve_file)?;
    let curve_json = prepared_manifold.as_ref().map(|m| m.compact_json.as_str());
    let scene_raw = capture_or_read_scene(args, preset, scope)?;
    let is_ctrl = matches!(args.split, GoldenSplitArg::Controlled);
    crate::golden_manifold_cli::validate_scene_for_split(is_ctrl, &scene_raw).map_err(|r| {
        format!(
            "refusing to record golden '{}': incomplete coverage / invalid evidence ({r})",
            args.slug
        )
    })?;
    let input = build_audit_input(
        &scene_raw,
        Some(preset),
        scope.as_str(),
        curve_id,
        curve_json,
    );
    let report_json = audit_ux_matrix(&input)?;
    let captured_at = args.captured_at.clone().unwrap_or_else(utc_today);
    let src_url = (!args.url.starts_with("controlled:")).then(|| args.url.clone());
    let baseline = baseline_from_report_json(&report_json)?.with_metadata(
        src_url,
        Some(captured_at),
        resolve_tags(args, defs),
    )?;
    if baseline.coverage_status != "complete" || baseline.truncated {
        return Err(format!(
            "refusing to record golden '{}': incomplete coverage (status={}, truncated={})",
            args.slug, baseline.coverage_status, baseline.truncated
        )
        .into());
    }
    if let Some(ref pm) = prepared_manifold {
        crate::golden_manifold_cli::persist_custom_manifold(&dir, pm)?;
    }
    write_golden_pair(&dir, args, preset, &scene_raw, &baseline)
}

fn verify_one(
    dir: &Path,
    entry: &GoldenManifestEntry,
    tolerance: f64,
) -> Result<(String, bool, Option<String>), Box<dyn std::error::Error>> {
    let scene_raw = read_bounded(&dir.join(&entry.scene_file))?;
    if sha256_hex(scene_raw.as_bytes()) != entry.scene_sha256 {
        return Ok((
            "HashMismatch".into(),
            true,
            Some("scene sha256 mismatch".into()),
        ));
    }
    if let Err(reason) = crate::golden_manifold_cli::validate_scene_for_split(
        entry.split == GoldenSplit::Controlled,
        &scene_raw,
    ) {
        return Ok((
            "IncompleteEvidence".into(),
            true,
            Some(format!("evidence contract failed: {reason}")),
        ));
    }
    let base_raw = read_bounded(&dir.join(&entry.baseline_file))?;
    if sha256_hex(base_raw.as_bytes()) != entry.baseline_sha256 {
        return Ok((
            "HashMismatch".into(),
            true,
            Some("baseline sha256 mismatch".into()),
        ));
    }
    let base = parse_ux_baseline(&base_raw)?;
    let (curve_id, curve_json) = match base.manifold.as_ref() {
        Some(bm) => match crate::golden_manifold_cli::resolve_verified_manifold(dir, bm) {
            Ok(pair) => pair,
            Err((verdict, msg)) => return Ok((verdict.into(), true, Some(msg))),
        },
        None => (None, None),
    };
    let input = build_audit_input(
        &scene_raw,
        base.matrix_preset.as_deref(),
        &base.scope,
        curve_id,
        curve_json.as_deref(),
    );
    let report = audit_ux_matrix(&input)?;
    let curr = baseline_from_report_json(&report)?;
    let diff = compare_ux_baseline(&base, &curr, tolerance)?;
    let note = diff.mismatches.first().cloned().or_else(|| {
        diff.regressions
            .first()
            .map(|r| format!("{} {}:{}", r.kind, r.rule, r.viewport))
    });
    Ok((curr.verdict, diff.regressed, note))
}

fn run_verify(
    dir: &Path,
    tags: &[String],
    split: Option<GoldenSplit>,
    tolerance: f64,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let manifest = parse_golden_manifest(&read_bounded(&dir.join("MANIFEST.tsv"))?)?;
    let selected = filter_golden_entries(&manifest, tags, split, true);
    if selected.is_empty() {
        return Err("no golden entries matched the requested filter".into());
    }
    let ref_n = selected
        .iter()
        .filter(|e| e.split == GoldenSplit::Reference)
        .count();
    let held_n = selected
        .iter()
        .filter(|e| e.split == GoldenSplit::Heldout)
        .count();
    let ctrl_n = selected
        .iter()
        .filter(|e| e.split == GoldenSplit::Controlled)
        .count();
    let mut out = format!(
        "skill: design.ux-golden\ncheck_kind: baseline_reproducibility\nscope_note: verifies deterministic engine/hash reproducibility against recorded baselines; does not measure defect-detection accuracy\nchecked: {} (reference={ref_n}, heldout={held_n}, controlled={ctrl_n})\nslug\tsplit\tsurface\ttags\tverdict\tregressed\tdetail\n",
        selected.len()
    );
    let mut any_fail = false;
    for entry in selected {
        let (verdict, regressed, note) = verify_one(dir, entry, tolerance)?;
        any_fail |= regressed;
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{verdict}\t{regressed}\t{}",
            entry.slug,
            entry.split.as_str(),
            entry.surface,
            entry.tags.join(","),
            note.as_deref().unwrap_or("-")
        );
    }
    Ok((out, any_fail))
}

fn run_list(
    dir: &Path,
    tags: &[String],
    split: Option<GoldenSplit>,
) -> Result<String, Box<dyn std::error::Error>> {
    let manifest = parse_golden_manifest(&read_bounded(&dir.join("MANIFEST.tsv"))?)?;
    let selected = filter_golden_entries(&manifest, tags, split, true);
    let mut out = format!(
        "goldens: {}\nslug\tsplit\tsurface\ttags\tpreset\tcaptured_at\turl\n",
        selected.len()
    );
    for e in selected {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            e.slug,
            e.split.as_str(),
            e.surface,
            e.tags.join(","),
            e.preset,
            e.captured_at,
            e.url
        );
    }
    Ok(out)
}

pub(crate) fn dispatch_ux_golden(cli: &Cli) -> Result<Option<()>, Box<dyn std::error::Error>> {
    let Command::UxGolden { action } = &cli.command else {
        return Ok(None);
    };
    let defs = load_ux_defaults(cli)?;
    match action {
        UxGoldenCmd::Record(args) => print!("{}", run_record(args, defs.as_ref())?),
        UxGoldenCmd::Verify {
            dir,
            tags,
            split,
            tolerance,
        } => {
            let resolved = resolve_dir(dir.as_deref(), defs.as_ref())?;
            let (out, failed) = run_verify(
                &resolved,
                tags,
                split.map(GoldenSplitArg::to_core),
                *tolerance,
            )?;
            print!("{out}");
            if failed {
                std::process::exit(2);
            }
        }
        UxGoldenCmd::EvalAccuracy { dir, ground_truth } => {
            let resolved = resolve_dir(dir.as_deref(), defs.as_ref())?;
            let (out, failed) =
                crate::golden_manifold_cli::run_eval_accuracy(&resolved, ground_truth.as_deref())?;
            print!("{out}");
            if failed {
                std::process::exit(2);
            }
        }
        UxGoldenCmd::List { dir, tags, split } => {
            let resolved = resolve_dir(dir.as_deref(), defs.as_ref())?;
            print!(
                "{}",
                run_list(&resolved, tags, split.map(GoldenSplitArg::to_core))?
            );
        }
    }
    Ok(Some(()))
}
