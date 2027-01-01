use crate::batch_run::run_batch_skill;
use crate::cli_types::{
    GraphKind, RunEncoding, ScanEncoding, ScanKind, ScopeArg, ToneArg, extract_context,
};
use nfrd_core::Registry;
use nfrd_core::security::{MAX_SCAN_BYTES, Report, Verdict, scan_target};
use std::io::Read;
use std::path::{Path, PathBuf};

pub(crate) struct SkillRunRequest<'a> {
    pub(crate) id: &'a str,
    pub(crate) input: Option<String>,
    pub(crate) stdin: bool,
    pub(crate) files: &'a [PathBuf],
    pub(crate) dirs: &'a [PathBuf],
    pub(crate) changed_since: Option<&'a str>,
    pub(crate) lang: Option<&'a str>,
    pub(crate) tone: Option<ToneArg>,
    pub(crate) format: RunEncoding,
    pub(crate) matrix_spec: Option<&'a Path>,
    pub(crate) preset: Option<&'a str>,
    pub(crate) scope: Option<ScopeArg>,
}

pub(crate) fn skill_max_input_bytes(skill_id: &str) -> usize {
    #[cfg(feature = "barberism")]
    if skill_id == "barberism.audit" {
        return nfrd_core::skills::barberism::MAX_OVERSIZED_SCAN_BYTES;
    }
    let _ = skill_id;
    MAX_SCAN_BYTES
}

pub(crate) fn read_bounded_cli_bytes(
    file: Option<&Path>,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    match file {
        Some(path) => {
            if path.as_os_str().is_empty() {
                return Err("empty --file path rejected".into());
            }
            let meta =
                std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("symlink file rejected: {}", path.display()).into());
            }
            if !meta.is_file() {
                return Err(format!("expected regular file: {}", path.display()).into());
            }
            std::fs::File::open(path)?
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut bytes)?;
        }
        None => {
            std::io::stdin()
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut bytes)?;
        }
    }
    Ok(bytes)
}

#[cfg(not(feature = "barberism"))]
const BARBERISM_EXTS: &[(&str, &str)] = &[
    ("rs", "rust"),
    ("dart", "dart"),
    ("go", "go"),
    ("py", "python"),
    ("ts", "typescript"),
    ("tsx", "typescript"),
    ("mts", "typescript"),
    ("cts", "typescript"),
    ("js", "javascript"),
    ("jsx", "javascript"),
    ("mjs", "javascript"),
    ("cjs", "javascript"),
];

const DESIGN_EXTS: &[(&str, &str)] = &[
    ("html", "html"),
    ("htm", "html"),
    ("css", "css"),
    ("svg", "svg"),
    ("json", "dtcg"),
];

pub(crate) fn infer_skill_lang(skill_id: &str, path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match skill_id {
        "barberism.audit" => {
            #[cfg(feature = "barberism")]
            {
                nfrd_core::skills::barberism::infer_lang_for_ext(&ext)
            }
            #[cfg(not(feature = "barberism"))]
            {
                BARBERISM_EXTS
                    .iter()
                    .find(|(e, _)| *e == ext)
                    .map(|(_, l)| *l)
            }
        }
        "design.ui-audit" => DESIGN_EXTS.iter().find(|(e, _)| *e == ext).map(|(_, l)| *l),
        _ => None,
    }
}

fn resolve_cli_lang(
    skill_id: &str,
    explicit_lang: Option<&str>,
    file: Option<&Path>,
) -> Result<Option<(String, bool)>, Box<dyn std::error::Error>> {
    if let Some(raw) = explicit_lang {
        let trimmed = raw.trim().to_ascii_lowercase();
        let valid = !trimmed.is_empty()
            && trimmed.len() <= 32
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !valid {
            return Err(format!("invalid --lang value: {raw}").into());
        }
        return Ok(Some((trimmed, true)));
    }
    Ok(file
        .and_then(|path| infer_skill_lang(skill_id, path))
        .map(|s| (s.to_string(), false)))
}

pub(crate) fn apply_cli_lang(
    skill_id: &str,
    text: String,
    explicit_lang: Option<&str>,
    file: Option<&Path>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some((lang, is_explicit)) = resolve_cli_lang(skill_id, explicit_lang, file)? else {
        return Ok(text);
    };
    let has_lang_header = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.trim_start().to_ascii_lowercase().starts_with("lang:"));
    if has_lang_header {
        if is_explicit {
            return Err("input already starts with a `lang:` header; omit --lang".into());
        }
        return Ok(text);
    }
    prepend_bounded(format!("lang:{lang}\n{text}"), max_bytes)
}

pub(crate) fn apply_cli_tone(
    text: String,
    tone: Option<ToneArg>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(tone) = tone else {
        return Ok(text);
    };
    let has_tone_header = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .take(4)
        .any(|line| line.trim_start().to_ascii_lowercase().starts_with("tone:"));
    if has_tone_header {
        return Err("input already starts with a `tone:` header; omit --tone".into());
    }
    prepend_bounded(format!("tone:{}\n{text}", tone.as_str()), max_bytes)
}

fn load_compact_matrix_spec(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    #[cfg(not(any(
        feature = "design",
        feature = "ast",
        feature = "package",
        feature = "mcp"
    )))]
    {
        let _ = path;
        Err("--matrix-spec requires rebuilding with --features design".into())
    }
    #[cfg(any(
        feature = "design",
        feature = "ast",
        feature = "package",
        feature = "mcp"
    ))]
    {
        let bytes = read_bounded_cli_bytes(Some(path), MAX_SCAN_BYTES)?;
        if bytes.len() > MAX_SCAN_BYTES {
            return Err(nfrd_core::Error::InputLimit.into());
        }
        let raw = std::str::from_utf8(&bytes).map_err(|_| "matrix spec must be valid UTF-8")?;
        #[cfg(feature = "design")]
        {
            let spec = nfrd_core::skills::design::parse_matrix_spec(raw)
                .map_err(|_| "invalid matrix spec")?;
            serde_json::to_string(&spec).map_err(|_| "invalid matrix spec JSON".into())
        }
        #[cfg(not(feature = "design"))]
        {
            let val: serde_json::Value =
                serde_json::from_str(raw).map_err(|_| "invalid matrix spec JSON")?;
            serde_json::to_string(&val).map_err(|_| "invalid matrix spec JSON".into())
        }
    }
}

fn prepend_bounded(out: String, max_bytes: usize) -> Result<String, Box<dyn std::error::Error>> {
    if out.len() > max_bytes {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(out)
}

fn has_matrix_header(text: &str) -> bool {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .take(4)
        .any(|line| {
            let low = line.trim_start().to_ascii_lowercase();
            low.starts_with("matrix:") || low.starts_with("matrix-json:")
        })
}

pub(crate) fn apply_cli_matrix_spec(
    text: String,
    matrix_spec: Option<&Path>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(path) = matrix_spec else {
        return Ok(text);
    };
    if has_matrix_header(&text) {
        return Err(
            "input already starts with a `matrix:` or `matrix-json:` header; omit --matrix-spec"
                .into(),
        );
    }
    let compact = load_compact_matrix_spec(path)?;
    prepend_bounded(format!("matrix-json:{compact}\n{text}"), max_bytes)
}

#[cfg(feature = "design")]
fn is_ux_matrix_id(skill_id: &str) -> bool {
    matches!(
        skill_id,
        "design.ux-matrix" | "ux-matrix" | "layout-audit" | "ux-fit"
    )
}

pub(crate) fn apply_cli_preset(
    skill_id: &str,
    text: String,
    preset: Option<&str>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(raw) = preset else {
        return Ok(text);
    };
    #[cfg(not(feature = "design"))]
    {
        let _ = (skill_id, text, raw, max_bytes);
        Err("--preset requires rebuilding with --features design".into())
    }
    #[cfg(feature = "design")]
    {
        if !is_ux_matrix_id(skill_id) {
            return Err("--preset is only supported for design.ux-matrix".into());
        }
        let name = raw.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err("invalid --preset value".into());
        }
        if has_matrix_header(&text) {
            return Err(
                "input already starts with a `matrix:` or `matrix-json:` header; omit --preset"
                    .into(),
            );
        }
        prepend_bounded(format!("matrix:{name}\n{text}"), max_bytes)
    }
}

pub(crate) fn apply_cli_scope(
    skill_id: &str,
    text: String,
    scope: Option<ScopeArg>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(scope) = scope else {
        return Ok(text);
    };
    #[cfg(not(feature = "design"))]
    {
        let _ = (skill_id, text, scope, max_bytes);
        Err("--scope requires rebuilding with --features design".into())
    }
    #[cfg(feature = "design")]
    {
        if !is_ux_matrix_id(skill_id) {
            return Err("--scope is only supported for design.ux-matrix".into());
        }
        let has_scope = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .take(4)
            .any(|line| line.trim_start().to_ascii_lowercase().starts_with("scope:"));
        if has_scope {
            return Err("input already starts with a `scope:` header; omit --scope".into());
        }
        prepend_bounded(format!("scope:{}\n{text}", scope.as_str()), max_bytes)
    }
}

fn read_single_skill_input(
    req: SkillRunRequest<'_>,
    file: Option<&Path>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let raw = if req.stdin || file.is_some() {
        let bytes = read_bounded_cli_bytes(file, max_bytes)?;
        if bytes.len() > max_bytes {
            return Err(nfrd_core::Error::InputLimit.into());
        }
        String::from_utf8(bytes)?
    } else {
        req.input.unwrap_or_default()
    };
    let with_lang = apply_cli_lang(req.id, raw, req.lang, file, max_bytes)?;
    let with_tone = apply_cli_tone(with_lang, req.tone, max_bytes)?;
    let with_matrix = apply_cli_matrix_spec(with_tone, req.matrix_spec, max_bytes)?;
    let with_preset = apply_cli_preset(req.id, with_matrix, req.preset, max_bytes)?;
    apply_cli_scope(req.id, with_preset, req.scope, max_bytes)
}

fn format_skill_err(registry: &Registry, err: nfrd_core::Error) -> Box<dyn std::error::Error> {
    match err {
        nfrd_core::Error::Disabled(ref id) => match registry.feature_hint(id) {
            Some(feat) => format!(
                "Disabled(\"{id}\") — hint: pass --enable {feat} or allow '{id}' in workspace policy"
            )
            .into(),
            None => err.into(),
        },
        other => other.into(),
    }
}

pub(crate) fn run_skill_command(
    registry: &Registry,
    req: SkillRunRequest<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    let is_batch = req.files.len() > 1
        || !req.dirs.is_empty()
        || req.changed_since.is_some()
        || req.format == RunEncoding::Json;
    if is_batch {
        if req.files.is_empty() && req.dirs.is_empty() && req.changed_since.is_none() {
            return Err("--format json requires --file, --dir, or --changed-since".into());
        }
        return run_batch_skill(registry, &req);
    }

    let id = req.id;
    let file = req.files.first().map(PathBuf::as_path);
    let max_bytes = skill_max_input_bytes(id);
    let prepared = read_single_skill_input(req, file, max_bytes)?;
    registry
        .run(id, &prepared)
        .map_err(|err| format_skill_err(registry, err))
}

pub(crate) fn run_scan_command(
    target: ScanKind,
    format: ScanEncoding,
    file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(file, MAX_SCAN_BYTES)?;
    let report = if bytes.len() > MAX_SCAN_BYTES {
        Report {
            verdict: Verdict::Incomplete,
            coverage: "incomplete: input limit exceeded; no safety guarantee",
            findings: vec![],
        }
    } else if let Ok(text) = std::str::from_utf8(&bytes) {
        scan_target(target.into(), text)
    } else {
        Report {
            verdict: Verdict::Incomplete,
            coverage: "incomplete: invalid utf-8 input; no safety guarantee",
            findings: vec![],
        }
    };
    print!("{}", report.render(format.into()));
    if !report.passes_seed_gate() {
        std::process::exit(2);
    }
    Ok(())
}

pub(crate) fn run_extract_command(
    kind: GraphKind,
    budget: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(None, MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::graph::extract::ExtractError::InputLimit.into());
    }
    Ok(extract_context(kind, std::str::from_utf8(&bytes)?, budget)?)
}
