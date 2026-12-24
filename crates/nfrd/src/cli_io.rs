use crate::cli_types::{GraphKind, ScanEncoding, ScanKind, extract_context};
use nfrd_core::Registry;
use nfrd_core::security::{MAX_SCAN_BYTES, Report, Verdict, scan_target};
use std::io::Read;
use std::path::Path;

pub(crate) struct SkillRunRequest<'a> {
    pub(crate) id: &'a str,
    pub(crate) input: Option<String>,
    pub(crate) stdin: bool,
    pub(crate) file: Option<&'a Path>,
    pub(crate) lang: Option<&'a str>,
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

fn infer_skill_lang(skill_id: &str, path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let table = match skill_id {
        "barberism.audit" => BARBERISM_EXTS,
        "design.ui-audit" => DESIGN_EXTS,
        _ => return None,
    };
    table.iter().find(|(e, _)| *e == ext).map(|(_, l)| *l)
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

fn apply_cli_lang(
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
    let out = format!("lang:{lang}\n{text}");
    if out.len() > max_bytes {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(out)
}

pub(crate) fn run_skill_command(
    registry: &Registry,
    req: SkillRunRequest<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    let raw = if req.stdin || req.file.is_some() {
        let bytes = read_bounded_cli_bytes(req.file, MAX_SCAN_BYTES)?;
        if bytes.len() > MAX_SCAN_BYTES {
            return Err(nfrd_core::Error::InputLimit.into());
        }
        String::from_utf8(bytes)?
    } else {
        req.input.unwrap_or_default()
    };
    let prepared = apply_cli_lang(req.id, raw, req.lang, req.file, MAX_SCAN_BYTES)?;
    Ok(registry.run(req.id, &prepared)?)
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
