//! CI/CD tooling for package authors (`pkg init|check|keygen|stamp|verify|score|workflow`).
//! Offline and non-executing: never reads the network, never executes package content.
use crate::store::{
    atomic_write, atomic_write_bytes, ensure_non_symlink_dir, read_bounded_bytes,
    read_bounded_regular_file,
};
use agentkit_core::stamp::{
    MAX_ARCHIVE_BYTES, Stamp, check_package, hex_decode, hex_encode, public_key_hex, score_package,
    stamp_package, verify_archive_stamp,
};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

const TEMPLATE: &str = "[package]
id = \"{id}\"
version = \"0.1.0\"
summary = \"Describe what this package provides in one sentence.\"
license = \"Apache-2.0\"
permissions = []

[[capabilities]]
id = \"{id}.example\"
kind = \"knowledge\"
title = \"Example\"
aliases = [\"example\"]
summary = \"A short, descriptive summary of this capability.\"

[[capabilities.sections]]
id = \"overview\"
text = \"Replace this with declarative guidance.\"
";

const WORKFLOW: &str = include_str!("release-workflow.yml");

fn resolve_manifest_path(p: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: {}", p.display()));
    }
    if meta.is_dir() {
        Ok(p.join("AgentKit.toml"))
    } else {
        Ok(p.to_path_buf())
    }
}

fn load_seed(key_file: Option<&Path>, key_env: Option<&str>) -> Result<[u8; 32], String> {
    let raw = match (key_file, key_env) {
        (Some(f), None) => read_bounded_regular_file(f)?,
        (None, Some(v)) => std::env::var(v).map_err(|_| format!("env var {v} is not set"))?,
        _ => return Err("provide exactly one of --key-file or --key-env".into()),
    };
    hex_decode::<32>(raw.trim())
        .ok_or_else(|| "signing key must be 64 lowercase hex chars".to_string())
}

fn write_secret_file(out: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_non_symlink_dir(parent)?;
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        ensure_non_symlink_dir(parent)?;
    }
    if fs::symlink_metadata(out).is_ok() {
        return Err(format!(
            "{} already exists; refusing to overwrite",
            out.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    f.write_all(content.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(out);
            format!("{}: {e}", out.display())
        })
}

pub fn init(dir: &Path, id: &str) -> Result<String, String> {
    if !agentkit_core::package::is_valid_package_id(id) {
        return Err(format!("invalid package id: {id}"));
    }
    ensure_non_symlink_dir(dir)?;
    let target = dir.join("AgentKit.toml");
    if fs::symlink_metadata(&target).is_ok() {
        return Err(format!("{} already exists", target.display()));
    }
    atomic_write(&target, &TEMPLATE.replace("{id}", id))?;
    Ok(format!("created {}\n", target.display()))
}

pub fn check(path: &Path) -> Result<String, String> {
    let raw = read_bounded_regular_file(&resolve_manifest_path(path)?)?;
    let summary = check_package(&raw).map_err(|e| e.to_string())?;
    Ok(format!(
        "ok\t{}@{}\truleset={}\tcapabilities={}\tarchive_bytes={}\nmanifest_sha256: {}\nscan_report_sha256: {}\narchive_sha256: {}\ncoverage: lexical and graph checks; no safety guarantee\n",
        summary.package.id,
        summary.package.version,
        summary.ruleset_version,
        summary.package.capabilities.len(),
        summary.archive_bytes,
        summary.package.sha256,
        summary.scan_report_sha256,
        summary.archive_sha256,
    ))
}

pub fn keygen(out: &Path) -> Result<String, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("entropy unavailable: {e}"))?;
    let hex = format!("{}\n", hex_encode(&seed));
    let pk = public_key_hex(&seed);
    seed.fill(0);
    write_secret_file(out, &hex)?;
    Ok(format!("public_key: {pk}\n"))
}

pub fn stamp(
    path: &Path,
    out_dir: &Path,
    key_file: Option<&Path>,
    key_env: Option<&str>,
) -> Result<String, String> {
    let raw = read_bounded_regular_file(&resolve_manifest_path(path)?)?;
    let mut seed = load_seed(key_file, key_env)?;
    let bundle = stamp_package(&raw, &seed).map_err(|e| e.to_string());
    seed.fill(0);
    let bundle = bundle?;

    let s = &bundle.stamp;
    let base = format!("{}-{}", s.id, s.version);
    let archive_out = out_dir.join(format!("{base}.agentkit.tar"));
    let stamp_out = out_dir.join(format!("{base}.stamp.toml"));
    atomic_write_bytes(&archive_out, &bundle.archive)?;
    atomic_write(&stamp_out, &s.to_toml().map_err(|e| e.to_string())?)?;

    // Re-verify the exact files written on disk before reporting success.
    verify_files(&archive_out, &stamp_out, Some(&s.public_key))?;
    Ok(format!(
        "stamped\t{}@{}\narchive: {}\nstamp: {}\nmanifest_sha256: {}\narchive_sha256: {}\nscan_report_sha256: {}\nsigner: {}\n",
        s.id,
        s.version,
        archive_out.display(),
        stamp_out.display(),
        s.manifest_sha256,
        s.archive_sha256,
        s.scan_report_sha256,
        s.public_key
    ))
}

fn verify_files(archive: &Path, stamp: &Path, trusted: Option<&str>) -> Result<String, String> {
    let archive_bytes = read_bounded_bytes(archive, MAX_ARCHIVE_BYTES)?;
    let s = Stamp::parse(&read_bounded_regular_file(stamp)?).map_err(|e| e.to_string())?;
    let v = verify_archive_stamp(&archive_bytes, &s, trusted).map_err(|e| e.to_string())?;
    Ok(format!(
        "verified\t{}@{}\narchive_sha256: {}\nmanifest_sha256: {}\nsigner: {}\nsigner_trusted: {}\n",
        v.package.id, v.package.version, v.archive_sha256, v.package.sha256, v.signer, v.trusted
    ))
}

pub fn verify(archive: &Path, stamp: &Path, trusted: Option<&str>) -> Result<String, String> {
    let mut out = verify_files(archive, stamp, trusted)?;
    if trusted.is_none() {
        out.push_str(
            "warning: signer not pinned; pass --trusted-key to establish signer trust (signature never certifies safety)\n",
        );
    }
    Ok(out)
}

pub fn score(path: &Path) -> Result<String, String> {
    let raw = read_bounded_regular_file(&resolve_manifest_path(path)?)?;
    let sc = score_package(&raw).map_err(|e| e.to_string())?;
    let mut out = format!("score\t{}/{}\n", sc.points, sc.max);
    for (name, pts, ok) in &sc.checks {
        let _ = writeln!(out, "{}\t{pts}\t{name}", if *ok { "pass" } else { "miss" });
    }
    out.push_str("note: quality score is advisory; admission is never bypassed and NoFindings does not certify safety\n");
    Ok(out)
}

pub fn workflow() -> &'static str {
    WORKFLOW
}
