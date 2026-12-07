//! CI/CD tooling for package authors (`pkg init|check|keygen|stamp|verify|score|workflow|index|outdated|schema`).
//! Offline and non-executing: never reads the network, never executes package content.
use crate::store::{
    atomic_write, atomic_write_bytes, clean_non_empty_path, ensure_non_symlink_dir,
    ensure_non_symlink_dir_creating, load_verified_packages, read_bounded_bytes,
    read_bounded_regular_file, read_bounded_utf8,
};
use agentkit_core::index::{
    MAX_INDEX_BYTES, MAX_INDEX_ENTRIES, MAX_TRUST_KEYS, StaticIndex, TrustRoot, TrustedKey,
    build_static_index, check_outdated, cosign_static_index, render_outdated_json,
    render_outdated_tsv, verify_static_index,
};
use agentkit_core::schema::{SchemaKind, all_schemas_json, schema_json};
use agentkit_core::security::MAX_SCAN_BYTES;
use agentkit_core::stamp::{
    MAX_ARCHIVE_BYTES, Stamp, check_package, hex_decode, public_key_hex, score_package,
    stamp_package, verify_archive_stamp,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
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

struct SecretSeed([u8; 32]);

impl SecretSeed {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SecretSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

struct SecretSeeds(Vec<[u8; 32]>);

impl Drop for SecretSeeds {
    fn drop(&mut self) {
        for seed in &mut self.0 {
            seed.fill(0);
            std::hint::black_box(seed.as_mut_slice());
        }
    }
}

fn resolve_manifest_path(p: &Path) -> Result<PathBuf, String> {
    let clean = clean_non_empty_path(p)?;
    let meta = fs::symlink_metadata(&clean).map_err(|e| format!("{}: {e}", clean.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: {}", clean.display()));
    }
    if meta.is_dir() {
        Ok(clean.join("AgentKit.toml"))
    } else {
        Ok(clean)
    }
}

fn load_seed(key_file: Option<&Path>, key_env: Option<&str>) -> Result<SecretSeed, String> {
    let mut raw_bytes = match (key_file, key_env) {
        (Some(f), None) => read_bounded_bytes(f, MAX_SCAN_BYTES)?,
        (None, Some(v)) => std::env::var(v)
            .map_err(|_| format!("env var {v} is not set"))?
            .into_bytes(),
        _ => return Err("provide exactly one of --key-file or --key-env".into()),
    };
    let decoded = std::str::from_utf8(&raw_bytes)
        .ok()
        .and_then(|s| hex_decode::<32>(s.trim()));
    raw_bytes.fill(0);
    std::hint::black_box(raw_bytes.as_slice());
    decoded
        .map(SecretSeed)
        .ok_or_else(|| "signing key must be 64 lowercase hex chars".to_string())
}

fn write_secret_file(out: &Path, content: &[u8]) -> Result<(), String> {
    let clean = clean_non_empty_path(out)?;
    if let Some(parent) = clean.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_non_symlink_dir_creating(parent)?;
    }
    match fs::symlink_metadata(&clean) {
        Ok(_) => {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                clean.display()
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", clean.display())),
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&clean)
        .map_err(|e| format!("{}: {e}", clean.display()))?;
    if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&clean);
        return Err(format!("{}: {e}", clean.display()));
    }
    Ok(())
}

pub fn init(dir: &Path, id: &str) -> Result<String, String> {
    if !agentkit_core::package::is_valid_package_id(id) {
        return Err(format!("invalid package id: {id}"));
    }
    let clean_dir = clean_non_empty_path(dir)?;
    ensure_non_symlink_dir(&clean_dir)?;
    let target = clean_dir.join("AgentKit.toml");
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
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut seed = SecretSeed([0u8; 32]);
    getrandom::fill(&mut seed.0).map_err(|e| format!("entropy unavailable: {e}"))?;
    let pk = public_key_hex(seed.as_bytes());
    let mut hex_buf = [0u8; 65];
    for (i, &b) in seed.as_bytes().iter().enumerate() {
        hex_buf[i * 2] = HEX[(b >> 4) as usize];
        hex_buf[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    hex_buf[64] = b'\n';
    let write_res = write_secret_file(out, &hex_buf);
    hex_buf.fill(0);
    std::hint::black_box(&mut hex_buf);
    drop(seed);
    write_res?;
    Ok(format!("public_key: {pk}\n"))
}

pub fn stamp(
    path: &Path,
    out_dir: &Path,
    key_file: Option<&Path>,
    key_env: Option<&str>,
) -> Result<String, String> {
    let clean_out = clean_non_empty_path(out_dir)?;
    let raw = read_bounded_regular_file(&resolve_manifest_path(path)?)?;
    let seed = load_seed(key_file, key_env)?;
    let bundle = stamp_package(&raw, seed.as_bytes()).map_err(|e| e.to_string())?;
    drop(seed);

    let s = &bundle.stamp;
    let base = format!("{}-{}", s.id, s.version);
    let archive_out = clean_out.join(format!("{base}.agentkit.tar"));
    let stamp_out = clean_out.join(format!("{base}.stamp.toml"));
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

fn load_trust_root(
    trust_root: Option<&Path>,
    trusted_key: Option<&str>,
) -> Result<TrustRoot, String> {
    match (trust_root, trusted_key) {
        (Some(path), None) => {
            let raw = read_bounded_regular_file(path)?;
            TrustRoot::parse(&raw).map_err(|e| e.to_string())
        }
        (None, Some(key)) => TrustRoot::from_single_key(key).map_err(|e| e.to_string()),
        _ => Err("provide exactly one of --trust-root or --trusted-key".into()),
    }
}

pub fn index_init_trust_root(
    out: &Path,
    keys: &[String],
    threshold: usize,
) -> Result<String, String> {
    let clean_out = clean_non_empty_path(out)?;
    match fs::symlink_metadata(&clean_out) {
        Ok(_) => {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                clean_out.display()
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", clean_out.display())),
    }

    let mut parsed_keys = Vec::with_capacity(keys.len());
    for spec in keys {
        let Some((id, pk)) = spec.split_once('=') else {
            return Err(format!("invalid --key {spec:?}: expected id=hex64"));
        };
        if pk.contains('=') {
            return Err(format!("invalid --key {spec:?}: expected id=hex64"));
        }
        parsed_keys.push(TrustedKey {
            id: id.to_string(),
            public_key: pk.to_string(),
            revoked: false,
        });
    }

    let root = TrustRoot::new(threshold, parsed_keys).map_err(|e| e.to_string())?;
    let toml = root.to_toml().map_err(|e| e.to_string())?;

    if let Some(parent) = clean_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_non_symlink_dir_creating(parent)?;
    }
    match fs::symlink_metadata(&clean_out) {
        Ok(_) => {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                clean_out.display()
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", clean_out.display())),
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let mut f = opts
        .open(&clean_out)
        .map_err(|e| format!("{}: {e}", clean_out.display()))?;
    if let Err(e) = f.write_all(toml.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&clean_out);
        return Err(format!("{}: {e}", clean_out.display()));
    }

    Ok(format!(
        "wrote_trust_root: {}\nthreshold: {}\nkeys: {}\n",
        clean_out.display(),
        root.threshold,
        root.keys.len()
    ))
}

pub fn index_build(
    dist_dir: &Path,
    out: &Path,
    key_files: &[PathBuf],
    key_envs: &[String],
    seq: u64,
    package_trust_root: Option<&Path>,
) -> Result<String, String> {
    if key_files.is_empty() && key_envs.is_empty() {
        return Err("provide at least one --key-file or --key-env".into());
    }
    if key_files.len().saturating_add(key_envs.len()) > MAX_TRUST_KEYS {
        return Err(format!("exceeded maximum {MAX_TRUST_KEYS} signing keys"));
    }

    let clean_dist = clean_non_empty_path(dist_dir)?;
    let clean_out = clean_non_empty_path(out)?;

    let mut seeds = SecretSeeds(Vec::with_capacity(key_files.len() + key_envs.len()));
    for kf in key_files {
        let seed = load_seed(Some(kf), None)?;
        seeds.0.push(*seed.as_bytes());
    }
    for ke in key_envs {
        let seed = load_seed(None, Some(ke))?;
        seeds.0.push(*seed.as_bytes());
    }

    ensure_non_symlink_dir(&clean_dist)?;
    let dir_meta =
        fs::symlink_metadata(&clean_dist).map_err(|e| format!("{}: {e}", clean_dist.display()))?;
    if !dir_meta.is_dir() {
        return Err(format!("expected directory: {}", clean_dist.display()));
    }

    let mut dir_entries: Vec<_> = fs::read_dir(&clean_dist)
        .map_err(|e| format!("{}: {e}", clean_dist.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", clean_dist.display()))?;
    dir_entries.sort_by_key(|e| e.file_name());

    let mut archives: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut stamps: BTreeMap<String, PathBuf> = BTreeMap::new();

    for entry in dir_entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink rejected: {}", path.display()));
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if let Some(stem) = name.strip_suffix(".agentkit.tar") {
            archives.insert(stem.to_string(), path);
        } else if let Some(stem) = name.strip_suffix(".stamp.toml") {
            stamps.insert(stem.to_string(), path);
        }
    }

    for stem in archives.keys() {
        if !stamps.contains_key(stem) {
            return Err(format!(
                "orphan archive without matching .stamp.toml: {stem}.agentkit.tar"
            ));
        }
    }
    for stem in stamps.keys() {
        if !archives.contains_key(stem) {
            return Err(format!(
                "orphan stamp without matching .agentkit.tar: {stem}.stamp.toml"
            ));
        }
    }
    if archives.len() > MAX_INDEX_ENTRIES {
        return Err(format!(
            "dist directory exceeds {MAX_INDEX_ENTRIES} index entries"
        ));
    }

    let mut bundles_owned: Vec<(Vec<u8>, Stamp)> = Vec::with_capacity(archives.len());
    for (stem, archive_path) in &archives {
        let stamp_path = &stamps[stem];
        let archive_bytes = read_bounded_bytes(archive_path, MAX_ARCHIVE_BYTES)?;
        let stamp_raw = read_bounded_regular_file(stamp_path)?;
        let stamp =
            Stamp::parse(&stamp_raw).map_err(|e| format!("{}: {e}", stamp_path.display()))?;
        let expected_stem = format!("{}-{}", stamp.id, stamp.version);
        if stem != &expected_stem {
            return Err(format!(
                "bundle filename stem '{stem}' does not match stamp {expected_stem}"
            ));
        }
        bundles_owned.push((archive_bytes, stamp));
    }

    let pkg_trust = match package_trust_root {
        Some(p) => {
            let raw = read_bounded_regular_file(p)?;
            Some(TrustRoot::parse(&raw).map_err(|e| e.to_string())?)
        }
        None => None,
    };

    let bundle_refs: Vec<(&[u8], &Stamp)> = bundles_owned
        .iter()
        .map(|(a, s)| (a.as_slice(), s))
        .collect();
    let index = build_static_index(&bundle_refs, pkg_trust.as_ref(), seq, &seeds.0)
        .map_err(|e| e.to_string())?;
    let toml = index.to_toml().map_err(|e| e.to_string())?;
    atomic_write(&clean_out, &toml)?;

    let verify_keys: Vec<TrustedKey> = seeds
        .0
        .iter()
        .enumerate()
        .map(|(i, s)| TrustedKey {
            id: format!("signer-{i}"),
            public_key: public_key_hex(s),
            revoked: false,
        })
        .collect();
    let self_trust = TrustRoot::new(seeds.0.len(), verify_keys).map_err(|e| e.to_string())?;
    drop(seeds);

    let written_raw = read_bounded_utf8(&clean_out, MAX_INDEX_BYTES)?;
    let reparsed = StaticIndex::parse(&written_raw).map_err(|e| e.to_string())?;
    let verified = verify_static_index(&reparsed, &self_trust, seq).map_err(|e| e.to_string())?;

    Ok(format!(
        "built_index: {}\nseq: {}\npackages: {}\nsignatures: {}\nruleset: {}\n",
        clean_out.display(),
        verified.index_seq(),
        verified.packages().len(),
        reparsed.signatures.len(),
        verified.ruleset_version()
    ))
}

pub fn index_cosign(
    index_path: &Path,
    out: &Path,
    key_file: Option<&Path>,
    key_env: Option<&str>,
) -> Result<String, String> {
    let seed = load_seed(key_file, key_env)?;
    let raw = read_bounded_utf8(index_path, MAX_INDEX_BYTES)?;
    let index = StaticIndex::parse(&raw).map_err(|e| e.to_string())?;
    let cosigned = cosign_static_index(&index, seed.as_bytes()).map_err(|e| e.to_string())?;
    let signer_pk = public_key_hex(seed.as_bytes());
    drop(seed);

    let toml = cosigned.to_toml().map_err(|e| e.to_string())?;
    atomic_write(out, &toml)?;

    let written_raw = read_bounded_utf8(out, MAX_INDEX_BYTES)?;
    let reparsed = StaticIndex::parse(&written_raw).map_err(|e| e.to_string())?;
    Ok(format!(
        "cosigned_index: {}\nseq: {}\nsignatures: {}\nsigner: {}\n",
        out.display(),
        reparsed.index_seq,
        reparsed.signatures.len(),
        signer_pk
    ))
}

pub fn index_verify(
    index_path: &Path,
    trust_root: Option<&Path>,
    trusted_key: Option<&str>,
    min_seq: u64,
) -> Result<String, String> {
    if min_seq == 0 {
        return Err("--min-seq must be >= 1".into());
    }
    let raw = read_bounded_utf8(index_path, MAX_INDEX_BYTES)?;
    let index = StaticIndex::parse(&raw).map_err(|e| e.to_string())?;
    let root = load_trust_root(trust_root, trusted_key)?;
    let verified = verify_static_index(&index, &root, min_seq).map_err(|e| e.to_string())?;
    Ok(format!(
        "verified_index\tseq={}\tpackages={}\tsigners={}\truleset={}\n",
        verified.index_seq(),
        verified.packages().len(),
        verified.verified_signers().join(","),
        verified.ruleset_version()
    ))
}

pub fn outdated(
    store_dir: &Path,
    index_path: Option<&Path>,
    trust_root: Option<&Path>,
    trusted_key: Option<&str>,
    registry: Option<&str>,
    min_seq: u64,
    json: bool,
) -> Result<String, String> {
    let clean_store = clean_non_empty_path(store_dir)?;
    let (verified, _dist, _reg_meta) = crate::store::load_verified_index_and_dist(
        Some(&clean_store),
        index_path,
        None,
        trust_root,
        trusted_key,
        registry,
        min_seq,
    )?;

    ensure_non_symlink_dir(&clean_store)?;
    let installed = match fs::symlink_metadata(&clean_store) {
        Ok(_) => load_verified_packages(&clean_store)?,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", clean_store.display())),
    };

    let report = check_outdated(&installed, &verified).map_err(|e| e.to_string())?;
    if json {
        render_outdated_json(&report).map_err(|e| e.to_string())
    } else {
        Ok(render_outdated_tsv(&report))
    }
}

pub fn schema(kind: Option<SchemaKind>) -> Result<String, String> {
    match kind {
        Some(k) => schema_json(k).map_err(|e| e.to_string()),
        None => all_schemas_json().map_err(|e| e.to_string()),
    }
}
