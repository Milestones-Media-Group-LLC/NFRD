//! Release bundles, Ed25519 release stamps, and offline quality scoring (`pub`-inspired).
//! Pure and non-executing: no filesystem IO, no clocks, no network.
//! A valid signature proves only that the holder of the signing key attested these exact
//! bytes under the recorded ruleset; it never certifies that a package is safe.
use crate::hash::sha256_hex;
use crate::package::{PackageError, PackageManifest, VerifiedPackage, validate_package};
use crate::security::{MAX_SCAN_BYTES, RULESET_VERSION, ScanTarget, scan_target};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const STAMP_VERSION: u32 = 1;
pub const MAX_ARCHIVE_BYTES: usize = 192 * 1024;
pub const ARCHIVE_MANIFEST_NAME: &str = "AgentKit.toml";
pub const ARCHIVE_SCAN_REPORT_NAME: &str = "scan-report.json";
const DOMAIN: &str = "agentkit-stamp-v1";
const TAR_BLOCK: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StampError {
    InputLimit,
    Package(PackageError),
    Archive(String),
    Malformed(String),
    FieldMismatch(&'static str),
    BadSignature,
    UntrustedSigner { signer: String },
}

impl std::fmt::Display for StampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StampError {}

impl From<PackageError> for StampError {
    fn from(e: PackageError) -> Self {
        Self::Package(e)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Stamp {
    pub stamp_version: u32,
    pub id: String,
    pub version: String,
    pub license: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub ruleset_version: String,
    pub capability_count: usize,
    pub scan_report_sha256: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseBundle {
    pub archive: Vec<u8>,
    pub stamp: Stamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedArchive {
    pub manifest_toml: String,
    pub scan_report_json: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBundle {
    pub package: VerifiedPackage,
    pub archive_sha256: String,
    pub signer: String,
    pub trusted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckSummary {
    pub package: VerifiedPackage,
    pub ruleset_version: &'static str,
    pub scan_report_sha256: String,
    pub archive_sha256: String,
    pub archive_bytes: usize,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

pub fn hex_decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None, // lowercase only: single canonical encoding
    };
    let mut out = [0u8; N];
    let (pairs, _) = b.as_chunks::<2>();
    for (i, &[hi, lo]) in pairs.iter().enumerate() {
        out[i] = (nib(hi)? << 4) | nib(lo)?;
    }
    Some(out)
}

pub fn public_key_hex(seed: &[u8; 32]) -> String {
    hex_encode(SigningKey::from_bytes(seed).verifying_key().as_bytes())
}

fn canonical_message(s: &Stamp) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{DOMAIN}");
    let _ = writeln!(out, "stamp_version={}", s.stamp_version);
    for (k, v) in [
        ("id", s.id.as_str()),
        ("version", s.version.as_str()),
        ("license", s.license.as_str()),
        ("manifest_sha256", s.manifest_sha256.as_str()),
        ("archive_sha256", s.archive_sha256.as_str()),
        ("ruleset_version", s.ruleset_version.as_str()),
        ("scan_report_sha256", s.scan_report_sha256.as_str()),
        ("public_key", s.public_key.as_str()),
    ] {
        // Length-prefixed fields make canonical serialization injective.
        let _ = writeln!(out, "{k}={}:{v}", v.len());
    }
    let _ = writeln!(out, "capability_count={}", s.capability_count);
    out
}

fn manifest_scan_json(raw: &str) -> String {
    scan_target(ScanTarget::PackageManifest, raw).to_json()
}

fn write_tar_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<(), StampError> {
    if name.is_empty() || name.len() >= 100 || !name.is_ascii() {
        return Err(StampError::Archive("invalid archive entry name".into()));
    }
    if data.len() > MAX_SCAN_BYTES {
        return Err(StampError::InputLimit);
    }
    let mut hdr = [0u8; TAR_BLOCK];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_field.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    hdr[329..337].copy_from_slice(b"0000000\0");
    hdr[337..345].copy_from_slice(b"0000000\0");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum.as_bytes());

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % TAR_BLOCK;
    if rem != 0 {
        out.resize(out.len() + (TAR_BLOCK - rem), 0);
    }
    Ok(())
}

/// Build a byte-for-byte deterministic POSIX `ustar` archive containing
/// `AgentKit.toml` and `scan-report.json` in canonical sorted order.
pub fn build_archive(raw_toml: &str, scan_report_json: &str) -> Result<Vec<u8>, StampError> {
    if raw_toml.len() > MAX_SCAN_BYTES || scan_report_json.len() > MAX_SCAN_BYTES {
        return Err(StampError::InputLimit);
    }
    let mut archive = Vec::new();
    write_tar_entry(&mut archive, ARCHIVE_MANIFEST_NAME, raw_toml.as_bytes())?;
    write_tar_entry(
        &mut archive,
        ARCHIVE_SCAN_REPORT_NAME,
        scan_report_json.as_bytes(),
    )?;
    // Canonical two-block zero trailer.
    archive.resize(archive.len() + TAR_BLOCK * 2, 0);
    if archive.len() > MAX_ARCHIVE_BYTES {
        return Err(StampError::InputLimit);
    }
    Ok(archive)
}

fn parse_strict_octal(field: &[u8]) -> Option<usize> {
    let end = field
        .iter()
        .position(|&b| b == 0 || b == b' ')
        .unwrap_or(field.len());
    if end == 0 {
        return None;
    }
    if !field[end..].iter().all(|&b| b == 0 || b == b' ') {
        return None;
    }
    let mut val: usize = 0;
    for &b in &field[..end] {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        val = val.checked_mul(8)?.checked_add(usize::from(b - b'0'))?;
    }
    Some(val)
}

fn is_safe_archive_entry_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Strictly parse and validate a canonical `.agentkit.tar` archive without executing
/// or writing anything to disk. Rejects traversal, symlinks, hardlinks, PAX/GNU extensions,
/// checksum errors, duplicate/unexpected entries, covert padding bytes, and size abuse.
pub fn extract_archive(bytes: &[u8]) -> Result<ExtractedArchive, StampError> {
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(StampError::InputLimit);
    }
    if bytes.len() < TAR_BLOCK * 2 || !bytes.len().is_multiple_of(TAR_BLOCK) {
        return Err(StampError::Archive(
            "archive size must be a positive multiple of 512 bytes".into(),
        ));
    }

    let mut pos = 0usize;
    let mut manifest_toml: Option<String> = None;
    let mut scan_report_json: Option<String> = None;
    let mut saw_eof = false;

    while pos < bytes.len() {
        let hdr = &bytes[pos..pos + TAR_BLOCK];
        if hdr.iter().all(|&b| b == 0) {
            // Canonical EOF is exactly two zero blocks at the end of the archive.
            let remaining = &bytes[pos..];
            if remaining.len() != TAR_BLOCK * 2 || !remaining.iter().all(|&b| b == 0) {
                return Err(StampError::Archive(
                    "invalid or non-canonical EOF trailer".into(),
                ));
            }
            saw_eof = true;
            break;
        }

        if &hdr[257..263] != b"ustar\0" || &hdr[263..265] != b"00" {
            return Err(StampError::Archive("expected POSIX ustar header".into()));
        }
        if hdr[156] != b'0' {
            return Err(StampError::Archive(
                "only regular file entries (typeflag '0') are permitted".into(),
            ));
        }
        if !hdr[157..257].iter().all(|&b| b == 0) || !hdr[345..500].iter().all(|&b| b == 0) {
            return Err(StampError::Archive(
                "links and path prefixes are not permitted".into(),
            ));
        }
        let expected_sum = parse_strict_octal(&hdr[148..156])
            .ok_or_else(|| StampError::Archive("malformed header checksum".into()))?;
        let computed_sum: usize = hdr
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    usize::from(b' ')
                } else {
                    usize::from(b)
                }
            })
            .sum();
        if computed_sum != expected_sum {
            return Err(StampError::Archive("header checksum mismatch".into()));
        }

        let name_end = hdr[..100]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| StampError::Archive("unterminated entry name".into()))?;
        if !hdr[name_end..100].iter().all(|&b| b == 0) {
            return Err(StampError::Archive(
                "non-zero bytes after entry name terminator".into(),
            ));
        }
        let name = std::str::from_utf8(&hdr[..name_end])
            .map_err(|_| StampError::Archive("entry name is not valid UTF-8".into()))?;
        if !is_safe_archive_entry_name(name) {
            return Err(StampError::Archive(format!("unsafe entry path: {name}")));
        }

        let size = parse_strict_octal(&hdr[124..136])
            .ok_or_else(|| StampError::Archive("malformed entry size".into()))?;
        if size > MAX_SCAN_BYTES {
            return Err(StampError::InputLimit);
        }

        let data_start = pos + TAR_BLOCK;
        let padded = size
            .checked_add(TAR_BLOCK - 1)
            .map(|v| (v / TAR_BLOCK) * TAR_BLOCK)
            .ok_or(StampError::InputLimit)?;
        let next_pos = data_start
            .checked_add(padded)
            .ok_or(StampError::InputLimit)?;
        if next_pos > bytes.len() {
            return Err(StampError::Archive("truncated archive entry".into()));
        }
        let payload = &bytes[data_start..data_start + size];
        let padding = &bytes[data_start + size..next_pos];
        if !padding.iter().all(|&b| b == 0) {
            return Err(StampError::Archive(
                "non-zero bytes in archive block padding".into(),
            ));
        }
        let text = std::str::from_utf8(payload)
            .map_err(|_| StampError::Archive(format!("entry {name} is not valid UTF-8")))?
            .to_string();

        match name {
            ARCHIVE_MANIFEST_NAME => {
                if manifest_toml.replace(text).is_some() {
                    return Err(StampError::Archive("duplicate AgentKit.toml entry".into()));
                }
            }
            ARCHIVE_SCAN_REPORT_NAME => {
                if scan_report_json.replace(text).is_some() {
                    return Err(StampError::Archive(
                        "duplicate scan-report.json entry".into(),
                    ));
                }
            }
            _ => {
                return Err(StampError::Archive(format!(
                    "unexpected archive entry: {name}"
                )));
            }
        }
        pos = next_pos;
    }

    if !saw_eof {
        return Err(StampError::Archive("missing canonical EOF trailer".into()));
    }
    let manifest_toml =
        manifest_toml.ok_or_else(|| StampError::Archive("missing AgentKit.toml entry".into()))?;
    let scan_report_json = scan_report_json
        .ok_or_else(|| StampError::Archive("missing scan-report.json entry".into()))?;
    Ok(ExtractedArchive {
        manifest_toml,
        scan_report_json,
    })
}

/// Dry-run release check (`pub publish --dry-run` analogue). Pure, no side effects.
pub fn check_package(raw_toml: &str) -> Result<CheckSummary, StampError> {
    let package = validate_package(raw_toml)?;
    let scan_json = manifest_scan_json(raw_toml);
    let scan_report_sha256 = sha256_hex(scan_json.as_bytes());
    let archive = build_archive(raw_toml, &scan_json)?;
    let archive_sha256 = sha256_hex(&archive);
    Ok(CheckSummary {
        package,
        ruleset_version: RULESET_VERSION,
        scan_report_sha256,
        archive_sha256,
        archive_bytes: archive.len(),
    })
}

/// Admit the manifest (fail closed), pack a deterministic `.agentkit.tar` bundle
/// containing `AgentKit.toml` and `scan-report.json`, and sign the release stamp.
pub fn stamp_package(raw_toml: &str, seed: &[u8; 32]) -> Result<ReleaseBundle, StampError> {
    let pkg = validate_package(raw_toml)?;
    let scan_json = manifest_scan_json(raw_toml);
    let scan_report_sha256 = sha256_hex(scan_json.as_bytes());
    let archive = build_archive(raw_toml, &scan_json)?;
    let archive_sha256 = sha256_hex(&archive);

    let key = SigningKey::from_bytes(seed);
    let mut stamp = Stamp {
        stamp_version: STAMP_VERSION,
        id: pkg.id,
        version: pkg.version,
        license: pkg.license,
        manifest_sha256: pkg.sha256,
        archive_sha256,
        ruleset_version: RULESET_VERSION.into(),
        capability_count: pkg.capabilities.len(),
        scan_report_sha256,
        public_key: hex_encode(key.verifying_key().as_bytes()),
        signature: String::new(),
    };
    stamp.signature = hex_encode(&key.sign(canonical_message(&stamp).as_bytes()).to_bytes());
    Ok(ReleaseBundle { archive, stamp })
}

impl Stamp {
    pub fn parse(raw: &str) -> Result<Self, StampError> {
        if raw.len() > MAX_SCAN_BYTES {
            return Err(StampError::InputLimit);
        }
        let s: Self = toml::from_str(raw).map_err(|e| StampError::Malformed(e.to_string()))?;
        if s.stamp_version != STAMP_VERSION {
            return Err(StampError::Malformed("unsupported stamp_version".into()));
        }
        Ok(s)
    }

    pub fn to_toml(&self) -> Result<String, StampError> {
        toml::to_string_pretty(self).map_err(|e| StampError::Malformed(e.to_string()))
    }
}

/// Strictly verify an `.agentkit.tar` release bundle against its `.stamp.toml`:
/// 1. Verifies exact `archive_sha256` over the raw archive bytes.
/// 2. Unpacks the canonical `ustar` archive without executing or touching the filesystem.
/// 3. Re-admits `AgentKit.toml` under the current scanner ruleset (fail closed).
/// 4. Recomputes every stamped field and verifies the embedded `scan-report.json`.
/// 5. Strictly verifies the Ed25519 signature (`verify_strict`).
/// 6. If `trusted_key` (64 lowercase hex chars) is given, pins the signer or fails closed.
pub fn verify_archive_stamp(
    archive_bytes: &[u8],
    stamp: &Stamp,
    trusted_key: Option<&str>,
) -> Result<VerifiedBundle, StampError> {
    if stamp.stamp_version != STAMP_VERSION {
        return Err(StampError::Malformed("unsupported stamp_version".into()));
    }
    if archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(StampError::InputLimit);
    }
    let actual_archive_sha = sha256_hex(archive_bytes);
    if stamp.archive_sha256 != actual_archive_sha {
        return Err(StampError::FieldMismatch("archive_sha256"));
    }

    let extracted = extract_archive(archive_bytes)?;
    let pkg = validate_package(&extracted.manifest_toml)?;
    if stamp.id != pkg.id {
        return Err(StampError::FieldMismatch("id"));
    }
    if stamp.version != pkg.version {
        return Err(StampError::FieldMismatch("version"));
    }
    if stamp.license != pkg.license {
        return Err(StampError::FieldMismatch("license"));
    }
    if stamp.manifest_sha256 != pkg.sha256 {
        return Err(StampError::FieldMismatch("manifest_sha256"));
    }
    if stamp.capability_count != pkg.capabilities.len() {
        return Err(StampError::FieldMismatch("capability_count"));
    }
    if stamp.ruleset_version != RULESET_VERSION {
        return Err(StampError::FieldMismatch("ruleset_version"));
    }
    let fresh_scan_json = manifest_scan_json(&extracted.manifest_toml);
    if extracted.scan_report_json != fresh_scan_json {
        return Err(StampError::FieldMismatch("scan_report_json"));
    }
    if stamp.scan_report_sha256 != sha256_hex(fresh_scan_json.as_bytes()) {
        return Err(StampError::FieldMismatch("scan_report_sha256"));
    }

    let pk: [u8; 32] =
        hex_decode(&stamp.public_key).ok_or_else(|| StampError::Malformed("public_key".into()))?;
    let sig: [u8; 64] =
        hex_decode(&stamp.signature).ok_or_else(|| StampError::Malformed("signature".into()))?;
    let vk =
        VerifyingKey::from_bytes(&pk).map_err(|_| StampError::Malformed("public_key".into()))?;
    vk.verify_strict(
        canonical_message(stamp).as_bytes(),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| StampError::BadSignature)?;

    let trusted = match trusted_key {
        Some(k) => {
            if hex_decode::<32>(k).is_none() {
                return Err(StampError::Malformed("trusted_key".into()));
            }
            if k == stamp.public_key {
                true
            } else {
                return Err(StampError::UntrustedSigner {
                    signer: stamp.public_key.clone(),
                });
            }
        }
        None => false,
    };

    Ok(VerifiedBundle {
        package: pkg,
        archive_sha256: actual_archive_sha,
        signer: stamp.public_key.clone(),
        trusted,
    })
}

/// Static, offline quality report (`pub points` analogue). Admission is a precondition;
/// quality points are advisory and never bypass security checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Score {
    pub points: u32,
    pub max: u32,
    pub checks: Vec<(&'static str, u32, bool)>,
}

pub fn score_package(raw_toml: &str) -> Result<Score, StampError> {
    validate_package(raw_toml)?;
    let m: PackageManifest =
        toml::from_str(raw_toml).map_err(|e| StampError::Malformed(e.to_string()))?;
    let all_caps =
        |f: &dyn Fn(&crate::package::ManifestCapability) -> bool| m.capabilities.iter().all(f);
    let checks: Vec<(&'static str, u32, bool)> = vec![
        ("passes admission and security scan", 40, true),
        (
            "every capability has content sections",
            20,
            all_caps(&|c| !c.sections.is_empty()),
        ),
        (
            "package and capability summaries descriptive (>= 20 chars)",
            10,
            m.package.summary.trim().len() >= 20 && all_caps(&|c| c.summary.trim().len() >= 20),
        ),
        (
            "source_revision recorded",
            10,
            m.package
                .source_revision
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty()),
        ),
        (
            "aliases aid discovery",
            10,
            m.capabilities.iter().any(|c| !c.aliases.is_empty()),
        ),
        (
            "declares capability relations (requires/recommends)",
            10,
            m.capabilities
                .iter()
                .any(|c| !c.requires.is_empty() || !c.recommends.is_empty()),
        ),
    ];
    let points = checks.iter().filter(|c| c.2).map(|c| c.1).sum();
    let max = checks.iter().map(|c| c.1).sum();
    Ok(Score {
        points,
        max,
        checks,
    })
}
