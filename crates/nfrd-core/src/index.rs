//! Signed static package repository index, M-of-N trust roots, and outdated resolution (`F2`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or network access.
#![forbid(unsafe_code)]

use crate::package::{
    MAX_PACKAGE_CAPABILITIES, MAX_PACKAGE_DEPENDENCIES, PackageError, VerifiedPackage,
    is_valid_license, is_valid_package_id,
};
use crate::security::{MAX_SCAN_BYTES, RULESET_VERSION};
use crate::semver::{Version, VersionReq};
use crate::stamp::{
    Stamp, StampError, hex_decode, hex_encode, public_key_hex, verify_archive_stamp,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

pub const INDEX_VERSION: u32 = 1;
pub const TRUST_ROOT_VERSION: u32 = 1;
pub const MAX_INDEX_BYTES: usize = 256 * 1024;
pub const MAX_INDEX_ENTRIES: usize = 512;
pub const MAX_TRUST_KEYS: usize = 32;
const INDEX_DOMAIN: &str = "agentkit-index-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndexError {
    InputLimit,
    Malformed(String),
    BadSignature,
    RollbackDetected { min_seq: u64, found_seq: u64 },
    RulesetMismatch { expected: String, found: String },
    RevokedSigner { id: String, public_key: String },
    UntrustedIndex { required: usize, verified: usize },
    Package(PackageError),
    Stamp(StampError),
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for IndexError {}

impl From<PackageError> for IndexError {
    fn from(e: PackageError) -> Self {
        Self::Package(e)
    }
}

impl From<StampError> for IndexError {
    fn from(e: StampError) -> Self {
        Self::Stamp(e)
    }
}

pub fn is_valid_key_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() >= 2
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn is_valid_ruleset_version(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() == s.len()
        && trimmed.len() <= 64
        && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

fn parse_verifying_key(hex_str: &str, label: &str) -> Result<VerifyingKey, IndexError> {
    let bytes: [u8; 32] =
        hex_decode(hex_str).ok_or_else(|| IndexError::Malformed(format!("invalid {label}")))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| IndexError::Malformed(format!("invalid {label} curve point")))
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub id: String,
    pub public_key: String,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    pub trust_root_version: u32,
    pub threshold: usize,
    pub keys: Vec<TrustedKey>,
}

impl TrustRoot {
    pub fn validate(&self) -> Result<(), IndexError> {
        if self.trust_root_version != TRUST_ROOT_VERSION {
            return Err(IndexError::Malformed(format!(
                "unsupported trust_root_version: {}",
                self.trust_root_version
            )));
        }
        if self.keys.is_empty() {
            return Err(IndexError::Malformed(
                "trust root must contain at least one key".into(),
            ));
        }
        if self.keys.len() > MAX_TRUST_KEYS {
            return Err(IndexError::InputLimit);
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_pks = BTreeSet::new();
        let mut active_count = 0usize;
        for key in &self.keys {
            if !is_valid_key_id(&key.id) {
                return Err(IndexError::Malformed(format!("invalid key id: {}", key.id)));
            }
            parse_verifying_key(&key.public_key, "public_key")?;
            if !seen_ids.insert(key.id.as_str()) {
                return Err(IndexError::Malformed(format!(
                    "duplicate trusted key id: {}",
                    key.id
                )));
            }
            if !seen_pks.insert(key.public_key.as_str()) {
                return Err(IndexError::Malformed(format!(
                    "duplicate trusted public key: {}",
                    key.public_key
                )));
            }
            if !key.revoked {
                active_count += 1;
            }
        }
        if self.threshold == 0 || self.threshold > active_count {
            return Err(IndexError::Malformed(format!(
                "invalid threshold {} for {active_count} active key(s)",
                self.threshold
            )));
        }
        Ok(())
    }

    pub fn new(threshold: usize, mut keys: Vec<TrustedKey>) -> Result<Self, IndexError> {
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        let root = Self {
            trust_root_version: TRUST_ROOT_VERSION,
            threshold,
            keys,
        };
        root.validate()?;
        Ok(root)
    }

    pub fn from_single_key(pk_hex: &str) -> Result<Self, IndexError> {
        parse_verifying_key(pk_hex, "public_key")?;
        Self::new(
            1,
            vec![TrustedKey {
                id: "pinned".into(),
                public_key: pk_hex.to_string(),
                revoked: false,
            }],
        )
    }

    pub fn parse(raw: &str) -> Result<Self, IndexError> {
        if raw.len() > MAX_SCAN_BYTES {
            return Err(IndexError::InputLimit);
        }
        let root: Self = toml::from_str(raw).map_err(|e| IndexError::Malformed(e.to_string()))?;
        root.validate()?;
        Ok(root)
    }

    pub fn to_toml(&self) -> Result<String, IndexError> {
        self.validate()?;
        let mut sorted = self.clone();
        sorted.keys.sort_by(|a, b| a.id.cmp(&b.id));
        let rendered =
            toml::to_string_pretty(&sorted).map_err(|e| IndexError::Malformed(e.to_string()))?;
        if rendered.len() > MAX_SCAN_BYTES {
            return Err(IndexError::InputLimit);
        }
        Ok(rendered)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IndexEntry {
    pub id: String,
    pub version: String,
    pub license: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub scan_report_sha256: String,
    pub ruleset_version: String,
    pub capability_count: usize,
    pub signer_public_key: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IndexSignature {
    pub public_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticIndex {
    pub index_version: u32,
    pub index_seq: u64,
    pub ruleset_version: String,
    #[serde(default)]
    pub packages: Vec<IndexEntry>,
    #[serde(default)]
    pub signatures: Vec<IndexSignature>,
}

fn validate_entry(entry: &IndexEntry) -> Result<Version, IndexError> {
    if !is_valid_package_id(&entry.id) {
        return Err(IndexError::Malformed(format!(
            "invalid package id: {}",
            entry.id
        )));
    }
    let version = Version::parse(&entry.version)
        .map_err(|_| IndexError::Malformed(format!("invalid version: {}", entry.version)))?;
    if !is_valid_license(&entry.license) {
        return Err(IndexError::Malformed(format!(
            "invalid license for {}@{}",
            entry.id, entry.version
        )));
    }
    if hex_decode::<32>(&entry.manifest_sha256).is_none() {
        return Err(IndexError::Malformed("invalid manifest_sha256".into()));
    }
    if hex_decode::<32>(&entry.archive_sha256).is_none() {
        return Err(IndexError::Malformed("invalid archive_sha256".into()));
    }
    if hex_decode::<32>(&entry.scan_report_sha256).is_none() {
        return Err(IndexError::Malformed("invalid scan_report_sha256".into()));
    }
    if !is_valid_ruleset_version(&entry.ruleset_version) {
        return Err(IndexError::Malformed(
            "invalid entry ruleset_version".into(),
        ));
    }
    if entry.capability_count == 0 || entry.capability_count > MAX_PACKAGE_CAPABILITIES {
        return Err(IndexError::Malformed(format!(
            "invalid capability_count {} for {}@{}",
            entry.capability_count, entry.id, entry.version
        )));
    }
    parse_verifying_key(&entry.signer_public_key, "signer_public_key")?;
    if entry.dependencies.len() > MAX_PACKAGE_DEPENDENCIES {
        return Err(IndexError::InputLimit);
    }
    for (dep_id, req) in &entry.dependencies {
        if !is_valid_package_id(dep_id) {
            return Err(IndexError::Malformed(format!(
                "invalid dependency id: {dep_id}"
            )));
        }
        if dep_id == &entry.id {
            return Err(IndexError::Malformed(format!(
                "package {} cannot depend on itself",
                entry.id
            )));
        }
        if VersionReq::parse(req).is_err() {
            return Err(IndexError::Malformed(format!(
                "invalid dependency requirement {req} for {dep_id}"
            )));
        }
    }
    Ok(version)
}

fn validate_and_sort_entries(
    entries: &[IndexEntry],
) -> Result<Vec<(Version, IndexEntry)>, IndexError> {
    if entries.len() > MAX_INDEX_ENTRIES {
        return Err(IndexError::InputLimit);
    }
    let mut seen = BTreeSet::new();
    let mut sorted = Vec::with_capacity(entries.len());
    for entry in entries {
        let ver = validate_entry(entry)?;
        if !seen.insert((entry.id.as_str(), ver)) {
            return Err(IndexError::Malformed(format!(
                "duplicate index entry {}@{}",
                entry.id, entry.version
            )));
        }
        sorted.push((ver, entry.clone()));
    }
    sorted.sort_by(|(va, ea), (vb, eb)| ea.id.cmp(&eb.id).then_with(|| va.cmp(vb)));
    Ok(sorted)
}

impl StaticIndex {
    pub fn parse(raw: &str) -> Result<Self, IndexError> {
        if raw.len() > MAX_INDEX_BYTES {
            return Err(IndexError::InputLimit);
        }
        let index: Self = toml::from_str(raw).map_err(|e| IndexError::Malformed(e.to_string()))?;
        if index.index_version != INDEX_VERSION {
            return Err(IndexError::Malformed(format!(
                "unsupported index_version: {}",
                index.index_version
            )));
        }
        if index.index_seq == 0 {
            return Err(IndexError::Malformed("index_seq must be >= 1".into()));
        }
        if !is_valid_ruleset_version(&index.ruleset_version) {
            return Err(IndexError::Malformed("invalid ruleset_version".into()));
        }
        if index.signatures.len() > MAX_TRUST_KEYS {
            return Err(IndexError::InputLimit);
        }
        validate_and_sort_entries(&index.packages)?;
        Ok(index)
    }

    pub fn to_toml(&self) -> Result<String, IndexError> {
        if self.index_version != INDEX_VERSION {
            return Err(IndexError::Malformed(format!(
                "unsupported index_version: {}",
                self.index_version
            )));
        }
        if self.index_seq == 0 {
            return Err(IndexError::Malformed("index_seq must be >= 1".into()));
        }
        if !is_valid_ruleset_version(&self.ruleset_version) {
            return Err(IndexError::Malformed("invalid ruleset_version".into()));
        }
        if self.signatures.len() > MAX_TRUST_KEYS {
            return Err(IndexError::InputLimit);
        }
        let sorted_entries = validate_and_sort_entries(&self.packages)?;
        let mut canonical = self.clone();
        canonical.packages = sorted_entries.into_iter().map(|(_, e)| e).collect();
        canonical
            .signatures
            .sort_by(|a, b| a.public_key.cmp(&b.public_key));
        let rendered =
            toml::to_string_pretty(&canonical).map_err(|e| IndexError::Malformed(e.to_string()))?;
        if rendered.len() > MAX_INDEX_BYTES {
            return Err(IndexError::InputLimit);
        }
        Ok(rendered)
    }
}

/// Produce an injective, signature-excluding canonical byte message for signing/verifying a `StaticIndex`.
/// Entries are sorted by `(id, SemVer)` rather than stringified versions.
pub fn canonical_index_message(index: &StaticIndex) -> Result<String, IndexError> {
    if index.index_version != INDEX_VERSION {
        return Err(IndexError::Malformed(format!(
            "unsupported index_version: {}",
            index.index_version
        )));
    }
    if index.index_seq == 0 {
        return Err(IndexError::Malformed("index_seq must be >= 1".into()));
    }
    if !is_valid_ruleset_version(&index.ruleset_version) {
        return Err(IndexError::Malformed("invalid ruleset_version".into()));
    }
    let sorted_entries = validate_and_sort_entries(&index.packages)?;

    let mut out = String::new();
    let _ = writeln!(out, "{INDEX_DOMAIN}");
    let _ = writeln!(out, "index_version={}", index.index_version);
    let _ = writeln!(out, "index_seq={}", index.index_seq);
    let _ = writeln!(
        out,
        "ruleset_version={}:{}",
        index.ruleset_version.len(),
        index.ruleset_version
    );
    let _ = writeln!(out, "package_count={}", sorted_entries.len());

    for (_, e) in sorted_entries {
        for (k, v) in [
            ("id", e.id.as_str()),
            ("version", e.version.as_str()),
            ("license", e.license.as_str()),
            ("manifest_sha256", e.manifest_sha256.as_str()),
            ("archive_sha256", e.archive_sha256.as_str()),
            ("scan_report_sha256", e.scan_report_sha256.as_str()),
            ("ruleset_version", e.ruleset_version.as_str()),
            ("signer_public_key", e.signer_public_key.as_str()),
        ] {
            let _ = writeln!(out, "{k}={}:{v}", v.len());
        }
        let _ = writeln!(out, "capability_count={}", e.capability_count);
        let _ = writeln!(out, "dep_count={}", e.dependencies.len());
        for (dep_id, req) in &e.dependencies {
            let _ = writeln!(out, "dep={}:{dep_id}:{}:{req}", dep_id.len(), req.len());
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedIndex {
    index_seq: u64,
    ruleset_version: String,
    packages: Vec<IndexEntry>,
    verified_signers: Vec<String>,
}

impl VerifiedIndex {
    pub fn index_seq(&self) -> u64 {
        self.index_seq
    }

    pub fn ruleset_version(&self) -> &str {
        &self.ruleset_version
    }

    pub fn packages(&self) -> &[IndexEntry] {
        &self.packages
    }

    pub fn verified_signers(&self) -> &[String] {
        &self.verified_signers
    }
}

/// Build and sign a deterministic `StaticIndex` from verified release bundles.
pub fn build_static_index(
    bundles: &[(&[u8], &Stamp)],
    package_trust: Option<&TrustRoot>,
    index_seq: u64,
    signing_seeds: &[[u8; 32]],
) -> Result<StaticIndex, IndexError> {
    if index_seq == 0 {
        return Err(IndexError::Malformed("index_seq must be >= 1".into()));
    }
    if bundles.is_empty() {
        return Err(IndexError::Malformed(
            "index must contain at least one package bundle".into(),
        ));
    }
    if bundles.len() > MAX_INDEX_ENTRIES {
        return Err(IndexError::InputLimit);
    }
    if signing_seeds.is_empty() {
        return Err(IndexError::Malformed(
            "at least one signing seed is required".into(),
        ));
    }
    if signing_seeds.len() > MAX_TRUST_KEYS {
        return Err(IndexError::InputLimit);
    }

    let mut seed_pks = BTreeSet::new();
    for seed in signing_seeds {
        let pk = public_key_hex(seed);
        if !seed_pks.insert(pk) {
            return Err(IndexError::Malformed(
                "duplicate signing key in signing_seeds".into(),
            ));
        }
    }

    if let Some(tr) = package_trust {
        tr.validate()?;
    }

    let mut seen_pkg_versions = BTreeSet::new();
    let mut entries_with_ver = Vec::with_capacity(bundles.len());
    for &(archive, stamp) in bundles {
        let verified = verify_archive_stamp(archive, stamp, None)?;
        if let Some(tr) = package_trust {
            match tr.keys.iter().find(|k| k.public_key == stamp.public_key) {
                Some(k) if k.revoked => {
                    return Err(IndexError::RevokedSigner {
                        id: k.id.clone(),
                        public_key: k.public_key.clone(),
                    });
                }
                Some(_) => {}
                None => {
                    return Err(IndexError::Stamp(StampError::UntrustedSigner {
                        signer: stamp.public_key.clone(),
                    }));
                }
            }
        }
        let ver = Version::parse(&verified.package.version).map_err(|_| {
            IndexError::Malformed(format!("invalid version: {}", verified.package.version))
        })?;
        if !seen_pkg_versions.insert((verified.package.id.clone(), ver)) {
            return Err(IndexError::Malformed(format!(
                "duplicate bundle for {}@{}",
                verified.package.id, verified.package.version
            )));
        }
        entries_with_ver.push((
            ver,
            IndexEntry {
                id: verified.package.id,
                version: verified.package.version,
                license: verified.package.license,
                manifest_sha256: stamp.manifest_sha256.clone(),
                archive_sha256: verified.archive_sha256,
                scan_report_sha256: stamp.scan_report_sha256.clone(),
                ruleset_version: stamp.ruleset_version.clone(),
                capability_count: verified.package.capabilities.len(),
                signer_public_key: verified.signer,
                dependencies: verified.package.dependencies,
            },
        ));
    }

    entries_with_ver.sort_by(|(va, ea), (vb, eb)| ea.id.cmp(&eb.id).then_with(|| va.cmp(vb)));
    let packages: Vec<IndexEntry> = entries_with_ver.into_iter().map(|(_, e)| e).collect();

    let mut index = StaticIndex {
        index_version: INDEX_VERSION,
        index_seq,
        ruleset_version: RULESET_VERSION.into(),
        packages,
        signatures: Vec::new(),
    };
    let msg = canonical_index_message(&index)?;
    for seed in signing_seeds {
        let key = SigningKey::from_bytes(seed);
        index.signatures.push(IndexSignature {
            public_key: hex_encode(key.verifying_key().as_bytes()),
            signature: hex_encode(&key.sign(msg.as_bytes()).to_bytes()),
        });
    }
    index
        .signatures
        .sort_by(|a, b| a.public_key.cmp(&b.public_key));
    Ok(index)
}

fn verify_signatures_strict(
    signatures: &[IndexSignature],
    msg: &str,
) -> Result<BTreeSet<String>, IndexError> {
    if signatures.len() > MAX_TRUST_KEYS {
        return Err(IndexError::InputLimit);
    }
    let mut seen_pks = BTreeSet::new();
    for sig_entry in signatures {
        let vk = parse_verifying_key(&sig_entry.public_key, "signature public_key")?;
        if !seen_pks.insert(sig_entry.public_key.clone()) {
            return Err(IndexError::Malformed(format!(
                "duplicate signature for public key: {}",
                sig_entry.public_key
            )));
        }
        let sig_bytes: [u8; 64] = hex_decode(&sig_entry.signature)
            .ok_or_else(|| IndexError::Malformed("invalid signature hex".into()))?;
        vk.verify_strict(msg.as_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| IndexError::BadSignature)?;
    }
    Ok(seen_pks)
}

/// Strictly validate existing signatures and add an additional Ed25519 co-signature.
pub fn cosign_static_index(
    index: &StaticIndex,
    seed: &[u8; 32],
) -> Result<StaticIndex, IndexError> {
    if index.signatures.len() >= MAX_TRUST_KEYS {
        return Err(IndexError::InputLimit);
    }
    let msg = canonical_index_message(index)?;
    let seen_pks = verify_signatures_strict(&index.signatures, &msg)?;

    let key = SigningKey::from_bytes(seed);
    let pk_hex = hex_encode(key.verifying_key().as_bytes());
    if seen_pks.contains(&pk_hex) {
        return Err(IndexError::Malformed(format!(
            "signer {pk_hex} already signed this index"
        )));
    }

    let sorted_entries = validate_and_sort_entries(&index.packages)?;
    let mut updated = index.clone();
    updated.packages = sorted_entries.into_iter().map(|(_, e)| e).collect();
    updated.signatures.push(IndexSignature {
        public_key: pk_hex,
        signature: hex_encode(&key.sign(msg.as_bytes()).to_bytes()),
    });
    updated
        .signatures
        .sort_by(|a, b| a.public_key.cmp(&b.public_key));
    Ok(updated)
}

/// Fail-closed verification of a `StaticIndex` against an M-of-N `TrustRoot`, rollback sequence floor,
/// and current scanner `RULESET_VERSION`.
pub fn verify_static_index(
    index: &StaticIndex,
    trust_root: &TrustRoot,
    min_seq: u64,
) -> Result<VerifiedIndex, IndexError> {
    trust_root.validate()?;

    if index.index_version != INDEX_VERSION {
        return Err(IndexError::Malformed(format!(
            "unsupported index_version: {}",
            index.index_version
        )));
    }
    if index.index_seq == 0 {
        return Err(IndexError::Malformed("index_seq must be >= 1".into()));
    }
    if index.index_seq < min_seq {
        return Err(IndexError::RollbackDetected {
            min_seq,
            found_seq: index.index_seq,
        });
    }
    if index.ruleset_version != RULESET_VERSION {
        return Err(IndexError::RulesetMismatch {
            expected: RULESET_VERSION.into(),
            found: index.ruleset_version.clone(),
        });
    }

    let sorted_entries = validate_and_sort_entries(&index.packages)?;
    for (_, entry) in &sorted_entries {
        if entry.ruleset_version != RULESET_VERSION {
            return Err(IndexError::RulesetMismatch {
                expected: RULESET_VERSION.into(),
                found: entry.ruleset_version.clone(),
            });
        }
    }

    if index.signatures.is_empty() {
        return Err(IndexError::Malformed(
            "index must contain at least one signature".into(),
        ));
    }
    if index.signatures.len() > MAX_TRUST_KEYS {
        return Err(IndexError::InputLimit);
    }

    let msg = canonical_index_message(index)?;
    let verified_pks = verify_signatures_strict(&index.signatures, &msg)?;

    let mut verified_signers = Vec::new();
    for pk in &verified_pks {
        if let Some(trusted) = trust_root.keys.iter().find(|k| &k.public_key == pk) {
            if trusted.revoked {
                return Err(IndexError::RevokedSigner {
                    id: trusted.id.clone(),
                    public_key: trusted.public_key.clone(),
                });
            }
            verified_signers.push(trusted.id.clone());
        }
    }
    verified_signers.sort();

    if verified_signers.len() < trust_root.threshold {
        return Err(IndexError::UntrustedIndex {
            required: trust_root.threshold,
            verified: verified_signers.len(),
        });
    }

    Ok(VerifiedIndex {
        index_seq: index.index_seq,
        ruleset_version: index.ruleset_version.clone(),
        packages: sorted_entries.into_iter().map(|(_, e)| e).collect(),
        verified_signers,
    })
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum OutdatedStatus {
    UpToDate,
    UpdateAvailable,
    UpdateBlockedByConstraint,
    NotInIndex,
    AheadOfIndex,
}

impl OutdatedStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::UpdateAvailable => "update_available",
            Self::UpdateBlockedByConstraint => "blocked_by_constraint",
            Self::NotInIndex => "not_in_index",
            Self::AheadOfIndex => "ahead_of_index",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OutdatedEntry {
    pub id: String,
    pub current: String,
    pub latest_compatible: Option<String>,
    pub latest: Option<String>,
    pub status: OutdatedStatus,
    #[serde(default)]
    pub blocked_by: Vec<String>,
}

type InstalledInfo<'a> = (&'a VerifiedPackage, Version, Vec<(&'a str, VersionReq)>);

fn candidate_blockers(
    pkg_id: &str,
    candidate: &IndexEntry,
    cand_ver: Version,
    installed: &BTreeMap<&str, InstalledInfo<'_>>,
) -> Result<Vec<String>, IndexError> {
    let mut blockers = BTreeSet::new();

    for (&other_id, (_, _, other_deps)) in installed {
        if other_id == pkg_id {
            continue;
        }
        for (dep_id, req) in other_deps {
            if *dep_id == pkg_id && !req.matches(cand_ver) {
                blockers.insert(format!("required by {other_id} {req}"));
            }
        }
    }

    for (dep_id, req_str) in &candidate.dependencies {
        let req = VersionReq::parse(req_str).map_err(|_| {
            IndexError::Package(PackageError::InvalidVersionReq {
                package: candidate.id.clone(),
                requirement: req_str.clone(),
            })
        })?;
        match installed.get(dep_id.as_str()) {
            None => {
                blockers.insert(format!("requires {dep_id} {req} (not installed)"));
            }
            Some(&(dep_pkg, dep_ver, _)) => {
                if !req.matches(dep_ver) {
                    blockers.insert(format!(
                        "requires {dep_id} {req} (installed {})",
                        dep_pkg.version
                    ));
                }
            }
        }
    }

    Ok(blockers.into_iter().collect())
}

/// Compare installed packages against a `VerifiedIndex` and compute compatible upgrades and constraint blockers.
pub fn check_outdated(
    installed: &[VerifiedPackage],
    index: &VerifiedIndex,
) -> Result<Vec<OutdatedEntry>, IndexError> {
    if installed.len() > MAX_INDEX_ENTRIES {
        return Err(IndexError::InputLimit);
    }

    let mut installed_map: BTreeMap<&str, InstalledInfo<'_>> = BTreeMap::new();
    for pkg in installed {
        if !is_valid_package_id(&pkg.id) {
            return Err(IndexError::Package(PackageError::InvalidIdentifier(
                pkg.id.clone(),
            )));
        }
        let ver = Version::parse(&pkg.version)
            .map_err(|_| IndexError::Package(PackageError::InvalidVersion(pkg.version.clone())))?;
        if pkg.dependencies.len() > MAX_PACKAGE_DEPENDENCIES {
            return Err(IndexError::InputLimit);
        }
        let mut parsed_deps = Vec::with_capacity(pkg.dependencies.len());
        for (dep_id, req_str) in &pkg.dependencies {
            if !is_valid_package_id(dep_id) {
                return Err(IndexError::Package(PackageError::InvalidIdentifier(
                    dep_id.clone(),
                )));
            }
            if dep_id == &pkg.id {
                return Err(IndexError::Package(PackageError::DependencyViolation(
                    format!("package {} cannot depend on itself", pkg.id),
                )));
            }
            let req = VersionReq::parse(req_str).map_err(|_| {
                IndexError::Package(PackageError::InvalidVersionReq {
                    package: pkg.id.clone(),
                    requirement: req_str.clone(),
                })
            })?;
            parsed_deps.push((dep_id.as_str(), req));
        }
        if installed_map
            .insert(pkg.id.as_str(), (pkg, ver, parsed_deps))
            .is_some()
        {
            return Err(IndexError::Package(PackageError::DependencyViolation(
                format!("duplicate installed package id: {}", pkg.id),
            )));
        }
    }

    let mut result = Vec::with_capacity(installed_map.len());
    for (&pkg_id, &(pkg, cur_ver, _)) in &installed_map {
        let mut entries: Vec<(Version, &IndexEntry)> = Vec::new();
        for entry in index.packages() {
            if entry.id == pkg_id {
                let ver = Version::parse(&entry.version).map_err(|_| {
                    IndexError::Malformed(format!("invalid index version: {}", entry.version))
                })?;
                entries.push((ver, entry));
            }
        }
        entries.sort_by_key(|(va, _)| *va);

        let Some(&(latest_ver, latest_entry)) = entries.last() else {
            result.push(OutdatedEntry {
                id: pkg.id.clone(),
                current: pkg.version.clone(),
                latest_compatible: None,
                latest: None,
                status: OutdatedStatus::NotInIndex,
                blocked_by: Vec::new(),
            });
            continue;
        };

        if cur_ver > latest_ver {
            result.push(OutdatedEntry {
                id: pkg.id.clone(),
                current: pkg.version.clone(),
                latest_compatible: None,
                latest: Some(latest_entry.version.clone()),
                status: OutdatedStatus::AheadOfIndex,
                blocked_by: Vec::new(),
            });
            continue;
        }

        if cur_ver == latest_ver {
            result.push(OutdatedEntry {
                id: pkg.id.clone(),
                current: pkg.version.clone(),
                latest_compatible: Some(latest_entry.version.clone()),
                latest: Some(latest_entry.version.clone()),
                status: OutdatedStatus::UpToDate,
                blocked_by: Vec::new(),
            });
            continue;
        }

        let mut latest_compatible: Option<(Version, String)> = None;
        let mut latest_blockers = Vec::new();
        for &(cand_ver, cand_entry) in entries.iter().filter(|(v, _)| *v > cur_ver) {
            let blockers = candidate_blockers(pkg_id, cand_entry, cand_ver, &installed_map)?;
            if blockers.is_empty() {
                latest_compatible = Some((cand_ver, cand_entry.version.clone()));
            }
            if cand_ver == latest_ver {
                latest_blockers = blockers;
            }
        }

        let compat_str = latest_compatible.map(|(_, v)| v);
        if compat_str.is_some() {
            let blocked_by = if compat_str.as_deref() != Some(latest_entry.version.as_str()) {
                latest_blockers
            } else {
                Vec::new()
            };
            result.push(OutdatedEntry {
                id: pkg.id.clone(),
                current: pkg.version.clone(),
                latest_compatible: compat_str,
                latest: Some(latest_entry.version.clone()),
                status: OutdatedStatus::UpdateAvailable,
                blocked_by,
            });
        } else {
            result.push(OutdatedEntry {
                id: pkg.id.clone(),
                current: pkg.version.clone(),
                latest_compatible: None,
                latest: Some(latest_entry.version.clone()),
                status: OutdatedStatus::UpdateBlockedByConstraint,
                blocked_by: latest_blockers,
            });
        }
    }

    Ok(result)
}

pub fn render_outdated_tsv(entries: &[OutdatedEntry]) -> String {
    let mut out = String::from("id\tcurrent\tlatest_compatible\tlatest\tstatus\tblocked_by\n");
    for e in entries {
        let compat = e.latest_compatible.as_deref().unwrap_or("-");
        let latest = e.latest.as_deref().unwrap_or("-");
        let blockers = if e.blocked_by.is_empty() {
            String::from("-")
        } else {
            e.blocked_by.join("; ")
        };
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            e.id,
            e.current,
            compat,
            latest,
            e.status.as_str(),
            blockers
        );
    }
    out
}

pub fn render_outdated_json(entries: &[OutdatedEntry]) -> Result<String, IndexError> {
    let mut out =
        serde_json::to_string_pretty(entries).map_err(|e| IndexError::Malformed(e.to_string()))?;
    out.push('\n');
    Ok(out)
}
