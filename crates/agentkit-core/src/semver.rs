//! Strict, bounded, overflow-free SemVer 2.0 (`MAJOR.MINOR.PATCH`) and version requirements (`F2`).
//! Pure and non-executing: rejects pre-release/build metadata, wildcards, `||` unions, and leading zeros.
#![forbid(unsafe_code)]

use std::fmt;

pub const MAX_VERSION_LEN: usize = 32;
pub const MAX_REQ_LEN: usize = 128;
pub const MAX_COMPARATORS: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SemverError {
    InputLimit,
    InvalidVersion(String),
    InvalidRequirement(String),
}

impl fmt::Display for SemverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => f.write_str("semver input limit exceeded"),
            Self::InvalidVersion(v) => write!(f, "invalid semver version: {v}"),
            Self::InvalidRequirement(r) => write!(f, "invalid version requirement: {r}"),
        }
    }
}

impl std::error::Error for SemverError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Version {
    major: u32,
    minor: u32,
    patch: u32,
}

impl Version {
    pub const fn major(&self) -> u32 {
        self.major
    }

    pub const fn minor(&self) -> u32 {
        self.minor
    }

    pub const fn patch(&self) -> u32 {
        self.patch
    }

    /// Parse a strict `MAJOR.MINOR.PATCH` version string.
    /// Requires 3 dot-separated numeric components of 1..=8 ASCII digits each,
    /// no leading zeros except `"0"`, no whitespace, and no pre-release/build suffixes.
    pub fn parse(s: &str) -> Result<Self, SemverError> {
        if s.len() > MAX_VERSION_LEN {
            return Err(SemverError::InputLimit);
        }
        let mut parts = s.split('.');
        let parse_part = |part: Option<&str>| -> Result<u32, SemverError> {
            let p = part.ok_or_else(|| SemverError::InvalidVersion(s.to_string()))?;
            if p.is_empty()
                || p.len() > 8
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return Err(SemverError::InvalidVersion(s.to_string()));
            }
            p.parse::<u32>()
                .map_err(|_| SemverError::InvalidVersion(s.to_string()))
        };
        let major = parse_part(parts.next())?;
        let minor = parse_part(parts.next())?;
        let patch = parse_part(parts.next())?;
        if parts.next().is_some() {
            return Err(SemverError::InvalidVersion(s.to_string()));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComparatorOp {
    Exact,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    Caret,
    Tilde,
}

impl ComparatorOp {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "=",
            Self::Greater => ">",
            Self::GreaterEq => ">=",
            Self::Less => "<",
            Self::LessEq => "<=",
            Self::Caret => "^",
            Self::Tilde => "~",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparator {
    pub op: ComparatorOp,
    pub version: Version,
}

impl Comparator {
    /// Overflow-free comparison of `v` against this comparator.
    pub fn matches(&self, v: Version) -> bool {
        let b = self.version;
        match self.op {
            ComparatorOp::Exact => v == b,
            ComparatorOp::Greater => v > b,
            ComparatorOp::GreaterEq => v >= b,
            ComparatorOp::Less => v < b,
            ComparatorOp::LessEq => v <= b,
            ComparatorOp::Caret => {
                if b.major > 0 {
                    v >= b && v.major == b.major
                } else if b.minor > 0 {
                    v >= b && v.major == 0 && v.minor == b.minor
                } else {
                    v == b
                }
            }
            ComparatorOp::Tilde => v >= b && v.major == b.major && v.minor == b.minor,
        }
    }
}

impl fmt::Display for Comparator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.op.as_str(), self.version)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionReq {
    comparators: Vec<Comparator>,
}

impl VersionReq {
    pub fn comparators(&self) -> &[Comparator] {
        &self.comparators
    }

    pub fn parse(raw: &str) -> Result<Self, SemverError> {
        if raw.len() > MAX_REQ_LEN {
            return Err(SemverError::InputLimit);
        }
        if !raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(SemverError::InvalidRequirement(raw.to_string()));
        }
        let trimmed = raw.trim_matches(' ');
        if trimmed.is_empty()
            || trimmed.contains("||")
            || trimmed.contains('*')
            || trimmed.contains('x')
            || trimmed.contains('X')
        {
            return Err(SemverError::InvalidRequirement(raw.to_string()));
        }

        let mut comparators = Vec::new();
        for segment in trimmed.split(',') {
            let seg = segment.trim_matches(' ');
            if seg.is_empty() {
                return Err(SemverError::InvalidRequirement(raw.to_string()));
            }
            if comparators.len() == MAX_COMPARATORS {
                return Err(SemverError::InputLimit);
            }
            let (op, rest) = if let Some(r) = seg.strip_prefix(">=") {
                (ComparatorOp::GreaterEq, r)
            } else if let Some(r) = seg.strip_prefix("<=") {
                (ComparatorOp::LessEq, r)
            } else if let Some(r) = seg.strip_prefix('>') {
                (ComparatorOp::Greater, r)
            } else if let Some(r) = seg.strip_prefix('<') {
                (ComparatorOp::Less, r)
            } else if let Some(r) = seg.strip_prefix('=') {
                (ComparatorOp::Exact, r)
            } else if let Some(r) = seg.strip_prefix('^') {
                (ComparatorOp::Caret, r)
            } else if let Some(r) = seg.strip_prefix('~') {
                (ComparatorOp::Tilde, r)
            } else {
                (ComparatorOp::Exact, seg)
            };
            let ver_str = rest.trim_matches(' ');
            let version = Version::parse(ver_str)?;
            comparators.push(Comparator { op, version });
        }

        Ok(Self { comparators })
    }

    pub fn matches(&self, v: Version) -> bool {
        self.comparators.iter().all(|c| c.matches(v))
    }
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, comp) in self.comparators.iter().enumerate() {
            if idx > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{comp}")?;
        }
        Ok(())
    }
}
