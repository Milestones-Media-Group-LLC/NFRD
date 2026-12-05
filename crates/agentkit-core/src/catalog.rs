use std::borrow::Cow;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Feature {
    Core,
    Engineering,
    Package(Cow<'static, str>),
}

impl Feature {
    pub fn name(&self) -> &str {
        match self {
            Self::Core => "core",
            Self::Engineering => "engineering",
            Self::Package(name) => name.as_ref(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Provenance {
    Builtin,
    Package {
        id: Cow<'static, str>,
        sha256: Cow<'static, str>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Relation {
    Requires,
    Recommends,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    pub target: Cow<'static, str>,
    pub relation: Relation,
}

impl Link {
    pub const fn borrowed(target: &'static str, relation: Relation) -> Self {
        Self {
            target: Cow::Borrowed(target),
            relation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Section {
    pub id: Cow<'static, str>,
    pub text: Cow<'static, str>,
}

impl Section {
    pub const fn borrowed(id: &'static str, text: &'static str) -> Self {
        Self {
            id: Cow::Borrowed(id),
            text: Cow::Borrowed(text),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Skill {
    TextMetrics,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Content {
    Persona,
    Policy,
    Knowledge,
    Skill(Skill),
}

impl Content {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Persona => "persona",
            Self::Policy => "policy",
            Self::Knowledge => "knowledge",
            Self::Skill(_) => "skill",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capability {
    pub id: Cow<'static, str>,
    pub feature: Feature,
    pub version: Cow<'static, str>,
    pub title: Cow<'static, str>,
    pub aliases: Cow<'static, [Cow<'static, str>]>,
    pub summary: Cow<'static, str>,
    pub sections: Cow<'static, [Section]>,
    pub links: Cow<'static, [Link]>,
    pub content: Content,
    pub provenance: Provenance,
}

const TEXT_METRICS_ALIASES: &[Cow<'static, str>] =
    &[Cow::Borrowed("word count"), Cow::Borrowed("text length")];

const SIMPLICITY_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("simple"),
    Cow::Borrowed("overengineering"),
    Cow::Borrowed("complexity"),
    Cow::Borrowed("yagni"),
];
const SIMPLICITY_SECTIONS: &[Section] = &[Section::borrowed(
    "checks",
    "Identify requirements and invariants before proposing abstractions. Compare the simplest viable alternative. Do not remove behavior or safety guarantees merely to reduce code size.",
)];

const ARCHITECT_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("arch"),
    Cow::Borrowed("architecture"),
    Cow::Borrowed("system design"),
];
const ARCHITECT_SECTIONS: &[Section] = &[Section::borrowed(
    "approach",
    "Separate deterministic decisions from effects. Compare alternatives, document trade-offs and test invariants. Respect existing project decisions and scope.",
)];
const ARCHITECT_LINKS: &[Link] = &[Link::borrowed("engineering.simplicity", Relation::Requires)];

const REVIEWER_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("rev"),
    Cow::Borrowed("review"),
    Cow::Borrowed("audit"),
    Cow::Borrowed("pull request"),
];
const REVIEWER_SECTIONS: &[Section] = &[Section::borrowed(
    "approach",
    "Read relevant context before judging a change. Prioritize correctness, security, regressions and maintainability. Cite evidence and distinguish verified findings from hypotheses.",
)];
const REVIEWER_LINKS: &[Link] = &[
    Link::borrowed("engineering.simplicity", Relation::Requires),
    Link::borrowed("engineering.architect", Relation::Recommends),
];

/// Original demonstration content, not an upstream skill port.
/// Zero heap string allocations via static `Cow::Borrowed` slices.
pub fn builtin() -> Vec<Capability> {
    let mut nodes = vec![Capability {
        id: Cow::Borrowed("core.text-metrics"),
        feature: Feature::Core,
        version: Cow::Borrowed("0.1.0"),
        title: Cow::Borrowed("Text metrics"),
        aliases: Cow::Borrowed(TEXT_METRICS_ALIASES),
        summary: Cow::Borrowed(
            "Count UTF-8 bytes, Unicode scalar values and whitespace-delimited words.",
        ),
        sections: Cow::Borrowed(&[]),
        links: Cow::Borrowed(&[]),
        content: Content::Skill(Skill::TextMetrics),
        provenance: Provenance::Builtin,
    }];
    if cfg!(feature = "engineering") {
        nodes.extend([
            Capability {
                id: Cow::Borrowed("engineering.simplicity"),
                feature: Feature::Engineering,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Simplicity policy"),
                aliases: Cow::Borrowed(SIMPLICITY_ALIASES),
                summary: Cow::Borrowed(
                    "Prefer the smallest sufficient design; justify complexity with evidence.",
                ),
                sections: Cow::Borrowed(SIMPLICITY_SECTIONS),
                links: Cow::Borrowed(&[]),
                content: Content::Policy,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("engineering.architect"),
                feature: Feature::Engineering,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Software architect"),
                aliases: Cow::Borrowed(ARCHITECT_ALIASES),
                summary: Cow::Borrowed(
                    "Model domain identity, invariants, boundaries and explicit effects.",
                ),
                sections: Cow::Borrowed(ARCHITECT_SECTIONS),
                links: Cow::Borrowed(ARCHITECT_LINKS),
                content: Content::Persona,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("engineering.reviewer"),
                feature: Feature::Engineering,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Code reviewer"),
                aliases: Cow::Borrowed(REVIEWER_ALIASES),
                summary: Cow::Borrowed(
                    "Review exact revisions using evidence, invariants and tests.",
                ),
                sections: Cow::Borrowed(REVIEWER_SECTIONS),
                links: Cow::Borrowed(REVIEWER_LINKS),
                content: Content::Persona,
                provenance: Provenance::Builtin,
            },
        ]);
    }
    nodes
}
