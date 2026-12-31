use std::borrow::Cow;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Feature {
    Core,
    Engineering,
    Writing,
    Barberism,
    Design,
    Package(Cow<'static, str>),
    Upstream(Cow<'static, str>),
}

impl Feature {
    pub fn upstream(id: &str) -> Self {
        Self::Upstream(Cow::Owned(format!("upstream:{id}")))
    }

    pub fn upstream_id(&self) -> Option<&str> {
        match self {
            Self::Upstream(name) => name.strip_prefix("upstream:"),
            _ => None,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Core => "core",
            Self::Engineering => "engineering",
            Self::Writing => "writing",
            Self::Barberism => "barberism",
            Self::Design => "design",
            Self::Package(name) | Self::Upstream(name) => name.as_ref(),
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
    Upstream {
        id: Cow<'static, str>,
        schema_sha256: Cow<'static, str>,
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
    HumanizerAnalyze,
    BarberismAudit,
    BarberismDiffAudit,
    UiUxRecommend,
    DesignUiAudit,
    DesignUxMatrix,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Content {
    Persona,
    Policy,
    Knowledge,
    Skill(Skill),
    UpstreamTool,
}

impl Content {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Persona => "persona",
            Self::Policy => "policy",
            Self::Knowledge => "knowledge",
            Self::Skill(_) => "skill",
            Self::UpstreamTool => "upstream-tool",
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

const HUMANIZER_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("humanizer"),
    Cow::Borrowed("de-ai"),
    Cow::Borrowed("prose-voice"),
];
const HUMANIZER_SECTIONS: &[Section] = &[
    Section::borrowed(
        "workflow",
        "Run writing.humanizer.analyze on draft prose first. Replace each flagged pattern using concrete facts, then re-run until verdict is Clean.",
    ),
    Section::borrowed(
        "voice",
        "Use direct is/are verbs, plain everyday words, specific attributions, and varied sentence lengths.",
    ),
    Section::borrowed(
        "guardrails",
        "Never invent facts or soften critical precision. Cut filler, hype adjectives, chatbot closers, and zero-width characters.",
    ),
];
const HUMANIZER_LINKS: &[Link] = &[Link::borrowed(
    "writing.humanizer.analyze",
    Relation::Recommends,
)];

const HUMANIZER_ANALYZE_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("humanize-analyze"),
    Cow::Borrowed("ai-slop-prose"),
    Cow::Borrowed("prose-audit"),
];

const BARBERISM_POLICY_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("barberism-policy"),
    Cow::Borrowed("cut-complexity"),
];
const BARBERISM_POLICY_SECTIONS: &[Section] = &[
    Section::borrowed(
        "invariants",
        "Prefer deletion over indirection. Every abstraction must earn its weight across concrete callers without weakening safety or test coverage.",
    ),
    Section::borrowed(
        "trim_rules",
        "Keep functions shallow, focused, and bounded. Cut single-method wrappers, dead flags, speculative configurability, and comment noise.",
    ),
];

const BARBERISM_ARCHITECT_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("barberism"),
    Cow::Borrowed("barber"),
    Cow::Borrowed("minimal-arch"),
    Cow::Borrowed("trim"),
];
const BARBERISM_ARCHITECT_SECTIONS: &[Section] = &[
    Section::borrowed(
        "principles",
        "Minimum structure required for clarity and correctness. Measure complexity deterministically rather than guessing.",
    ),
    Section::borrowed(
        "workflow",
        "Read relevant modules completely, then run barberism.audit on source files and barberism.diff-audit on diffs. Prepend tone:barbaric (or CLI --tone barbaric) for blunt, zero-fluff, non-vulgar directives. For repository graphs run the workspace audit and workspace diff CLI commands.",
    ),
    Section::borrowed(
        "cut_list",
        "Inline trivial wrappers, flatten nested conditionals, collapse single-method traits/interfaces, remove debug residue, and split sprawling changes.",
    ),
];
const BARBERISM_ARCHITECT_LINKS: &[Link] = &[
    Link::borrowed("barberism.policy", Relation::Requires),
    Link::borrowed("barberism.audit", Relation::Recommends),
    Link::borrowed("barberism.diff-audit", Relation::Recommends),
];

const BARBERISM_AUDIT_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("barber-audit"),
    Cow::Borrowed("trim-audit"),
    Cow::Borrowed("complexity-audit"),
];
const BARBERISM_AUDIT_LINKS: &[Link] = &[Link::borrowed("barberism.policy", Relation::Requires)];

const BARBERISM_DIFF_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("barber-diff"),
    Cow::Borrowed("diff-audit"),
    Cow::Borrowed("pr-trim"),
];
const BARBERISM_DIFF_LINKS: &[Link] = &[Link::borrowed("barberism.policy", Relation::Requires)];

const DESIGN_POLICY_ALIASES: &[Cow<'static, str>] =
    &[Cow::Borrowed("design-policy"), Cow::Borrowed("ui-craft")];
const DESIGN_POLICY_SECTIONS: &[Section] = &[
    Section::borrowed(
        "contrast_accessibility",
        "Enforce WCAG 2.1 contrast floors (4.5:1 body, 3:1 large text and UI components), visible :focus-visible indicators, semantic landmarks, accessible labels, and prefers-reduced-motion.",
    ),
    Section::borrowed(
        "palettes_tokens",
        "Define perceptual OKLCH palettes and W3C DTCG semantic tokens ($type/$value) instead of ad-hoc hex values or harsh #000000/#ffffff pairs.",
    ),
    Section::borrowed(
        "svg_safety",
        "Provide explicit viewBox and <title> or aria-label on SVGs. Reject embedded <script>, inline on* event handlers, and inline style attributes.",
    ),
];

const DESIGN_ARCHITECT_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("design"),
    Cow::Borrowed("ui-architect"),
    Cow::Borrowed("design-system"),
];
const DESIGN_ARCHITECT_SECTIONS: &[Section] = &[
    Section::borrowed(
        "workflow",
        "Run design.ui-ux.recommend to select a domain profile and OKLCH/DTCG palette, then run design.ui-audit on HTML, CSS, SVG, and token artifacts until verdict is Clean.",
    ),
    Section::borrowed(
        "craft",
        "Commit to typography hierarchy, restrained accent usage, crisp spacing rhythm, and accessible contrast without decorative AI-slop gradients.",
    ),
];
const DESIGN_ARCHITECT_LINKS: &[Link] = &[
    Link::borrowed("design.policy", Relation::Requires),
    Link::borrowed("design.ui-ux.recommend", Relation::Recommends),
    Link::borrowed("design.ui-audit", Relation::Recommends),
    Link::borrowed("design.ux-matrix", Relation::Recommends),
];

const UI_UX_RECOMMEND_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("ui-ux-pro-max"),
    Cow::Borrowed("ui-recommend"),
    Cow::Borrowed("design-recommend"),
];
const UI_UX_RECOMMEND_LINKS: &[Link] = &[Link::borrowed("design.policy", Relation::Requires)];

const DESIGN_UI_AUDIT_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("ui-audit"),
    Cow::Borrowed("impeccable"),
    Cow::Borrowed("hallmark"),
    Cow::Borrowed("diagram-audit"),
];
const DESIGN_UI_AUDIT_LINKS: &[Link] = &[Link::borrowed("design.policy", Relation::Requires)];

const DESIGN_UX_MATRIX_ALIASES: &[Cow<'static, str>] = &[
    Cow::Borrowed("ux-matrix"),
    Cow::Borrowed("layout-audit"),
    Cow::Borrowed("ux-fit"),
];
const DESIGN_UX_MATRIX_LINKS: &[Link] = &[Link::borrowed("design.policy", Relation::Requires)];

/// Built-in core, engineering, writing (Humanizer), Barberism, and Design capabilities.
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
    if cfg!(feature = "writing") {
        nodes.extend([
            Capability {
                id: Cow::Borrowed("writing.humanizer"),
                feature: Feature::Writing,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Humanizer editorial policy"),
                aliases: Cow::Borrowed(HUMANIZER_ALIASES),
                summary: Cow::Borrowed(
                    "Strip AI prose patterns and flatten-rhythm phrasing using deterministic rules.",
                ),
                sections: Cow::Borrowed(HUMANIZER_SECTIONS),
                links: Cow::Borrowed(HUMANIZER_LINKS),
                content: Content::Policy,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("writing.humanizer.analyze"),
                feature: Feature::Writing,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Humanizer prose analyzer"),
                aliases: Cow::Borrowed(HUMANIZER_ANALYZE_ALIASES),
                summary: Cow::Borrowed(
                    "Detect AI writing tells, filler phrasing, hidden chars, and flat sentence cadence.",
                ),
                sections: Cow::Borrowed(&[]),
                links: Cow::Borrowed(&[]),
                content: Content::Skill(Skill::HumanizerAnalyze),
                provenance: Provenance::Builtin,
            },
        ]);
    }
    if cfg!(feature = "barberism") {
        nodes.extend([
            Capability {
                id: Cow::Borrowed("barberism.policy"),
                feature: Feature::Barberism,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Barberism simplicity policy"),
                aliases: Cow::Borrowed(BARBERISM_POLICY_ALIASES),
                summary: Cow::Borrowed(
                    "Enforce structural minimalism, shallow control flow, and deletion over bloat.",
                ),
                sections: Cow::Borrowed(BARBERISM_POLICY_SECTIONS),
                links: Cow::Borrowed(&[]),
                content: Content::Policy,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("barberism.architect"),
                feature: Feature::Barberism,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Barberism minimalist architect"),
                aliases: Cow::Borrowed(BARBERISM_ARCHITECT_ALIASES),
                summary: Cow::Borrowed(
                    "Enforce high-signal minimal code via AST complexity and diff-scope auditing.",
                ),
                sections: Cow::Borrowed(BARBERISM_ARCHITECT_SECTIONS),
                links: Cow::Borrowed(BARBERISM_ARCHITECT_LINKS),
                content: Content::Persona,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("barberism.audit"),
                feature: Feature::Barberism,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Barberism AST code auditor"),
                aliases: Cow::Borrowed(BARBERISM_AUDIT_ALIASES),
                summary: Cow::Borrowed(
                    "Audit source complexity, nesting, wrappers, single-method traits, and comment bloat via optional lang:<name> header.",
                ),
                sections: Cow::Borrowed(&[]),
                links: Cow::Borrowed(BARBERISM_AUDIT_LINKS),
                content: Content::Skill(Skill::BarberismAudit),
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("barberism.diff-audit"),
                feature: Feature::Barberism,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Barberism diff scope auditor"),
                aliases: Cow::Borrowed(BARBERISM_DIFF_ALIASES),
                summary: Cow::Borrowed(
                    "Audit unified diffs for file sprawl, unbalanced growth, mixed subsystems, and debug residue.",
                ),
                sections: Cow::Borrowed(&[]),
                links: Cow::Borrowed(BARBERISM_DIFF_LINKS),
                content: Content::Skill(Skill::BarberismDiffAudit),
                provenance: Provenance::Builtin,
            },
        ]);
    }
    if cfg!(feature = "design") {
        nodes.extend([
            Capability {
                id: Cow::Borrowed("design.policy"),
                feature: Feature::Design,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("UI craft and accessibility policy"),
                aliases: Cow::Borrowed(DESIGN_POLICY_ALIASES),
                summary: Cow::Borrowed(
                    "Enforce WCAG 2.1 contrast, OKLCH palettes, W3C DTCG tokens, and SVG safety.",
                ),
                sections: Cow::Borrowed(DESIGN_POLICY_SECTIONS),
                links: Cow::Borrowed(&[]),
                content: Content::Policy,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("design.architect"),
                feature: Feature::Design,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("UI and design-system architect"),
                aliases: Cow::Borrowed(DESIGN_ARCHITECT_ALIASES),
                summary: Cow::Borrowed(
                    "Design intentional interfaces with domain profiles, perceptual palettes, and clean artifact audits.",
                ),
                sections: Cow::Borrowed(DESIGN_ARCHITECT_SECTIONS),
                links: Cow::Borrowed(DESIGN_ARCHITECT_LINKS),
                content: Content::Persona,
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("design.ui-ux.recommend"),
                feature: Feature::Design,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("UI/UX domain profile recommender"),
                aliases: Cow::Borrowed(UI_UX_RECOMMEND_ALIASES),
                summary: Cow::Borrowed(
                    "Recommend deterministic UI/UX profiles, typography pairings, OKLCH palettes, and DTCG templates.",
                ),
                sections: Cow::Borrowed(&[]),
                links: Cow::Borrowed(UI_UX_RECOMMEND_LINKS),
                content: Content::Skill(Skill::UiUxRecommend),
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("design.ui-audit"),
                feature: Feature::Design,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Static UI/SVG/DTCG artifact auditor"),
                aliases: Cow::Borrowed(DESIGN_UI_AUDIT_ALIASES),
                summary: Cow::Borrowed(
                    "Audit HTML, CSS, SVG, and DTCG token JSON for contrast, craft, accessibility, and SVG script hazards.",
                ),
                sections: Cow::Borrowed(&[]),
                links: Cow::Borrowed(DESIGN_UI_AUDIT_LINKS),
                content: Content::Skill(Skill::DesignUiAudit),
                provenance: Provenance::Builtin,
            },
            Capability {
                id: Cow::Borrowed("design.ux-matrix"),
                feature: Feature::Design,
                version: Cow::Borrowed("0.1.0"),
                title: Cow::Borrowed("Multi-viewport UX fit matrix auditor"),
                aliases: Cow::Borrowed(DESIGN_UX_MATRIX_ALIASES),
                summary: Cow::Borrowed(
                    "Score layout collision, ergonomics, flow, gestalt, grid, whitespace, contrast, and continuity across viewports.",
                ),
                sections: Cow::Borrowed(&[]),
                links: Cow::Borrowed(DESIGN_UX_MATRIX_LINKS),
                content: Content::Skill(Skill::DesignUxMatrix),
                provenance: Provenance::Builtin,
            },
        ]);
    }
    nodes
}
