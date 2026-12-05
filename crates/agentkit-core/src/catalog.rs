#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Feature {
    Core,
    Engineering,
}

impl Feature {
    pub fn name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Engineering => "engineering",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Relation {
    Requires,
    Recommends,
}

#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub target: &'static str,
    pub relation: Relation,
}

#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub id: &'static str,
    pub text: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub enum Skill {
    TextMetrics,
}

#[derive(Clone, Copy, Debug)]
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

#[derive(Clone, Copy, Debug)]
pub struct Capability {
    pub id: &'static str,
    pub feature: Feature,
    pub version: &'static str,
    pub title: &'static str,
    pub aliases: &'static [&'static str],
    pub summary: &'static str,
    pub sections: &'static [Section],
    pub links: &'static [Link],
    pub content: Content,
}

/// Original demonstration content, not an upstream skill port.
pub fn builtin() -> Vec<Capability> {
    let mut nodes = vec![Capability {
        id: "core.text-metrics",
        feature: Feature::Core,
        version: "0.1.0",
        title: "Text metrics",
        aliases: &["word count", "text length"],
        summary: "Count UTF-8 bytes, Unicode scalar values and whitespace-delimited words.",
        sections: &[],
        links: &[],
        content: Content::Skill(Skill::TextMetrics),
    }];
    if cfg!(feature = "engineering") {
        nodes.extend([
            Capability {
                id: "engineering.simplicity",
                feature: Feature::Engineering,
                version: "0.1.0",
                title: "Simplicity policy",
                aliases: &["simple", "overengineering", "complexity", "yagni"],
                summary: "Prefer the smallest sufficient design; justify complexity with evidence.",
                sections: &[Section {
                    id: "checks",
                    text: "Identify requirements and invariants before proposing abstractions. Compare the simplest viable alternative. Do not remove behavior or safety guarantees merely to reduce code size.",
                }],
                links: &[],
                content: Content::Policy,
            },
            Capability {
                id: "engineering.architect",
                feature: Feature::Engineering,
                version: "0.1.0",
                title: "Software architect",
                aliases: &["arch", "architecture", "system design"],
                summary: "Model domain identity, invariants, boundaries and explicit effects.",
                sections: &[Section {
                    id: "approach",
                    text: "Separate deterministic decisions from effects. Compare alternatives, document trade-offs and test invariants. Respect existing project decisions and scope.",
                }],
                links: &[Link {
                    target: "engineering.simplicity",
                    relation: Relation::Requires,
                }],
                content: Content::Persona,
            },
            Capability {
                id: "engineering.reviewer",
                feature: Feature::Engineering,
                version: "0.1.0",
                title: "Code reviewer",
                aliases: &["rev", "review", "audit", "pull request"],
                summary: "Review exact revisions using evidence, invariants and tests.",
                sections: &[Section {
                    id: "approach",
                    text: "Read relevant context before judging a change. Prioritize correctness, security, regressions and maintainability. Cite evidence and distinguish verified findings from hypotheses.",
                }],
                links: &[
                    Link {
                        target: "engineering.simplicity",
                        relation: Relation::Requires,
                    },
                    Link {
                        target: "engineering.architect",
                        relation: Relation::Recommends,
                    },
                ],
                content: Content::Persona,
            },
        ]);
    }
    nodes
}
