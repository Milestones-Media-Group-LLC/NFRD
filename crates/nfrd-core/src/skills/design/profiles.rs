#![forbid(unsafe_code)]

use super::super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use lattice_graph::semantic::{Bm25Doc, Bm25Field, Bm25Index};
use std::fmt::Write as _;

struct OklchPalette {
    surface: &'static str,
    surface_muted: &'static str,
    ink: &'static str,
    ink_muted: &'static str,
    accent: &'static str,
    border: &'static str,
}

struct DesignProfile {
    id: &'static str,
    keywords: &'static str,
    aesthetic_style: &'static str,
    typography_pairing: &'static str,
    oklch_tokens: OklchPalette,
    wcag_contrast_floor: &'static str,
    layout_pattern: &'static str,
    anti_patterns: &'static str,
}

const FALLBACK_PROFILE_IDS: [&str; 3] = [
    "universal-accessible",
    "saas-dashboard",
    "developer-docs-cli",
];

const DESIGN_PROFILES: &[DesignProfile] = &[
    DesignProfile {
        id: "saas-dashboard",
        keywords: "saas dashboard analytics metrics kpi workspace sidebar cards table filter billing",
        aesthetic_style: "Crisp Swiss-grid telemetry workspace with restrained neutral planes and single focused accent",
        typography_pairing: "display: Plus Jakarta Sans; body: IBM Plex Sans; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.985 0.004 250)",
            surface_muted: "oklch(0.955 0.008 250)",
            ink: "oklch(0.19 0.02 255)",
            ink_muted: "oklch(0.43 0.02 255)",
            accent: "oklch(0.44 0.16 250)",
            border: "oklch(0.87 0.012 250)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "Collapsible 240px left rail, sticky filter bar, 12-column responsive bento KPI grid, max-w-7xl",
        anti_patterns: "Avoid multi-hue rainbow badges, glassmorphism cards, decorative sparklines without scales, and pure #000/#fff contrast",
    },
    DesignProfile {
        id: "developer-docs-cli",
        keywords: "developer documentation docs cli terminal sdk api reference markdown code snippets command",
        aesthetic_style: "High-signal technical manual with crisp monospace hierarchy and quiet stone surfaces",
        typography_pairing: "display: Space Grotesk; body: Source Sans 3; mono: Berkeley Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.988 0.003 95)",
            surface_muted: "oklch(0.952 0.006 95)",
            ink: "oklch(0.18 0.012 250)",
            ink_muted: "oklch(0.43 0.015 250)",
            accent: "oklch(0.42 0.14 215)",
            border: "oklch(0.86 0.01 95)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "Three-column docs shell: 260px nav tree, 68ch reading column, 220px sticky On-This-Page TOC",
        anti_patterns: "Avoid marketing hero banners inside docs, hidden copy buttons, low-contrast syntax tokens, and cramped <14px code blocks",
    },
    DesignProfile {
        id: "editorial-longform",
        keywords: "editorial longform article blog essay publication typography magazine reading prose journalism",
        aesthetic_style: "Warm archival broadsheet prioritizing serif cadence, generous leading, and unhurried whitespace",
        typography_pairing: "display: Fraunces; body: Newsreader; mono: IBM Plex Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.982 0.010 82)",
            surface_muted: "oklch(0.948 0.014 80)",
            ink: "oklch(0.20 0.018 55)",
            ink_muted: "oklch(0.43 0.020 55)",
            accent: "oklch(0.43 0.14 28)",
            border: "oklch(0.85 0.016 78)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "Single centered 62ch-68ch column, asymmetric margin notes on wide viewports, 1.65 body line-height",
        anti_patterns: "Avoid sticky floating share bars, multi-column text traps, auto-playing media, and generic sans-serif body walls",
    },
    DesignProfile {
        id: "fintech-terminal",
        keywords: "fintech terminal trading financial orderbook ledger tabular data table portfolio risk ticker",
        aesthetic_style: "Dense dark-slate precision terminal with tabular numerals, semantic delta cues, and zero chrome noise",
        typography_pairing: "display: IBM Plex Sans; body: IBM Plex Sans; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.16 0.016 255)",
            surface_muted: "oklch(0.21 0.018 255)",
            ink: "oklch(0.95 0.008 250)",
            ink_muted: "oklch(0.75 0.016 250)",
            accent: "oklch(0.76 0.14 195)",
            border: "oklch(0.30 0.020 255)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large (tabular-nums enforced)",
        layout_pattern: "Split-pane docked grid, sticky header financial data tables with right-aligned tabular-nums, command bar",
        anti_patterns: "Avoid proportional digits in numeric columns, neon glow borders, unaligned decimals, and color-only gain/loss cues",
    },
    DesignProfile {
        id: "mobile-first-utility",
        keywords: "mobile first utility app thumb zone touch responsive bottom nav sheet gesture phone",
        aesthetic_style: "Tactile thumb-zone utility with large hit targets, calm surface separation, and instant state feedback",
        typography_pairing: "display: Bricolage Grotesque; body: Plus Jakarta Sans; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.986 0.004 230)",
            surface_muted: "oklch(0.950 0.009 230)",
            ink: "oklch(0.18 0.018 245)",
            ink_muted: "oklch(0.42 0.020 245)",
            accent: "oklch(0.44 0.14 170)",
            border: "oklch(0.86 0.012 230)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large (min 48x48px touch targets)",
        layout_pattern: "Single-column vertical stack, bottom-anchored primary actions in thumb arc, 48px hit targets, safe-area insets",
        anti_patterns: "Avoid hover-only tooltips, tiny <44px icon buttons, horizontal nav carousels, and top-corner primary CTAs",
    },
    DesignProfile {
        id: "ecommerce-storefront",
        keywords: "ecommerce storefront retail product catalog cart checkout pricing merchandising gallery",
        aesthetic_style: "Gallery-grade merchandising with crisp product framing, clear price hierarchy, and frictionless cart drawer",
        typography_pairing: "display: DM Serif Display; body: DM Sans; mono: IBM Plex Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.988 0.005 75)",
            surface_muted: "oklch(0.956 0.008 75)",
            ink: "oklch(0.19 0.016 40)",
            ink_muted: "oklch(0.43 0.018 45)",
            accent: "oklch(0.44 0.14 35)",
            border: "oklch(0.87 0.012 70)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "4-column responsive product grid, sticky summary buy-box, slide-over cart drawer, clean checkout stepper",
        anti_patterns: "Avoid countdown dark patterns, un-scrimmed text over photography, auto-rotating carousels, and hidden fees",
    },
    DesignProfile {
        id: "creative-showcase",
        keywords: "creative showcase studio portfolio gallery case study exhibition typography visual art",
        aesthetic_style: "Asymmetric museum exhibition grid with bold display contrast and disciplined negative space",
        typography_pairing: "display: Syne; body: Manrope; mono: Space Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.978 0.006 88)",
            surface_muted: "oklch(0.942 0.009 88)",
            ink: "oklch(0.17 0.012 270)",
            ink_muted: "oklch(0.42 0.015 270)",
            accent: "oklch(0.45 0.17 18)",
            border: "oklch(0.84 0.014 88)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "12-column editorial grid with deliberate 35% whitespace, numbered case-study index, clean lightbox focus",
        anti_patterns: "Avoid scroll-jacking, cursor-lag trails, low-contrast kinetic text, and uncaptioned visual walls",
    },
    DesignProfile {
        id: "clinical-health",
        keywords: "clinical health medical healthcare patient portal ehr triage vital signs accessible calm",
        aesthetic_style: "Calm clinical clarity prioritizing error-proof legibility, gentle teal anchors, and clear status hierarchy",
        typography_pairing: "display: Atkinson Hyperlegible; body: Atkinson Hyperlegible; mono: IBM Plex Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.990 0.004 195)",
            surface_muted: "oklch(0.954 0.010 195)",
            ink: "oklch(0.18 0.020 220)",
            ink_muted: "oklch(0.40 0.022 220)",
            accent: "oklch(0.40 0.11 195)",
            border: "oklch(0.86 0.014 195)",
        },
        wcag_contrast_floor: "7.0:1 AAA body / 4.5:1 large",
        layout_pattern: "Left patient context rail, scannable vitals summary cards with explicit units and reference ranges",
        anti_patterns: "Avoid color-only diagnostic status, dense nested modals, ambiguous abbreviations, and sub-16px clinical copy",
    },
    DesignProfile {
        id: "agentic-workbench",
        keywords: "agentic workbench ai workflow inspector tool trace mcp prompt diff audit panel",
        aesthetic_style: "Precision operator cockpit separating human intent, model trace, and deterministic tool evidence",
        typography_pairing: "display: Space Grotesk; body: IBM Plex Sans; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.155 0.012 260)",
            surface_muted: "oklch(0.205 0.015 260)",
            ink: "oklch(0.945 0.008 250)",
            ink_muted: "oklch(0.75 0.015 250)",
            accent: "oklch(0.76 0.13 155)",
            border: "oklch(0.30 0.018 260)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "Three-pane split: left session/step tree, center diff workspace, right collapsible tool-trace inspector",
        anti_patterns: "Avoid purple-indigo AI gradients, pulsing neon avatars, unlabelled confidence meters, and auto-executing cards",
    },
    DesignProfile {
        id: "enterprise-console",
        keywords: "enterprise console admin governance rbac audit log cloud infrastructure settings table",
        aesthetic_style: "Structured operational console engineered for multi-tenant density, clear audit trails, and keyboard triage",
        typography_pairing: "display: Manrope; body: Source Sans 3; mono: IBM Plex Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.986 0.003 240)",
            surface_muted: "oklch(0.950 0.007 240)",
            ink: "oklch(0.18 0.018 245)",
            ink_muted: "oklch(0.42 0.018 245)",
            accent: "oklch(0.43 0.14 245)",
            border: "oklch(0.86 0.010 240)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "Persistent org-switcher header, scoped left sidebar, filterable resource table with slide-over drawer",
        anti_patterns: "Avoid multi-level nested tabs, destructive buttons without confirmation context, and unpaginated DOM tables",
    },
    DesignProfile {
        id: "diagram-architecture-explorer",
        keywords: "diagram architecture explorer svg graph topology nodes edges flowchart sequence canvas zoom pan",
        aesthetic_style: "Drafting-table technical diagramming with clean orthogonal routing, legibility-first labels, and zero overlap",
        typography_pairing: "display: Space Grotesk; body: IBM Plex Sans; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.988 0.004 100)",
            surface_muted: "oklch(0.952 0.008 100)",
            ink: "oklch(0.18 0.015 240)",
            ink_muted: "oklch(0.42 0.018 240)",
            accent: "oklch(0.43 0.13 225)",
            border: "oklch(0.85 0.012 100)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large (min 12px SVG label floor)",
        layout_pattern: "Full-bleed pan/zoom SVG canvas with explicit viewBox, 260px node-inspector drawer, bottom-right legend",
        anti_patterns: "Avoid sub-10px node labels, missing SVG viewBox/<title>, embedded script/on* handlers, and crossing edge spaghetti",
    },
    DesignProfile {
        id: "product-launch-landing",
        keywords: "product launch landing marketing hero pricing conversion proof social feature showcase",
        aesthetic_style: "Focused editorial product story with tactile visual hierarchy, decisive CTAs, and verified proof blocks",
        typography_pairing: "display: Bricolage Grotesque; body: Plus Jakarta Sans; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.985 0.006 85)",
            surface_muted: "oklch(0.948 0.010 85)",
            ink: "oklch(0.18 0.020 250)",
            ink_muted: "oklch(0.42 0.020 250)",
            accent: "oklch(0.44 0.16 240)",
            border: "oklch(0.86 0.014 85)",
        },
        wcag_contrast_floor: "4.5:1 body / 3:1 large",
        layout_pattern: "Single focal hero with live artifact preview, alternating proof/comparison bands, 3-tier pricing, clean footer",
        anti_patterns: "Avoid fake floating metric pills, centered hero + 3 identical icon cards, indigo-purple gradients, and forced motion",
    },
    DesignProfile {
        id: "universal-accessible",
        keywords: "universal accessible a11y wcag aaa inclusive high contrast keyboard screen reader focus readable",
        aesthetic_style: "WCAG AAA readability-first baseline with unmistakable focus rings, calm spacing, and zero sensory overload",
        typography_pairing: "display: Atkinson Hyperlegible; body: Atkinson Hyperlegible; mono: JetBrains Mono",
        oklch_tokens: OklchPalette {
            surface: "oklch(0.992 0.003 95)",
            surface_muted: "oklch(0.955 0.006 95)",
            ink: "oklch(0.16 0.010 250)",
            ink_muted: "oklch(0.38 0.015 250)",
            accent: "oklch(0.39 0.14 250)",
            border: "oklch(0.82 0.012 95)",
        },
        wcag_contrast_floor: "7.0:1 AAA body / 4.5:1 large",
        layout_pattern: "Skip-link first, landmark regions, single primary column with persistent 3px :focus-visible ring, reduced-motion default",
        anti_patterns: "Avoid outline:none without :focus-visible, placeholder-only inputs, icon-only controls without aria-label, and muted low-contrast ink",
    },
];

fn build_design_bm25() -> Bm25Index<&'static str> {
    let docs = DESIGN_PROFILES.iter().map(|p| Bm25Doc {
        key: p.id,
        fields: vec![
            Bm25Field {
                text: p.id,
                weight: 4,
            },
            Bm25Field {
                text: p.keywords,
                weight: 3,
            },
            Bm25Field {
                text: p.aesthetic_style,
                weight: 2,
            },
            Bm25Field {
                text: p.layout_pattern,
                weight: 2,
            },
        ],
    });
    Bm25Index::build(docs)
}

fn find_profile(id: &str) -> Option<&'static DesignProfile> {
    DESIGN_PROFILES.iter().find(|p| p.id == id)
}

pub(super) fn all_profile_ids() -> Vec<&'static str> {
    DESIGN_PROFILES.iter().map(|p| p.id).collect()
}

fn write_profile_entry(out: &mut String, rank: usize, p: &DesignProfile) {
    let pal = &p.oklch_tokens;
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "rank: {rank}");
    let _ = writeln!(out, "profile: {}", p.id);
    let _ = writeln!(out, "aesthetic_style: {}", p.aesthetic_style);
    let _ = writeln!(out, "typography: {}", p.typography_pairing);
    let _ = writeln!(out, "wcag_contrast_floor: {}", p.wcag_contrast_floor);
    let _ = writeln!(out, "layout_pattern: {}", p.layout_pattern);
    let _ = writeln!(
        out,
        "oklch_tokens: surface={}; surface_muted={}; ink={}; ink_muted={}; accent={}; border={}",
        pal.surface, pal.surface_muted, pal.ink, pal.ink_muted, pal.accent, pal.border,
    );
    let _ = writeln!(
        out,
        "dtcg_token_template: {{\"color\":{{\"$type\":\"color\",\"surface\":{{\"$value\":\"{}\"}},\"surface-muted\":{{\"$value\":\"{}\"}},\"ink\":{{\"$value\":\"{}\"}},\"ink-muted\":{{\"$value\":\"{}\"}},\"accent\":{{\"$value\":\"{}\"}},\"border\":{{\"$value\":\"{}\"}}}}}}",
        pal.surface, pal.surface_muted, pal.ink, pal.ink_muted, pal.accent, pal.border,
    );
    let _ = writeln!(out, "avoid: {}", p.anti_patterns);
}

/// Recommend deterministic UI/UX architecture profiles, typography pairings,
/// perceptual OKLCH palettes, and W3C DTCG token templates via Lattice `Bm25Index`.
/// Enforces `MAX_SCAN_BYTES` and never reflects raw query strings.
pub fn recommend_ui_ux(input: &str) -> Result<String, Error> {
    if input.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let index = build_design_bm25();
    let hits = index.search(&normalized, 3);

    let (match_mode, selected): (&str, Vec<&'static DesignProfile>) = if hits.is_empty() {
        (
            "fallback",
            FALLBACK_PROFILE_IDS
                .iter()
                .filter_map(|id| find_profile(id))
                .collect(),
        )
    } else {
        (
            "bm25",
            hits.iter().filter_map(|h| find_profile(h.key)).collect(),
        )
    };

    let mut out = String::new();
    let _ = writeln!(out, "skill: design.ui-ux.recommend");
    let _ = writeln!(out, "match_mode: {match_mode}");
    let _ = writeln!(out, "recommendations: {}", selected.len());
    for (idx, profile) in selected.iter().enumerate() {
        write_profile_entry(&mut out, idx + 1, profile);
    }
    Ok(out)
}
