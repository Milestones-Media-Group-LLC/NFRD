//! Compiled pure-Rust AI-prose slop and sentence-rhythm detector.
//! Outputs only rule IDs, severities, categories, line numbers, numeric metrics,
//! and static editing guidance — never raw input text.

use super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Severity {
    Review,
    High,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Review => "Review",
            Self::High => "High",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RuleFinding {
    rule: &'static str,
    severity: Severity,
    category: &'static str,
    line: usize,
    count: usize,
    guidance: &'static str,
}

struct PhraseRule {
    rule: &'static str,
    severity: Severity,
    category: &'static str,
    phrases: &'static [&'static str],
    guidance: &'static str,
}

const PHRASE_RULES: &[PhraseRule] = &[
    PhraseRule {
        rule: "HUM-001",
        severity: Severity::Review,
        category: "significance_inflation",
        phrases: &[
            "stands as a testament",
            "testament to",
            "pivotal moment",
            "underscores its importance",
            "marking a shift",
            "indelible mark",
            "rich tapestry",
            "vital role",
            "key turning point",
            "broader landscape",
            "evolving landscape",
            "shaping the future",
        ],
        guidance: "Replace inflated framing with concrete cause, metric, or dated fact.",
    },
    PhraseRule {
        rule: "HUM-002",
        severity: Severity::Review,
        category: "promotional_puffery",
        phrases: &[
            "boasts a",
            "nestled in",
            "vibrant",
            "groundbreaking",
            "renowned",
            "breathtaking",
            "stunning",
            "must-visit",
            "seamless",
            "game-changer",
            "game-changing",
            "cutting-edge",
            "state-of-the-art",
            "best-in-class",
        ],
        guidance: "Swap subjective hype adjectives for observable behavior or plain nouns.",
    },
];

const AI_VOCAB_WORDS: &[&str] = &[
    "delve",
    "delves",
    "delving",
    "tapestry",
    "interplay",
    "intricate",
    "intricacies",
    "garner",
    "garnered",
    "foster",
    "fosters",
    "fostering",
    "underscore",
    "underscores",
    "underscoring",
    "showcase",
    "showcases",
    "showcasing",
    "leverage",
    "leverages",
    "leveraging",
    "utilize",
    "utilizes",
    "utilizing",
    "multifaceted",
    "holistic",
    "synergy",
    "embark",
    "realm",
    "beacon",
    "paramount",
    "myriad",
    "plethora",
];

const PARTICIPLE_TAIL_PHRASES: &[&str] = &[
    ", highlighting",
    ", underscoring",
    ", emphasizing",
    ", reflecting",
    ", symbolizing",
    ", fostering",
    ", showcasing",
    ", ensuring",
    ", cultivating",
    ", paving the way",
];

const FILLER_PHRASES: &[&str] = &[
    "in order to",
    "due to the fact that",
    "at this point in time",
    "it is important to note",
    "it is worth noting",
    "needless to say",
    "could potentially",
];

const COPULA_AVOIDANCE_PHRASES: &[&str] = &[
    "serves as a",
    "serves as an",
    "stands as a",
    "marks a",
    "represents a",
];

const VAGUE_ATTRIBUTION_PHRASES: &[&str] = &[
    "industry reports",
    "observers have cited",
    "experts argue",
    "critics note",
    "many experts",
    "some critics",
    "widely regarded",
];

const CHATBOT_ARTIFACT_PHRASES: &[&str] = &[
    "great question",
    "certainly!",
    "i hope this helps",
    "let me know if you",
    "feel free to ask",
    "happy to help",
    "as an ai",
    "in summary,",
    "in conclusion,",
];

const GENERIC_CONCLUSION_PHRASES: &[&str] = &[
    "the future looks bright",
    "exciting times lie ahead",
    "poised for",
    "well-positioned to",
    "in the years to come",
    "moving forward",
];

const DECORATIVE_EMOJIS: &[char] = &['🚀', '✨', '💡', '🔥', '🎯', '📌', '✅', '⚡', '🌟'];

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Count non-overlapping case-insensitive matches of `pattern` in `line_lower`,
/// requiring word boundaries at alphanumeric edges of the pattern.
fn count_bounded_phrase(line_lower: &str, pattern: &str) -> usize {
    let bytes = line_lower.as_bytes();
    let pat = pattern.as_bytes();
    if pat.is_empty() || bytes.len() < pat.len() {
        return 0;
    }
    let check_left = pat.first().copied().is_some_and(is_word_byte);
    let check_right = pat.last().copied().is_some_and(is_word_byte);
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos + pat.len() <= bytes.len() {
        let Some(rel) = line_lower[pos..].find(pattern) else {
            break;
        };
        let start = pos + rel;
        let end = start + pat.len();
        let left_ok = !check_left || start == 0 || !is_word_byte(bytes[start - 1]);
        let right_ok = !check_right || end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ok && right_ok {
            count += 1;
            pos = end;
        } else {
            pos = start + 1;
        }
    }
    count
}

fn scan_phrase_list(lines_lower: &[String], patterns: &[&str]) -> Option<(usize, usize)> {
    let mut first_line = None;
    let mut total = 0usize;
    for (idx, line) in lines_lower.iter().enumerate() {
        let mut line_hits = 0usize;
        for &pat in patterns {
            line_hits += count_bounded_phrase(line, pat);
        }
        if line_hits > 0 {
            first_line.get_or_insert(idx + 1);
            total += line_hits;
        }
    }
    first_line.map(|line| (line, total))
}

fn scan_exact_words(lines_lower: &[String], words: &[&str]) -> Option<(usize, usize)> {
    let mut first_line = None;
    let mut total = 0usize;
    for (idx, line) in lines_lower.iter().enumerate() {
        let mut line_hits = 0usize;
        for tok in line
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
            .filter(|s| !s.is_empty())
        {
            if words.contains(&tok) {
                line_hits += 1;
            }
        }
        if line_hits > 0 {
            first_line.get_or_insert(idx + 1);
            total += line_hits;
        }
    }
    first_line.map(|line| (line, total))
}

fn count_rule_of_three_on_line(line: &str) -> usize {
    let mut count = 0usize;
    let mut search_start = 0usize;
    while let Some(rel) = line[search_start..].find(", and ") {
        let and_pos = search_start + rel;
        let prefix = &line[search_start..and_pos];
        if let Some(prev_comma) = prefix.rfind(", ") {
            let mid = &prefix[prev_comma + 2..];
            let mid_words = mid.split_whitespace().count();
            if (1..=6).contains(&mid_words)
                && !mid.contains(['.', ';', ':', '!', '?'])
                && line[and_pos + 6..]
                    .split_whitespace()
                    .next()
                    .is_some_and(|w| !w.is_empty())
            {
                count += 1;
            }
        }
        search_start = and_pos + 6;
    }
    count
}

fn sentence_word_counts(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut buf_words = 0usize;
    let mut in_block = false;
    let mut in_code = false;
    for raw_line in text.split('\n') {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code = !in_code;
            if buf_words >= 3 {
                out.push(buf_words);
            }
            buf_words = 0;
            in_block = false;
            continue;
        }
        if in_code {
            continue;
        }
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
        {
            if buf_words >= 3 {
                out.push(buf_words);
            }
            buf_words = 0;
            in_block = false;
            continue;
        }
        in_block = true;
        for token in trimmed.split_whitespace() {
            buf_words += 1;
            let cleaned = token.trim_end_matches(['"', '\'', ')', ']', '”', '’']);
            if cleaned.ends_with(['.', '!', '?']) && cleaned.len() > 1 {
                if buf_words >= 3 {
                    out.push(buf_words);
                }
                buf_words = 0;
                in_block = false;
            }
        }
    }
    if in_block && buf_words >= 3 {
        out.push(buf_words);
    }
    out
}

/// Analyze prose for AI-writing patterns and uniform sentence rhythm.
/// Enforces `MAX_SCAN_BYTES` and never reflects raw input text.
pub fn analyze(input: &str) -> Result<String, Error> {
    if input.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let words = normalized.split_whitespace().count();
    let lines: Vec<&str> = normalized.split('\n').collect();
    let lines_lower: Vec<String> = lines.iter().map(|l| l.to_lowercase()).collect();

    let mut findings = Vec::new();

    for rule in PHRASE_RULES {
        if let Some((line, count)) = scan_phrase_list(&lines_lower, rule.phrases) {
            findings.push(RuleFinding {
                rule: rule.rule,
                severity: rule.severity,
                category: rule.category,
                line,
                count,
                guidance: rule.guidance,
            });
        }
    }

    if let Some((line, count)) = scan_exact_words(&lines_lower, AI_VOCAB_WORDS) {
        let severity = if count >= 4 {
            Severity::High
        } else {
            Severity::Review
        };
        findings.push(RuleFinding {
            rule: "HUM-003",
            severity,
            category: "ai_vocabulary_overuse",
            line,
            count,
            guidance: "Replace ornate LLM stock verbs/nouns with direct everyday words.",
        });
    }

    if let Some((line, count)) = scan_phrase_list(&lines_lower, PARTICIPLE_TAIL_PHRASES) {
        findings.push(RuleFinding {
            rule: "HUM-004",
            severity: Severity::Review,
            category: "superficial_participle_tail",
            line,
            count,
            guidance: "Cut trailing -ing significance clauses or state the concrete result directly.",
        });
    }

    // HUM-005: negative parallelism
    {
        let mut first_line = None;
        let mut total = 0usize;
        for (idx, line) in lines_lower.iter().enumerate() {
            let mut hits = count_bounded_phrase(line, "more than just")
                + count_bounded_phrase(line, "it's not about")
                + count_bounded_phrase(line, "it is not about");
            let has_not_pair = (count_bounded_phrase(line, "not just") > 0
                || count_bounded_phrase(line, "not only") > 0)
                && (count_bounded_phrase(line, "but") > 0
                    || count_bounded_phrase(line, "but also") > 0);
            if has_not_pair {
                hits += 1;
            }
            if hits > 0 {
                first_line.get_or_insert(idx + 1);
                total += hits;
            }
        }
        if let Some(line) = first_line {
            findings.push(RuleFinding {
                rule: "HUM-005",
                severity: Severity::Review,
                category: "negative_parallelism",
                line,
                count: total,
                guidance: "State what the subject is directly without contrastive not-just scaffolding.",
            });
        }
    }

    if let Some((line, count)) = scan_phrase_list(&lines_lower, FILLER_PHRASES) {
        findings.push(RuleFinding {
            rule: "HUM-006",
            severity: Severity::Review,
            category: "filler_and_hedging",
            line,
            count,
            guidance: "Delete throat-clearing lead-ins and verbose prepositional filler.",
        });
    }

    if let Some((line, count)) = scan_phrase_list(&lines_lower, COPULA_AVOIDANCE_PHRASES) {
        findings.push(RuleFinding {
            rule: "HUM-007",
            severity: Severity::Review,
            category: "copula_avoidance",
            line,
            count,
            guidance: "Prefer plain is/are/has instead of serves-as or stands-as phrasing.",
        });
    }

    if let Some((line, count)) = scan_phrase_list(&lines_lower, VAGUE_ATTRIBUTION_PHRASES) {
        findings.push(RuleFinding {
            rule: "HUM-008",
            severity: Severity::Review,
            category: "vague_attribution",
            line,
            count,
            guidance: "Name the specific source, measurement, or study instead of vague experts.",
        });
    }

    if let Some((line, count)) = scan_phrase_list(&lines_lower, CHATBOT_ARTIFACT_PHRASES) {
        findings.push(RuleFinding {
            rule: "HUM-009",
            severity: Severity::High,
            category: "chatbot_artifact",
            line,
            count,
            guidance: "Strip conversational assistant filler, sycophancy, and template closers.",
        });
    }

    if let Some((line, count)) = scan_phrase_list(&lines_lower, GENERIC_CONCLUSION_PHRASES) {
        findings.push(RuleFinding {
            rule: "HUM-010",
            severity: Severity::Review,
            category: "generic_positive_conclusion",
            line,
            count,
            guidance: "End on concrete facts, open risks, or next steps rather than vague optimism.",
        });
    }

    // HUM-011: em dash overuse
    let mut em_dashes = 0usize;
    let mut em_first_line = None;
    let mut em_single_line_spike = false;
    for (idx, line) in lines.iter().enumerate() {
        let on_line = line.matches('—').count() + line.matches(" -- ").count();
        if on_line > 0 {
            em_first_line.get_or_insert(idx + 1);
            em_dashes += on_line;
            if on_line >= 2 {
                em_single_line_spike = true;
            }
        }
    }
    let em_overused =
        em_single_line_spike || (em_dashes >= 3 && (words < 200 || em_dashes * 1000 > words * 8));
    if em_overused && let Some(line) = em_first_line {
        findings.push(RuleFinding {
            rule: "HUM-011",
            severity: Severity::Review,
            category: "em_dash_overuse",
            line,
            count: em_dashes,
            guidance: "Replace repeated em dashes with periods, parentheses, or tighter clauses.",
        });
    }

    // HUM-012: bold-lead markdown bullet template
    {
        let mut first_line = None;
        let mut count = 0usize;
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if (t.starts_with("- **") || t.starts_with("* **"))
                && (t.contains("**:")
                    || t.contains(":**")
                    || t.contains("** —")
                    || t.contains("** -"))
            {
                first_line.get_or_insert(idx + 1);
                count += 1;
            }
        }
        if count >= 3
            && let Some(line) = first_line
        {
            findings.push(RuleFinding {
                rule: "HUM-012",
                severity: Severity::Review,
                category: "bold_lead_bullet_pattern",
                line,
                count,
                guidance: "Convert formulaic bold-prefix bullets into prose or plain list items.",
            });
        }
    }

    // HUM-013: decorative emoji callouts
    {
        let mut first_line = None;
        let mut count = 0usize;
        for (idx, line) in lines.iter().enumerate() {
            let hits = line
                .chars()
                .filter(|c| DECORATIVE_EMOJIS.contains(c))
                .count();
            if hits > 0 {
                first_line.get_or_insert(idx + 1);
                count += hits;
            }
        }
        if count >= 2
            && let Some(line) = first_line
        {
            findings.push(RuleFinding {
                rule: "HUM-013",
                severity: Severity::Review,
                category: "emoji_decoration_overuse",
                line,
                count,
                guidance: "Remove decorative bullet/heading emojis from technical or editorial copy.",
            });
        }
    }

    // HUM-014: rule-of-three cadence
    {
        let mut first_line = None;
        let mut count = 0usize;
        for (idx, line) in lines_lower.iter().enumerate() {
            let hits = count_rule_of_three_on_line(line);
            if hits > 0 {
                first_line.get_or_insert(idx + 1);
                count += hits;
            }
        }
        if count >= 3
            && let Some(line) = first_line
        {
            findings.push(RuleFinding {
                rule: "HUM-014",
                severity: Severity::Review,
                category: "rule_of_three_cadence",
                line,
                count,
                guidance: "Break repetitive three-item list cadence where items add no distinct info.",
            });
        }
    }

    // HUM-015: uniform sentence rhythm (low burstiness)
    let sent_lengths = sentence_word_counts(&normalized);
    let sentences = sent_lengths.len();
    let (avg_sentence_words, sentence_len_stddev) = if sentences == 0 {
        (0.0_f64, 0.0_f64)
    } else {
        let sum: usize = sent_lengths.iter().sum();
        let mean = sum as f64 / sentences as f64;
        let var = sent_lengths
            .iter()
            .map(|&l| {
                let d = l as f64 - mean;
                d * d
            })
            .sum::<f64>()
            / sentences as f64;
        (mean, var.sqrt())
    };
    if sentences >= 6 && sentence_len_stddev < 3.5 {
        findings.push(RuleFinding {
            rule: "HUM-015",
            severity: Severity::Review,
            category: "uniform_sentence_rhythm",
            line: 1,
            count: sentences,
            guidance: "Vary sentence length intentionally; mix crisp short sentences with longer ones.",
        });
    }

    // HUM-016: hidden formatting chars or mixed curly/straight quotes
    {
        let mut hidden_line = None;
        let mut hidden_count = 0usize;
        let mut has_curly_double = false;
        let mut has_straight_double = false;
        let mut has_curly_single = false;
        let mut has_straight_single = false;
        let mut first_curly_line = None;

        for (idx, line) in lines.iter().enumerate() {
            for ch in line.chars() {
                if matches!(
                    ch,
                    '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}'
                ) {
                    hidden_line.get_or_insert(idx + 1);
                    hidden_count += 1;
                } else if matches!(ch, '“' | '”') {
                    has_curly_double = true;
                    first_curly_line.get_or_insert(idx + 1);
                } else if ch == '"' {
                    has_straight_double = true;
                } else if matches!(ch, '‘' | '’') {
                    has_curly_single = true;
                    first_curly_line.get_or_insert(idx + 1);
                } else if ch == '\'' {
                    has_straight_single = true;
                }
            }
        }
        let mixed_quotes =
            (has_curly_double && has_straight_double) || (has_curly_single && has_straight_single);
        if hidden_count > 0 || mixed_quotes {
            let line = hidden_line.or(first_curly_line).unwrap_or(1);
            let count = hidden_count.max(usize::from(mixed_quotes));
            findings.push(RuleFinding {
                rule: "HUM-016",
                severity: Severity::Review,
                category: "smart_punctuation_or_hidden_chars",
                line,
                count,
                guidance: "Strip zero-width characters and unify straight vs curly quotation marks.",
            });
        }
    }

    findings.sort_by(|a, b| a.rule.cmp(b.rule).then_with(|| a.line.cmp(&b.line)));

    let mut raw_score = 0usize;
    for f in &findings {
        let base = match f.severity {
            Severity::High => 20usize + f.count.saturating_sub(1).min(10) * 5,
            Severity::Review => 8usize + f.count.saturating_sub(1).min(6) * 3,
        };
        raw_score = raw_score.saturating_add(base);
    }
    let slop_score = raw_score.min(100);
    let verdict = if findings.is_empty() {
        "Clean"
    } else if slop_score >= 30 || findings.iter().any(|f| f.severity == Severity::High) {
        "Slop"
    } else {
        "Review"
    };

    let mut out = String::new();
    let _ = writeln!(out, "skill: writing.humanizer.analyze");
    let _ = writeln!(out, "verdict: {verdict}");
    let _ = writeln!(out, "slop_score: {slop_score}");
    let _ = writeln!(out, "words: {words}");
    let _ = writeln!(out, "sentences: {sentences}");
    let _ = writeln!(out, "avg_sentence_words: {avg_sentence_words:.1}");
    let _ = writeln!(out, "sentence_len_stddev: {sentence_len_stddev:.1}");
    let _ = writeln!(out, "em_dashes: {em_dashes}");
    let _ = writeln!(out, "findings: {}", findings.len());
    let _ = writeln!(out, "rule\tseverity\tcategory\tline\tcount\tguidance");
    for f in findings {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            f.rule,
            f.severity.as_str(),
            f.category,
            f.line,
            f.count,
            f.guidance
        );
    }
    Ok(out)
}
