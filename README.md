<p align="center">
  <img src="assets/branding/banner-dark.svg" alt="NFRD: Intelligence, engineered. Capability infrastructure for AI agents." width="100%">
</p>

# NFRD

**Intelligence, engineered.** NFRD (pronounced *inferred*) is local-first, security-first capability infrastructure for AI agents. Think Homebrew for agent context and toolkits, with graph-driven discovery and compiled AST auditing built in.

Instead of copying skill directories or stuffing every rule into prose prompts, NFRD compiles deterministic checks and structured capabilities into a single native Rust binary exposed over CLI or a bounded stdio MCP server.

**Apache-2.0 · Rust-native · Powered by Lattice**

[Quick start](#quick-start) · [Technical guide](docs/usage.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Roadmap](docs/roadmap.md)

## Discover. Resolve. Verify. Equip.

| | What NFRD provides |
| --- | --- |
| **Discover** | Search personas, policies, knowledge, and compiled skills; inspect workspace code graphs and monorepo `[[scopes]]` boundaries. |
| **Resolve** | Hydrate required context in deterministic dependency order with explicit byte budgets and session deduplication. |
| **Verify** | Run compiled Tree-sitter AST audits (`barberism.audit` for Rust, Dart/Flutter, Go, Python, and TypeScript/JS), prose audits (`writing.humanizer.analyze`), and non-executing security scans (`nfrd scan`). |
| **Learn** | Maintain split-trust workspace memory (`.nfrd/proposed.toml` to `.nfrd/memory.toml`) gated by scanner admission and Lattice AST staleness pruning. |
| **Equip** | Expose capabilities through a local CLI or a 9-tool read-only stdio MCP server (`< 4 KiB` combined input schemas; ~`5.5 KiB` full `tools/list` wire payload with descriptions), independent of any LLM vendor. |

## Architecture

<p align="center">
  <img src="assets/branding/architecture.svg" alt="NFRD capability infrastructure architecture: authored context and local packages pass through inspection, dependency resolution and verification, then reach the CLI and stdio MCP." width="100%">
</p>

NFRD separates authoring, package administration, and agent-facing discovery. `nfrd-core` shares graph and Tree-sitter extraction infrastructure with [Lattice](https://github.com/Milestones-Media-Group-LLC/lattice). The CLI and MCP server are thin projections over that core, and administrative commands (`init`, `memory`, `pkg`, `install`, `workspace index`) remain CLI-only.

## Quick start

### Install

Download a prebuilt archive from [GitHub Releases](https://github.com/Milestones-Media-Group-LLC/NFRD/releases), or install from source with Rust stable:

```sh
cargo install --git https://github.com/Milestones-Media-Group-LLC/NFRD --locked nfrd
```

Or clone and build locally:

```sh
git clone https://github.com/Milestones-Media-Group-LLC/NFRD.git
cd NFRD
cargo build --locked --release -p nfrd
```

### Initialize a repository and discover monorepo scopes

```sh
# Create .nfrd/config.toml, .nfrd.ignore, and memory stores, auto-discovering [[scopes]]
nfrd init --discover

# Preview or update discovered package scopes at any time
nfrd workspace scopes .

# Index a bounded scope and audit cross-scope import boundaries
nfrd --workspace . workspace index --scope <scope-id>
nfrd --workspace . workspace audit
```

### Run compiled AST and prose audits

```sh
# Deterministic AST simplicity audit (Rust, Dart/Flutter, Go, Python, TypeScript/JS)
nfrd --enable barberism run barberism.audit --stdin < src/lib.rs

# Barbaric Mode: blunt, zero-fluff, non-vulgar directives (or prepend `tone:barbaric` over MCP)
nfrd --enable barberism run barberism.audit --tone barbaric --lang rust --stdin < src/lib.rs

# Deterministic prose audit
nfrd --enable writing run writing.humanizer.analyze --stdin < docs/adr.md

# Non-executing security scan (text, MCP tool schemas, or manifests; supports SARIF)
nfrd scan < SKILL.md
nfrd scan --target mcp-tools --format sarif < tools.json
nfrd audit

# Verify local toolchain (runtime, cellar, git, Playwright/Chromium), then run rendered UX audit
nfrd doctor
nfrd ux-collect --url https://milestones.media --scope viewport --preset editorial-craft --fail-on high --require-complete
```

See [How to dogfood your own site](docs/usage.md#how-to-dogfood-your-own-site) for `--preset strict-wcag`, CI workflow setup, and coverage flags.

A clean scan is not a safety certificate. A valid signature attributes an artifact to its signer; it does not establish that the artifact is safe.

### Connect your agent (stdio MCP)

```json
{
  "mcpServers": {
    "nfrd": {
      "command": "nfrd",
      "args": [
        "--workspace", "/absolute/path/to/repo",
        "--enable", "engineering",
        "--enable", "barberism",
        "serve", "--stdio"
      ]
    }
  }
}
```

Workspace configuration is strictly opt-in via `--workspace` or `--config`. NFRD never auto-loads files from the ambient working directory.

## What's available today

The current release covers four core subsystems:

- Workspace and monorepo harness: `.nfrd/` layout, additive `.nfrd.ignore` with non-overridable sensitive-file protection, declarative `[[scopes]]` boundaries, `nfrd init --discover`, oversized-graph scope suggestions, and `workspace audit`.
- Compiled capabilities: `barberism.audit` and `barberism.diff_audit` (Rust, Dart/Flutter, Go, Python, TypeScript/JS), `writing.humanizer.analyze`, `design.*` grammar, rendered `design.ux-matrix` audits (`7` presets including external-only `golden-30`, independent hard/soft failure channels, decoder-verified hybrid pixel provenance, symmetric manifold-locked baselines with migration hints, transparent multi-archetype `goldens/` corpus strictly separated into `reference`, `heldout`, and `controlled` splits, `nfrd ux-golden record|verify|eval-accuracy|list` separating baseline reproducibility from defect-detection accuracy, `[ux]` org governance defaults in explicit `nfrd.toml`, and cryptographically verified complete-evidence `nfrd ux-calibrate --goldens-dir --tag` projection), pure-Rust `nfrd ux-visual` (zero-dependency `design-vision`, enabled by default in `nfrd`), and `engineering` policies.
- Persistent learning memory: split-trust `proposed.toml` to `memory.toml` promotion with closed Draft 2020-12 JSON Schema validation, scanner screening, and Lattice-backed staleness checks.
- Declarative package cellar: local `.nfrd.tar` bundles, `Nfrd.lock`, SemVer dependency solver, rollback history, offline Ed25519 M-of-N signed indexes, and anti-rollback registry pins.

Packages are zero-privilege declarative personas, policies, and knowledge (`permissions = []`). Remote HTTP registry fetching and untrusted binary/WASM execution are not supported.

For full CLI commands, `nfrd ux-golden` and `[ux]` org defaults, the copy-paste UX CI drift gate, `golden-30` linear-algebra curve docs, package authoring, signed indexes, JSON schemas, and MCP contracts, see the [complete technical usage guide](docs/usage.md), [`goldens/README.md`](goldens/README.md), and [`design.ux-matrix` ADR](docs/adr-ux-matrix.md).

## Verified Language-Identification & AST Benchmarks

Measured on `--release` (`ec89cd7`) using the 15-language Rosetta L1–L3 corpus:

| Check | Result | Latency |
| --- | --- | --- |
| **Named files (`barberism.audit --file`)** | **15/15** (`builtin_ast` + `generic_fallback`) | **3.0 ms** p50 (`7.3 ms` p95) |
| **Extensionless stdin (`barberism.audit --stdin`)** | **15/15** via layered `.textproto` signal fusion | **3.2 ms** p50 (`7.3 ms` p95) |
| **L3 `java_ternary_noext` tie-breaker** | **PASS** | included in 92.0 ms suite total |

All per-language `.textproto` fingerprints are embedded even when building with zero `tree-sitter` grammars (`default-features = false, features = ["docs-md"]`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for clean-room attributions and grammar crate notices.

---

NFRD: Discover. Resolve. Verify. Equip.  
A Milestones Media Group project.
