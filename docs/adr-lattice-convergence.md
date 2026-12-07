# ADR: Converge AgentKit graph and code intelligence onto Lattice

Status: Accepted by maintainer (2026-12-05). Supersedes the "independent kernel" decision in [`docs/graph-architecture.md`](graph-architecture.md).

- **Lattice PRs:**
  - <https://github.com/Milestones-Media-Group-LLC/lattice/pull/13> (`LAT-008`)
  - <https://github.com/Milestones-Media-Group-LLC/lattice/pull/18> (`LAT-010`, added `lang-html`, `lang-css`, and `Bm25Index<K>`)
- **Pinned Lattice revision:** `5aa00f490cc86ad97e7746cc7d9e6de3560cadb9`

## Context

AgentKit and Lattice both sit in the MMG monorepo. Both implement Tree-sitter extraction, typed graphs and neighbor/impact/path queries. Lattice is further along: 10 grammars (including HTML and CSS via `LAT-010`), resolvers, SCIP, BM25 indexing, incremental watch, and repo-scale graphs. That covers most of what AgentKit's roadmap calls G2 and G4. Maintaining both duplicates work and lets the two drift apart.

## Decision

**Lattice owns graphs and code intelligence. AgentKit owns trust.**

| Concern | Owner |
| --- | --- |
| Generic bounded typed graph kernel `Graph<K,R>` plus strategies (`DependencyOrder`, `ShortestPath`, `ImpactSet`, `Neighbors`, `InducedView`) | `lattice-graph::kernel` |
| Tree-sitter grammars, bounded parse and bounded iterative AST walk | `lattice-extract::ast` |
| Per-file symbol/import/call extraction, Markdown structure, resolution | `lattice-extract`, `lattice-graph` |
| Workspace admission: authorized root, no symlink following, sensitive-file exclusion, file and byte caps | AgentKit |
| Effect rules (env/exec/net/fs), scanner, verdicts, admission policy | AgentKit `security` |
| Trust-scoped projections, redaction, budgets, CLI/MCP exposure | AgentKit |

AgentKit's capability/catalog graph keeps its own node/edge types. It only consumes the kernel's algorithms.

## Lattice changes (`LAT-008` / PR #13 & `LAT-010` / PR #18, pinned at `5aa00f490cc86ad97e7746cc7d9e6de3560cadb9`)

1. Added `lattice-graph::kernel` with no dependencies. It is ported from AgentKit with the same semantics: typed `GraphError`, deterministic ordering, hard limits, and no scope widening. Limits are configurable via `Limits`; `Graph::new` keeps AgentKit's defaults of 4096 nodes and 32768 edges.
2. Added `lattice-extract::ast` behind the `ast-core` feature. It provides a `Lang` enum gated by language features, a size-checked `parse`/`parse_with_limit`, and an iterative `walk`/`walk_tree` bounded by depth and nodes visited (`MAX_AST_DEPTH = 256`, `MAX_AST_VISITED = 32768`). Hitting a limit returns a typed `AstError`, never a partial success. It re-exports `tree_sitter` so consumers use one version. `TsExtractCtx` also enforces `MAX_AST_DEPTH`, and `MarkdownExtractor` builds CommonMark ATX `h1..h6` hierarchy with backtick/tilde fences.
3. PR #18 (`LAT-010`) added `lang-html` (`tree-sitter-html 0.23.2`), `lang-css` (`tree-sitter-css 0.25.0`), `HtmlExtractor`, `CssExtractor`, web-asset cross-file linking in `LangAwareResolver`, and generic pure-Rust `Bm25Index<K>` in `lattice-graph`.
4. Gated `SubprocessExtractor` behind a new default-on `plugin-subprocess` feature (off for library consumers; `git` is already behind `corpus-git`).
5. Bumped the Lattice workspace to `tree-sitter` 0.27 (`default-features = false, features = ["std"]`), matching AgentKit.
6. Added `#![forbid(unsafe_code)]` to `lattice-core`, `lattice-graph` and `lattice-extract`.
7. Ported AgentKit's benign and adversarial kernel and AST fixtures as Lattice tests (`crates/lattice-graph/tests/kernel.rs`, `crates/lattice-extract/tests/ast.rs`, `crates/lattice-extract/tests/process_isolation.rs`).

## AgentKit changes

1. Depend on `lattice-core`, `lattice-graph` and `lattice-extract` through pinned Cargo git dependencies at `rev = "5aa00f490cc86ad97e7746cc7d9e6de3560cadb9"`, with `lattice-extract` using `default-features = false, features = ["docs-md"]` (and `lang-rust`, `lang-python`, `lang-js-ts`, `lang-html`, `lang-css` enabled only under feature `ast`). Neither `corpus-git` nor `plugin-subprocess` is enabled, so the build compiles zero process-spawning Lattice modules.
2. `agentkit_core::graph` becomes thin re-exports of `lattice_graph::kernel`, so existing callers keep working. Deleted the local kernel and `graph/strategy.rs`.
3. `graph::extract`: Markdown and AST symbol facts come from Lattice extractors (`MarkdownExtractor` and `RustExtractor`/`PythonExtractor`/`TypeScriptExtractor`/`TsxExtractor`/`JavaScriptExtractor`), gated by `ast::parse_with_limit` and `ast::walk_tree`. Effect detection and modeled flow stay in AgentKit, built on `lattice_extract::ast`. `SkillText` is unchanged.
4. `graph::workspace` and the `workspace` CLI: AgentKit's own admission step lists the allowed files and passes them to Lattice's per-file extractors and `GraphPipeline` (`LangAwareResolver` + `HeuristicResolver`), and runs `lattice-graph` analysis passes (`ImportCyclesPass`, `GodNodesPass`, `BoundaryAuditPass`) for `workspace audit` and `workspace diff`. The snapshot uses `schema_version = 2` with `sym:`/`file:` canonical IDs and per-edge `EdgeConfidence` (`extracted`, `inferred`, `ambiguous`) covered by `snapshot_sha256` (so confidence laundering fails `verify_integrity()`). `to_extracted_graph()` isolates `Extracted`-only edges, and query outputs mark `Inferred`/`Ambiguous` edges as non-authoritative.
5. Dropped the direct `tree-sitter*` dependencies from `agentkit-core`. All existing security, CLI and MCP contract tests remain green.

## Consequences and open items

- **Private repos:** both `AgentKit` and `lattice` are private. `.cargo/config.toml` sets `[net] git-fetch-with-cli = true`, and `.github/workflows/ci.yml` requires the `LATTICE_READ_TOKEN` repository secret (read-only `Contents` access to `Milestones-Media-Group-LLC/lattice`).
- **Version bumps:** the pinned `rev` in `Cargo.toml` and `Cargo.lock` is bumped deliberately when Lattice changes. Lattice API changes to `kernel` or `ast` must keep AgentKit's fixtures green.
- **Follow-up:** Lattice board item `LAT-009` tracks delegating Lattice's own `query.rs` impact/shortest-path traversals onto `lattice_graph::kernel`.
- **AgentKit's dependency tree grows:** `agentkit-core` now depends on `lattice-core`, `lattice-extract`, and `lattice-graph` (pulling in `anyhow`, `rayon`, `ignore`, `petgraph`, `serde`, `serde_json`, `sha2`, `hex`), accepted by the maintainer in exchange for eliminating duplicate graph/AST code across the monorepo.
