# Development sequence

## F0 — Framework seed (this change)
- Core capability contracts, typed links, compiled/runtime feature separation.
- Deterministic discovery, mandatory graph closure, section hydration, byte-budget failure.
- CLI/MCP parity for prime/search/get/resolve/run/scan/status.
- Original sample personas, policy and pure native skill.
- Cross-platform CI and contract tests; run before accepting F0.

## F0-S — Mandatory security foundation (seed in this change)
- Shared deterministic scanner, non-executing text inspection and fail-closed built-in catalog admission.
- Rule-specific adversarial fixtures, strict MCP models, scanner parity, stdio inventory/contract test and read-only pinned CI.
- Threat model and staged package admission design: see security-architecture.md. No third-party packages until provenance, isolation, scanner coverage and release gates are implemented and tested.

## F0-G — Graph-first infrastructure (seed)
- Shared graph kernel, catalog graph resolution and compact links CLI/MCP query.
- Modeled security data-flow path analysis, graph adversarial/unit tests and MCP schema checks.
- See graph-architecture.md for G1–G4: secure AST extraction, evidence-backed workspace graph, incremental snapshots, security effect analysis and benchmarks. G1/G2 should precede large-scale upstream ports; G3 is required before untrusted executable packages.

## F1 — Verify and harden (core gates implemented)
- Compiled, formatted (`rustfmt`), linted (`clippy -D warnings`), `Cargo.lock` committed, and `--locked` enforced in CI.
- End-to-end stdio MCP smoke suite (`tests/mcp_smoke.py`) verifies `initialize`, `tools/list` exact 9-tool inventory, `prime`, `resolve`, `search` byte caps, `links` reverse-impact, `256 KiB` oversized frame rejection, multi-target `scan` (`sarif`), AST `extract`, and `--store` package serving.
- Feature isolation, alias collisions, Unicode/JSON-escape unescaping, `--no-default-features`, exact budgets and malformed catalogs/manifests/snapshots tested.
- Remaining F1+ hardening: property/fuzz suites, external `cargo-audit`/`cargo-deny` CI jobs, and multi-model adherence benchmarks.

## F2 — Package framework (local cellar, rollback, SemVer deps, signed static indexes & schemas implemented; remote/executable gated)
- `PackageManifest` (`Nfrd.toml`) and SHA-256 `Lockfile` (`Nfrd.lock`) implemented with `<package.id>.*` namespace isolation, zero-privilege enforcement (`permissions = []`), strict bounded SemVer (`MAJOR.MINOR.PATCH`, `^`/`~`/comparators) `[dependencies]`, and mandatory scanner + dependency-graph closure (`validate_package_set`) at install, uninstall, rollback, doctor, and load time.
- CLI-only `install`, `uninstall`, `rollback` (`--list` / `--revision` / `--package`), `list`, and `doctor` implemented with non-symlink unique atomic storage, SHA-256-chained `history/history.toml`, content-addressed `history/blobs/<sha256>.toml` manifest retention, legacy backfill on mutation, and startup re-verification; administrative commands excluded from MCP.
- Offline `pub`-inspired CI/CD package & registry tooling implemented (`pkg init`, `pkg check`, `pkg score`, `pkg keygen`, `pkg stamp`, `pkg verify`, `pkg index init-trust-root|build|cosign|verify`, `pkg outdated`, `pkg schema`, `pkg workflow`): builds byte-for-byte deterministic POSIX `ustar` `.nfrd.tar` bundles (`Nfrd.toml` + `scan-report.json`), signs Ed25519 `.stamp.toml` attestations and M-of-N `TrustRoot`-verified `StaticIndex` files with revoked-key rejection, `--min-seq` rollback protection, and ruleset pinning, reports compatible updates/blockers via `pkg outdated`, and publishes closed Draft 2020-12 JSON Schemas (`pkg schema`).

## F2.5 — Solver, local registry UX & workspace session manifests (implemented; remote/executable gated)
- Pure bounded backtracking SemVer dependency solver (`solve_install`, `solve_upgrade`, capped at 4096 steps / 32 requests / 256 packages) and transactional single-revision batch applicator (`apply_resolution_plan`) implemented with `--dry-run`, `--package-trust-root`, diamond backtracking, `DigestConflict`/`AheadOfIndex`/cycle guards, and full index-to-bundle digest/ruleset/dependency parity verification.
- Local pinned registry state (`registries.toml`, `pkg registry add|list|remove`) implemented with SHA-256 `trust_root_sha256` verification, monotonic `last_verified_seq` anti-rollback tracking (never reverted by cellar `rollback` and re-verified by `doctor`), lexical non-symlink local path validation, `install --from-index|--registry`, `upgrade`, and `pkg outdated --registry`.
- Explicit opt-in `--config <workspace.toml>` session manifests (`WorkspaceConfig` v1: `store`, `enable`, `packages`, `default_registry`; never auto-loaded from CWD) implemented with `--config ... install` bootstrap and fail-closed constraint verification across CLI runtime commands, `doctor`, and MCP `serve --stdio` (exact 9 read-only MCP tools preserved), plus closed Draft 2020-12 `registries` and `workspace-config` JSON Schemas (`pkg schema all` covers all 8 formats).
- Remaining F2+ gates before remote registries or executable packages: remote authenticated HTTP/OCI registry transport and verified OS/WASM sandbox isolation.

## F3-1 — First compiled agentic skills (implemented)
- Pinned Lattice `LAT-010` (`5aa00f490cc86ad97e7746cc7d9e6de3560cadb9`) with `lang-html` and `lang-css` enabled under `ast` (keeping `corpus-git` and `plugin-subprocess` disabled).
- Added opt-in **Humanizer** (`writing` feature: `writing.humanizer` editorial policy + `writing.humanizer.analyze` pure-Rust `HUM-001`..`HUM-016` prose slop & burstiness detector, zero input reflection).
- Added opt-in **Barberism** (`barberism` feature, inspired by Ponytail: `barberism.policy`, `barberism.architect`, `barberism.audit` Lattice Tree-sitter AST `BRB-001`..`BRB-010` bloat auditor, `barberism.diff-audit` `BRD-001`..`BRD-006` diff scope auditor, plus CLI-only `workspace audit` & `workspace diff` backed by `lattice-graph` passes) and `nfrd run --stdin` bounded to 64 KiB, while keeping the exact 9-tool read-only MCP schema intact.

## F3-2 — Compiled UI/Design skills & Token Economy (implemented)
- Added opt-in **Design** feature (`design` feature in `crates/nfrd-core/src/catalog.rs` and `crates/nfrd-core/src/skills/design.rs`): `design.policy`, `design.architect`, UI UX Pro Max recommender (`design.ui-ux.recommend`) backed by `lattice_graph::semantic::Bm25Index<K>` across 13 domain profiles with OKLCH palettes and W3C DTCG templates, plus unified static UI auditor (`design.ui-audit`) implementing `DSN-001`..`DSN-014` across HTML, CSS, SVG (`lattice_extract::ast`) and W3C DTCG JSON (`lang:html|css|svg|dtcg`, bounded to `MAX_SCAN_BYTES` / `MAX_FINDINGS = 128`, zero input reflection).
- Implemented the **Token Economy ADR** ([`adr-token-economy.md`](adr-token-economy.md)): offline `TokenBudget` (`estimate_tokens`), 4-tier `ProjectionTier` (`full`, `compact`, `index`, `reference-only`), `ProjectionReport` / `ProjectedOutput`, `render_projected`, `get_projected` plus `prime_projected` (`--max-tokens` and `--tier` on CLI; `max_tokens`, `tier`, `force`, `HydrationLedger` deduplication plus `status` session counters on the 9-tool read-only MCP server).
- Extended `WorkspaceConfig` (`workspace-config` Draft 2020-12 schema) with `focus` / `exclude` capability pruning (`PruningPolicy` with fail-closed `DependencyOrder` closure check in `Registry::with_pruning`) and scanner-verified non-authoritative `facts` (`WorkspaceFact`, rendered under `# workspace_facts`).
- Added zero-privilege (`permissions = []`) declarative reference bundles under `packages/ponytail/Nfrd.toml` and `packages/diagram-design/Nfrd.toml`.
- Added **`design.ux-matrix`** (Slice 1, [`adr-ux-matrix.md`](adr-ux-matrix.md)): pure-Rust rendered geometry, ergonomics, and cross-viewport continuity matrix (`DSN-015`..`DSN-026`) evaluating bounded `UxSceneBundle` v1 JSON across 13 `DESIGN_PROFILES` bands using signed `Option<i16>` basis points (`[-1.00, +1.00] ∪ {null}`), flat-top trapezoid curves, `bell_state` diagnostics, `tone:standard|barbaric`, and `format:tsv|json`, plus closed Draft 2020-12 `SchemaKind::UxScene` (`urn:nfrd:schema:v1:ux-scene`). Added Slice 2 (**`design-vision`** — opt-in in `nfrd-core`, enabled in default `nfrd` binaries, zero new dependencies, `#![forbid(unsafe_code)]`): pure-Rust bounded RFC 1950/1951 zlib+DEFLATE (`inflate.rs`) and PNG codec (`png.rs`), OKLab/`16x16` Sobel clutter/centroid/contrast/halo analyzer (`pixel.rs`), recursive XY-Cut segmentation (`xycut.rs`), `audit_ux_visual` (`vision.rs`), and CLI-only `nfrd ux-visual` (`crates/nfrd/src/vision_cli.rs`). Added Slice 3 (`MatrixSpec` v1, presets & calibration): declarative `MatrixSpec` (`spec.rs`, closed Draft 2020-12 `SchemaKind::UxMatrixSpec` / `urn:nfrd:schema:v1:ux-matrix-spec`, expanding `pkg schema all` to 12 formats), optional `matrix:<preset>` directive (`material-3`, `apple-hig`, `wcag-2.2-aa`, `wcag-2.2-aaa`), and CLI-only `nfrd ux-calibrate` (`crates/nfrd/src/calibrate_cli.rs`, up to 32 golden `UxSceneBundle` JSON files).
- **`v0.2.1` dogfooding hardening (`#131`–`#137`):** workspace version bumped to `0.2.1` with tag-vs-`--version` check in `.github/workflows/release.yml` (`#131`); external Playwright reference collector `tools/ux-collector/collect_ux_scene.py` (`#132`); `MatrixSpec.anti_halation` separating normative WCAG contrast from `soft_override` `Review` anti-halation (`#133`); zero-reflection finding localization via `relation` and hashed `refs` (`#idx:sha8` / `id:sha8`) (`#134`); real-world scene semantics (`sr_only`, `clipped_by_ancestor`, `non_text`, overlay `Link` exclusion, `DSN-026` screenshot ID guard, `p02/median/p98` pixel contrast, `Media` exclusion, hybrid DOM preservation) (`#135`); `--fail-on review|high|incomplete` CI exit gating (`2` on breach) (`#136`); and custom `--matrix-spec <path.json>` / inline `matrix-json:` loading on `nfrd run` and `nfrd ux-visual` (`#137`).

## F3-3 — .nfrd/ workspace layout, .nfrd.ignore & persistent learning memory (implemented)
- Implemented the **Learning Memory ADR** ([`adr-learning-memory.md`](adr-learning-memory.md)): Git-modeled `.nfrd/` workspace layout (`nfrd init`: `.nfrd.ignore`, `.nfrd/.gitignore`, `.nfrd/config.toml`, `.nfrd/memory.toml`) and explicit `--workspace <DIR>` session opt-in (zero ambient CWD loading, CLI-only `init` / `memory`, exact 9-tool read-only MCP schema preserved).
- Added additive-only `.nfrd.ignore` rules (`crates/nfrd-core/src/ignore.rs`: `IgnoreRules`, non-overridable sensitive filenames and hardcoded directories, `!` negation rejected, bounded to `32 KiB` / `256` rules) enforced in both `nfrd workspace index` and memory anchor validation.
- Added quarantined persistent learning memory (`crates/nfrd-core/src/memory.rs` and `crates/nfrd/src/memory_cli.rs`: `MemoryStore`, `MemoryEntry`, `MemoryKind`, `MemoryStatus`, `MemoryAnchor`, `StalenessReport`) via `nfrd memory propose|list|promote|reject|check|prune` with `proposed.toml` quarantine, `NFRD-*` security scanning, Lattice `WorkspaceSnapshot` staleness invalidation (`missing_file`, `file_changed`, `missing_symbol`), and closed Draft 2020-12 `SchemaKind::Memory` (`urn:nfrd:schema:v1:memory`, expanding `pkg schema all` to 9 formats).
- Added Dart/Flutter (`lang-dart`) and Go (`lang-go`) Tree-sitter AST support under `ast` (`crates/nfrd-core/Cargo.toml`) in both `barberism.audit` (`lang:dart`/`flutter`, `lang:go`/`golang`, Dart `@override` annotation and `=>` expression-body `BRB-006` calibration, Dart empty `catch` `BRB-010`) and `nfrd workspace index` (`.dart` and `.go` ingestion).
- Added declarative monorepo `[[scopes]]` boundaries (`WorkspaceScope { id, root, allow_deps }` in `crates/nfrd-core/src/workspace_config.rs` and `SchemaKind::WorkspaceConfig`), manifest-driven `nfrd init --discover` and `nfrd workspace scopes [DIR] [--write]`, oversized-graph `suggested [[scopes]]` auto-suggestions on `workspace index` limits (`format_limit_with_scope_hint`), `--scope <ID>` bounded indexing, and `audit_scope_boundaries` enforcement in `nfrd workspace audit`.

## F4 — Transparent MCP Aggregator, Unified LLM Routing & Disciplined Harness
- Design specs: [`adr-code-mode-proxy.md`](adr-code-mode-proxy.md), [`adr-agent-enhanced-harness.md`](adr-agent-enhanced-harness.md).
- `F4-stdio` implemented (`df5db4b`): opt-in `[[upstreams]]` stdio MCP aggregation, `NFRD-*` tool-schema quarantine, and constant 9-tool surface (`< 4 KiB` combined input schemas; ~`5.5 KiB` full `tools/list` response with descriptions).
- `F4-http` (`proxy-http` feature): opt-in zero-redirect (`UPSTREAM_HTTP_FOLLOW_REDIRECTS = false`) Streamable HTTP upstream probing with `auth_token_env` bearer forwarding without logging.
- `nfrd-llm` crate: reusable secret-free unified LLM routing directory (`mmg.llm.v1` from `protos-public`), ROI `AssistCircuitBreaker`, opt-in `driver-cli` (Antigravity, Junie, Grok, OpenAI) and `driver-api` (`ureq` + `rustls`, `redirects(0)`), plus deterministic `FailureLoopTracker` and Antigravity/Grok/OpenAI/Junie trace adapters.

## F5 — Sandboxed programmatic execution ("Code Mode") (planned)
- Design spec: [`adr-code-mode-proxy.md`](adr-code-mode-proxy.md).
- Opt-in isolated workflow runtime (evaluating Wasmtime/WASI or embedded JS/TS isolate) with zero ambient filesystem/network access, strict memory ceilings, CPU/instruction fuel limits, and hard timeouts.
- Capability-gated typed bindings restricted to explicitly enabled and scanner-admitted upstream tools and compiled NFRD skills, executing loops, pagination, joins, and filtering locally so only compact, byte-budgeted projections return to the model.
- Requires F4 admission gates, adversarial sandbox/resource-exhaustion fixtures, and continued CLI-only isolation for administrative commands (`init`, `memory`, `pkg`, `install`).

## F6 — Future domain package expansion
- `last30days`/`Scrapling`, `REA` (authorized investigation), and `Onyx` (provider integration rather than a full platform rewrite). Reassess dependencies, redistribution rights and external services per package.

