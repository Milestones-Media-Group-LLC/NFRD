# ADR: Port TokenEconomizer Mechanisms into NFRD

Status: **Accepted & Implemented (2026-12-13)**. Extended by [`adr-agent-enhanced-harness.md`](adr-agent-enhanced-harness.md) (2026-12-25: `FailureLoopTracker`, unified `nfrd-llm` routing directory, and F4 Streamable HTTP).

## Context

`NFRD` enforces hard UTF-8 byte ceilings on `prime`, `search`, `get` plus `resolve` (`crates/nfrd-core/src/render.rs`), alongside explicit opt-in session manifests (`WorkspaceConfig` in `crates/nfrd-core/src/workspace_config.rs`) and deterministic `.nfrd.tar` packaging (`crates/nfrd-core/src/package.rs`).

`TokenEconomizer` establishes five host-agnostic mechanisms that cut context-window waste and repeated tool-call churn in multi-turn agent sessions:

1. Token-aware budgets and adaptive projections
2. Learned repository facts surfaced through `prime`
3. Workspace capability pruning
4. Loop-guard deduplication across repeated hydrations
5. Reusable skill distribution (`ponytail` and `diagram-design`)

Because **Lattice owns graphs plus code intelligence while NFRD owns trust, capability admission plus context delivery** (see [`adr-lattice-convergence.md`](adr-lattice-convergence.md)), these mechanisms belong in `NFRD` (`nfrd-core` domain logic projected identically to CLI and MCP), not in `Lattice` or host-specific shims.

## Decision

`NFRD` implements all five `TokenEconomizer` mechanisms as pure, deterministic, fail-closed domain primitives in `crates/nfrd-core/src/economy.rs`, `render.rs`, `registry.rs` plus `workspace_config.rs`, projected through `crates/nfrd/src/main.rs` and the 9-tool read-only stdio MCP server (`crates/nfrd/src/mcp.rs`). No external LLM APIs, network tokenizers, ambient CWD auto-loading, or silent truncation of mandatory context are introduced.

### 1. Token-Aware Budgets and Adaptive Projections

UTF-8 byte ceilings (`budget: usize`) are a coarse proxy for model context cost, and exceeding a fixed ceiling previously failed all-or-nothing even when optional sections or recommendation links could be omitted.

Implemented primitives (`crates/nfrd-core/src/economy.rs` and `crates/nfrd-core/src/render.rs`):

- `TokenBudget` (`max_bytes`, `max_tokens: Option<usize>`) pairs exact UTF-8 byte ceilings (clamped to `MAX_SCAN_BYTES` via `clamped_bytes()`) with offline `estimate_tokens(text)` estimation.
- `ProjectionTier` (`Full`, `Compact`, `Index`, `ReferenceOnly`, formatted as `full`, `compact`, `index`, `reference-only`) controls adaptive step-down in `render_projected`, `get_projected` plus `prime_projected`, returning `ProjectedOutput { text, report: ProjectionReport }`.
- `ProjectionReport` records the selected `tier`, output `bytes`, `estimated_tokens` plus `omitted_optional` IDs. `prime`, `get`, and `resolve` always append a 1-line `# projection: tier=... bytes=... est_tokens=...` meter (including `omitted=...` only when non-empty), and `search` (`bounded_index`) always appends `# search: matches=... bytes=... est_tokens=...`. Meter bytes and tokens are accounted for within `TokenBudget`.
- Mandatory `Relation::Requires` closure nodes in `resolve` are never dropped. `Compact` caps each node at one section and omits `Relation::Recommends` links; `Index` omits all sections; `ReferenceOnly` emits capability ID, version, kind plus required IDs only.
- When `tier` is omitted, `select_tier` steps down from `Full` through `ReferenceOnly` until `budget.fits(&text)` passes. If an explicit tier or `ReferenceOnly` still exceeds `TokenBudget`, `excess_error` fails closed with `Error::BudgetExceeded { required, budget }`.
- CLI commands `prime`, `get` plus `resolve` accept `--max-tokens` and `--tier`. MCP tools `prime`, `get` plus `resolve` accept `max_tokens` and `tier`.

### 2. Scanner-Verified Learned Repo Facts via `nfrd prime`

Agents waste turns re-discovering build commands, verification gates plus repository entrypoints.

Implemented primitives (`crates/nfrd-core/src/economy.rs`, `workspace_config.rs` and `render.rs`):

- `WorkspaceConfig.facts` (`Vec<ConfigFact>`, converted via `core_facts()` into `WorkspaceFact { id, summary, command_hint, source_path }`) loads only when `--config <workspace.toml>` is passed explicitly. NFRD never auto-loads config files from CWD.
- Bounded to `MAX_WORKSPACE_FACTS = 32` entries (`MAX_FACT_ID_LEN = 64`, `MAX_FACT_SUMMARY_LEN = 256`, `MAX_FACT_CMD_LEN = 256`, `MAX_FACT_PATH_LEN = 256`).
- `validate_workspace_fact` rejects control/BiDi characters, invalid `source_path` strings (URLs, UNC prefixes, `..` traversal) plus any field or combined text failing `nfrd-core::security::scan_text`. Both `WorkspaceConfig::validate` and `prime_projected` enforce this gate, failing closed with `Error::SecurityRejected` or `WorkspaceConfigError::SecurityRejected`.
- `prime_projected` renders verified facts under `# workspace_facts (untrusted_repo_context; non_authoritative)`. `Full` includes `id`, `summary`, `command_hint` plus `source_path`; `Compact` keeps `id` and `summary`; `Index` and `ReferenceOnly` omit facts. Facts are marked untrusted context and carry zero authority over host/user policy or `AGENTS.md`.

### 3. `WorkspaceConfig` Capability Pruning

Single-domain sessions pay unnecessary `prime` and `search` token overhead for unrelated capabilities.

Implemented primitives (`crates/nfrd-core/src/economy.rs`, `workspace_config.rs` and `registry.rs`):

- `WorkspaceConfig` (`workspace-config` Draft 2020-12 JSON Schema in `crates/nfrd-core/src/schema.rs`) defines `focus: Vec<String>` and `exclude: Vec<String>`, each capped at `MAX_PRUNE_SELECTORS = 64`.
- `PruningPolicy` parses exact capability IDs and `<prefix>.*` selectors (`SelectorKind::Exact`, `SelectorKind::Prefix`). `Registry::with_pruning` filters enabled session discovery (`prime`, `search`, `enabled_nodes`) without mutating `Nfrd.lock` or installed packages.
- `Registry::with_pruning` runs `DependencyOrder` over `Relation::Requires` for retained nodes. If any retained capability requires a pruned dependency, initialization fails closed with `Error::PruningViolation`.

### 4. Loop-Guard Deduplication

Agents frequently call `get` or `resolve` for the same capability within one session, paying full token cost repeatedly for unchanged text.

Implemented primitives (`crates/nfrd-core/src/economy.rs`, `crates/nfrd/src/mcp.rs`):

- `HydrationLedger` maintains a session-scoped FIFO-bounded cache (`MAX_LEDGER_ENTRIES = 512`) keyed by `HydrationKey { capability_id, section_id, content_sha256, tier }`.
- `mcp::Server` holds `Arc<Mutex<HydrationLedger>>` across `get_impl` and `resolve_impl`. When `record_or_dedup` finds an existing entry with an identical SHA-256 digest and `ProjectionTier`, it returns `[already_hydrated] id=... section=... tier=... sha256=... saved_bytes=... saved_tokens=... hint=pass force=true to re-hydrate` (via `HydrationLedger::format_already_hydrated`).
- Callers pass `force: true` on MCP `get` or `resolve` to re-hydrate full content. When a `resolve` call fails budget checks, `try_resolve_tier` discards the candidate ledger mutation so failed calls never poison deduplication state.
- MCP `status` appends `session_hydrated_entries`, `session_dedup_hits` plus `session_saved_tokens` from `LedgerStats`, and MCP `prime`, `search`, `get`, and `resolve` append `dedup_hits=... saved_tokens=...` on their 1-line meter whenever dedup savings have been recorded (accounted for within `TokenBudget`), while keeping the 9-tool read-only MCP schema (`prime`, `search`, `links`, `get`, `resolve`, `run`, `scan`, `extract`, `status`) intact.

### 5. `.nfrd.tar` Reference Bundles (`ponytail`, `diagram-design`)

Reusable policy and knowledge skill sets are packaged as versioned, zero-privilege declarative bundles instead of ad-hoc copied prompts.

Implemented reference manifests:

- `packages/ponytail/Nfrd.toml` (`ponytail@0.1.0`, `permissions = []`) provides `ponytail.policy`, `ponytail.architect` plus `ponytail.checklist`.
- `packages/diagram-design/Nfrd.toml` (`diagram-design@0.1.0`, `permissions = []`) provides `diagram-design.policy`, `diagram-design.visual-grammar` plus `diagram-design.svg-checklist`.
- Both bundles obey `<package.id>.*` namespace isolation, pass `nfrd pkg check` / `nfrd pkg stamp` plus serve via `--store`, `WorkspaceConfig` and `StaticIndex` trust roots (`nfrd pkg index build|cosign|verify`).

## Security & Architecture Invariants

- Domain purity: budget accounting, projection tiering, pruning validation, fact validation plus `HydrationLedger` reside in `crates/nfrd-core/src/economy.rs`, `render.rs`, `registry.rs` and `workspace_config.rs` with discriminated enums and typed errors. CLI and MCP act only as projections.
- Fail closed: incomplete security scans, dangling `Relation::Requires` edges after pruning, invalid selectors, malformed `WorkspaceConfig` fields, or budget overflows under mandatory closure return explicit errors.
- No unapproved execution: workspace facts are non-executing text hints only, while `.nfrd.tar` bundles remain zero-privilege (`permissions = []`) until OS/WASM sandbox isolation is designed and approved.

## Consequences

- `prime`, `get` plus `resolve` adapt deterministically to token and byte ceilings without dropping mandatory dependencies, while MCP sessions skip redundant hydrations and report exact `session_saved_tokens` in `status`.
- Adding `TokenBudget` introduces a conservative offline token estimate alongside exact UTF-8 byte limits, while `mcp::Server` holds per-process `HydrationLedger` state protected by a mutex.
- Verification rests on `economy`, `workspace_config` plus `mcp::tests` unit tests alongside `tests/mcp_smoke.py` stdio contract checks.


