# ADR: Port TokenEconomizer Mechanisms into NFRD

Status: **Proposed** (awaiting maintainer review; no implementation until approved per [`AGENTS.md`](../AGENTS.md)).

## Context

`NFRD` currently enforces hard UTF-8 byte ceilings on `prime`, `search`, `get`, and `resolve` (`crates/nfrd-core/src/render.rs`) and exposes an explicit opt-in session manifest (`WorkspaceConfig` in `crates/nfrd-core/src/workspace_config.rs`) alongside deterministic `.agentkit.tar` packaging (`crates/nfrd-core/src/package.rs`).

`TokenEconomizer` (originally prototyped in `AgentKit`) demonstrated five host-agnostic mechanisms that significantly reduce context-window waste and repeated tool-call churn in multi-turn agent sessions:

1. Token-aware budgets and adaptive projections
2. Learned repository facts surfaced through `prime`
3. Workspace capability pruning
4. Loop-guard deduplication across repeated hydrations
5. Reusable skill distribution (starting with `ponytail` and `diagram-design`)

Because **Lattice owns graphs and code intelligence, and NFRD owns trust, capability admission, and context delivery** (see [`adr-lattice-convergence.md`](adr-lattice-convergence.md)), these host-agnostic context-economy mechanisms belong in `NFRD` (`nfrd-core` domain logic projected identically to CLI and MCP), **not** in `Lattice` or host-specific shims.

## Decision

Adopt the five `TokenEconomizer` mechanisms in `NFRD` as pure, deterministic, fail-closed domain extensions in `nfrd-core`, projected cleanly through `nfrd` CLI and the 9-tool read-only stdio MCP server, without introducing external LLM APIs, tokenizers requiring network downloads, ambient CWD auto-loading, or silent truncation of mandatory context.

### 1. Token-Aware Budgets and Adaptive Projections

- **Problem:** UTF-8 byte ceilings (`budget: usize`) are a coarse proxy for model context cost, and exceeding a budget currently fails binary-all-or-nothing even when optional sections or recommendation bodies could be elided.
- **Design:**
  - Introduce a deterministic, offline `TokenBudget` model (e.g., conservative `cl100k`/UTF-8 byte-and-word estimator with explicit `max_tokens` alongside existing `max_bytes`; no network or external tokenizer downloads).
  - Add explicit **Projection Tiers** (`Full`, `Compact`, `Index`, `ReferenceOnly`) in `nfrd-core::render`:
    - Mandatory dependencies in `resolve` are **never** silently dropped or truncated (`architecture.md` invariant).
    - Optional recommendation links, secondary examples, and verbose prose sections step down deterministically across tiers to fit the active budget, emitting an explicit `ProjectionReport` (selected tier, estimated tokens, bytes, and omitted optional IDs).
    - If even the minimal mandatory closure exceeds the budget, fail closed with a typed `BudgetExceeded` error.

### 2. Scanner-Verified Learned Repo Facts via `nfrd prime`

- **Problem:** Agents repeatedly re-discover repo build commands, verification gates, and key entrypoints across turns.
- **Design:**
  - Support an explicit opt-in `facts` section (loaded only via `--config <workspace.toml>` or an explicit verified store path—never auto-loaded from CWD).
  - Every fact entry (`id`, `summary`, `command_hint`, `source_path`) **must** pass `nfrd-core::security` non-executing lexical scanning at load time; any finding fails admission closed.
  - Facts are rendered in `nfrd prime` under a clearly trust-scoped `workspace_facts` block, distinct from compiled built-in capabilities, and explicitly marked as non-authoritative relative to host/user authority and `AGENTS.md`.

### 3. `WorkspaceConfig` Capability Pruning

- **Problem:** Sessions working in a single domain (e.g., Rust backend or CI/GitOps) pay prime/search token overhead for unrelated compiled or installed capabilities.
- **Design:**
  - Extend `WorkspaceConfig` (`crates/nfrd-core/src/workspace_config.rs`, schema `workspace-config`) with explicit `prune` / `include` capability-ID and namespace selectors (e.g., `exclude = ["writing.*"]` or `focus = ["barberism.*"]`).
  - Pruning filters discovery (`prime`, `search`) for the session without mutating the underlying cellar (`AgentKit.lock`) or package installation state.
  - Fail closed on dependency closure: if a retained capability has a mandatory `requires` edge to a pruned capability, reject the `WorkspaceConfig` at validation time rather than breaking resolution invariants.

### 4. Loop-Guard Deduplication

- **Problem:** Agents frequently call `get` or `resolve` for the same capability or section multiple times within a single session, re-paying full token cost for identical content.
- **Design:**
  - Add a pure, session-scoped `HydrationLedger` keyed by `(capability_id, section_id, content_sha256, projection_tier)` in `nfrd-core`, owned by the active CLI/MCP session state.
  - When a `get` or `resolve` request hits an entry already hydrated in the current session with an identical `content_sha256`, return a compact `AlreadyHydrated` reference (including ID, SHA-256 digest, and byte/token savings) unless the caller explicitly passes `force: true` (or `fresh = true`).
  - Keep the existing 9-tool read-only MCP inventory intact; loop-guard state is internal to the session and exposed via optional fields/flags on existing `get`/`resolve`/`status` projections.

### 5. `.agentkit.tar` Packaging for Reusable Skills (`ponytail`, `diagram-design`)

- **Problem:** Valuable reusable skills (`ponytail` / `barberism` architectural & diff auditing, `diagram-design` visual grammar & layout rules) should be distributable as versioned, signed, zero-privilege packages rather than ad-hoc prompt files copied into every repo.
- **Design:**
  - Package reusable declarative skill/policy bundles—starting with `ponytail` (aligned with `barberism` policy/rules) and `diagram-design`—as deterministic POSIX `ustar` `.agentkit.tar` archives using `nfrd pkg init|check|stamp` (`AgentKit.toml` + `scan-report.json` + Ed25519 `.stamp.toml`).
  - Enforce `permissions = []` (zero ambient IO, zero subprocesses, zero network) and `<package.id>.*` namespace isolation.
  - Serve installed bundles through `nfrd --store` / `WorkspaceConfig` and existing `StaticIndex` trust roots (`pkg index build|cosign|verify`).

## Security & Architecture Invariants

- **Domain purity:** All budget accounting, projection tiering, pruning validation, and deduplication ledger logic live in `nfrd-core` with discriminated enums and typed errors; CLI and MCP remain thin projections.
- **Fail closed:** Incomplete security scans, dangling dependencies after pruning, malformed `WorkspaceConfig` selectors, or budget overflows under mandatory closure always return explicit errors.
- **No unapproved execution:** Learned repo facts are non-executing text hints only; `.agentkit.tar` bundles remain declarative (`permissions = []`) until OS/WASM sandbox isolation is designed and approved.
- **Testing requirements:** Each mechanism requires benign and adversarial unit fixtures in `nfrd-core` plus stdio MCP contract assertions in `tests/mcp_smoke.py` before implementation is accepted.

## Consequences

- **Positive:** Measurable reduction in `prime`/`search`/`resolve` token consumption, elimination of redundant `get`/`resolve` hydration loops, and clean distribution of `ponytail` and `diagram-design` via NFRD's existing signed `.agentkit.tar` pipeline.
- **Trade-offs:** Adds an optional `TokenBudget` estimation layer alongside exact UTF-8 byte budgets and introduces stateful session tracking for loop-guard deduplication in `nfrd::mcp`.
- **Next steps (pending approval):**
  1. Maintainer review and acceptance of this ADR.
  2. Implement `TokenBudget` + `ProjectionTier` and `HydrationLedger` in `nfrd-core` with adversarial fixtures.
  3. Extend `WorkspaceConfig` (`workspace-config` JSON Schema) with `prune`/`facts` + scanner gate.
  4. Package `ponytail` and `diagram-design` `.agentkit.tar` reference bundles and verify via `nfrd pkg check` / `nfrd doctor`.
