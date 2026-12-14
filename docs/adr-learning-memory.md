# ADR: Git-Modeled `.nfrd/` Workspace, `.nfrd.ignore` and Persistent Learning Memory

Status: **Accepted & Implemented (2026-12-14)**.

## Context

`NFRD` (`F2.5` and `F3-2`) introduced explicit `--config <workspace.toml>` session manifests (`WorkspaceConfig`), non-authoritative `# workspace_facts` surfaced through `prime`, plus AST workspace snapshots (`nfrd workspace index`) backed by Lattice (`G1`). Two gaps remained for multi-session engineering workflows:

1. Workspace indexing and session configuration lacked a repository layout separating committed project state from untracked local caches, while `nfrd workspace index` relied solely on hardcoded exclusions without a project-local ignore file.
2. Hand-edited `[[facts]]` inside `workspace.toml` lacked a quarantine-before-promotion workflow alongside file or symbol anchoring to detect stale repository facts after code changes.

Because **NFRD owns trust, capability admission plus context delivery while Lattice owns graphs plus code intelligence**, workspace initialization, ignore rules plus persistent learning memory belong in `nfrd-core` as pure domain primitives, exposed through explicit CLI opt-in without ambient working-directory loading or MCP write surfaces.

## Decision

`NFRD` implements a Git-modeled `.nfrd/` workspace layout, additive-only `.nfrd.ignore` path filtering plus a quarantine-gated persistent learning memory store across `crates/nfrd-core/src/ignore.rs`, `memory.rs` and `schema.rs`, projected via CLI-only `init` and `memory` subcommands alongside explicit `--workspace <DIR>` runtime loading in `crates/nfrd/src/memory_cli.rs`, `workspace_cli.rs` and `main.rs`.

### 1. Git-Modeled `.nfrd/` Workspace Layout

`nfrd init [DIR]` (implemented in `crates/nfrd/src/memory_cli.rs::init_workspace`) initializes a non-symlink repository layout without overwriting existing files (`ensure_file_if_missing`):

- `.nfrd.ignore` at the repository root stores project-local additive exclusion rules initialized from `DEFAULT_NFRD_IGNORE` (`*.log`, `*.tmp`, `*.swp`, `.DS_Store`, `coverage/`, `.scratch/`). Intended for version control.
- `.nfrd/.gitignore` excludes local untracked runtime and quarantine state (`proposed.toml`, `snapshot.json`, `store/`). Intended for version control.
- `.nfrd/config.toml` holds `WorkspaceConfig` (`config_version = 1`) initialized with `store = "store"`. Intended for version control.
- `.nfrd/memory.toml` holds the committed `MemoryStore` (`memory_version = 1`) containing only `verified` and `stale` entries. Intended for version control.
- `.nfrd/proposed.toml` holds the gitignored quarantine `MemoryStore` for `proposed` entries awaiting human review.
- `.nfrd/snapshot.json` holds the gitignored Lattice `WorkspaceSnapshot` used by `nfrd memory check` when `--snapshot` is omitted.
- `.nfrd/store/` provides the gitignored local package cellar directory resolved when `--workspace` is passed without an overriding `--store` or `config.toml` `store`.

`resolve_workspace_paths` accepts either the repository root or the `.nfrd` directory directly. Every path component is validated against symlinks via `store::clean_non_empty_path`, `store::ensure_non_symlink_dir` plus `store::ensure_relative_components_no_symlink`.

### 2. Additive-Only `.nfrd.ignore` Semantics

`.nfrd.ignore` is parsed and evaluated by `IgnoreRules` in `crates/nfrd-core/src/ignore.rs` under strict bounds and non-overridable exclusion floors:

- `MAX_IGNORE_BYTES = 32768` (32 KiB), `MAX_IGNORE_RULES = 256` plus `MAX_WILDCARDS_PER_PATTERN = 4` bound parser input and pattern matching complexity (`IgnoreError::InputLimit`, `IgnoreError::TooManyRules`).
- Leading `!` negation rules fail closed with `IgnoreError::NegationUnsupported`. Rules are strictly additive and cannot un-ignore built-in sensitive filenames or hardcoded directories.
- `is_sensitive_filename` case-insensitively excludes `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`, `credentials.json`, `.npmrc` plus `.pypirc` in any path segment.
- `is_hardcoded_ignored_dir` excludes `.git`, `.hg`, `.svn`, `.nfrd`, `.agentkit`, `target`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build` plus `.next`.
- `parse_rule_line` and `validate_rule_segments` reject control characters, NUL bytes, Unicode BiDi overrides (`has_control_or_bidi`), `\` backslashes, `..` traversal segments, empty path segments, as well as `**` anywhere outside a leading `**/` prefix (`IgnoreError::InvalidRule`). Trailing `/` marks directory-only rules; leading `/` or multi-segment rules anchor from the repository root.
- `crates/nfrd/src/workspace_cli.rs::load_ignore_rules` reads `.nfrd.ignore` via `fs::symlink_metadata` without following symlinks and enforces the 32 KiB ceiling. During `nfrd workspace index`, symlinks (`:symlink`), dot-directories, hardcoded ignored directories, sensitive filenames (`:sensitive_excluded`) plus `.nfrd.ignore` matches (`:ignored`) are skipped before file ingestion.

### 3. Persistent Learning Memory Lifecycle and Staleness Checks

`crates/nfrd-core/src/memory.rs` defines the pure, non-executing domain model (`MEMORY_VERSION = 1`, `MAX_MEMORY_BYTES = 65536`, `MAX_MEMORY_ENTRIES = 128`, `MAX_SYMBOL_ID_LEN = 256`):

- `MemoryStore { memory_version, entries }` stores `MemoryEntry { id, kind, summary, command_hint, anchor, status, ruleset_version }`. `MemoryKind` covers `fact`, `gotcha`, `invariant` plus `workflow`. `MemoryStatus` covers `proposed`, `verified` plus `stale`. Optional `MemoryAnchor` binds an entry to `source_path`, optional `symbol_id` plus optional `file_sha256`.
- `validate_entry` converts each entry into a `WorkspaceFact` via `to_workspace_fact` and runs `validate_workspace_fact`, enforcing valid fact IDs, bounded UTF-8 lengths, zero control/BiDi characters, valid local `source_path` syntax plus `nfrd_core::security::scan_text` across individual fields and combined text (failing closed with `MemoryError::SecurityRejected` on any `AK-*` finding).
- `validate_entry` also validates `ruleset_version` via `is_valid_ruleset_version` plus `scan_text`. `validate_anchor` checks `anchor.source_path` via `is_valid_local_path_str`, rejects paths matched by `IgnoreRules::is_ignored(&anchor.source_path, false)` with `MemoryError::IgnoredPath`, validates `anchor.symbol_id` (`sym:` or `file:` prefix, printable non-whitespace ASCII up to 256 bytes, passing `scan_text`) plus verifies `anchor.file_sha256` with `hex_decode::<32>`.
- `nfrd memory propose` validates a `MemoryStatus::Proposed` entry via `MemoryStore::propose` and writes atomically to `.nfrd/proposed.toml` (`store::atomic_write`). `nfrd memory list` prints TSV rows from `memory.toml`, or includes `proposed.toml` with `--proposed` or `--all`.
- `nfrd memory promote <ID>` re-validates the proposal, sets `status` to `MemoryStatus::Verified`, stamps the active `RULESET_VERSION`, moves it from `proposed.toml` into `memory.toml` via `MemoryStore::promote` plus updates both files atomically. `nfrd memory reject <ID>` deletes an entry from `proposed.toml` via `MemoryStore::reject`.
- Runtime isolation: `load_verified_memory_store` parses `memory.toml` with allowed statuses `[MemoryStatus::Verified, MemoryStatus::Stale]` only; `proposed.toml` is never read by `prime`, `serve --stdio` or `doctor`. `MemoryStore::verified_facts` returns only `Verified` entries, which `main.rs::merge_facts` merges after any `config.toml` `facts` (deduplicating by `id` up to `MAX_WORKSPACE_FACTS = 32`) under `# workspace_facts (untrusted_repo_context; non_authoritative)`.
- Staleness invalidation: `nfrd memory check [--snapshot <PATH>] [--write]` (requiring the `ast` feature) loads a verified `WorkspaceSnapshot` via `workspace_cli::load_snapshot` (defaulting to `.nfrd/snapshot.json`) and invokes `MemoryStore::check_staleness`. Anchored entries in `memory.toml` are compared against `snapshot.files` and `snapshot.nodes`, reporting `StalenessReport` items with reason `missing_file`, `file_changed` (SHA-256 mismatch) or `missing_symbol`. With `--write`, stale entries transition to `MemoryStatus::Stale` in `memory.toml` and stop appearing in `verified_facts()`. `nfrd memory prune` removes `Stale` entries via `prune_stale`; `nfrd memory prune --proposed` clears `proposed.toml`.

### 4. Closed Schema (`SchemaKind::Memory`) and CLI/MCP Boundaries

`crates/nfrd-core/src/schema.rs` adds `SchemaKind::Memory` (`slug = "memory"`, `$id = "urn:agentkit:schema:v1:memory"`) using Draft 2020-12 with `additionalProperties: false` on root, `MemoryEntry` plus `MemoryAnchor` objects (`nfrd pkg schema memory`, expanding `nfrd pkg schema all` from 8 to 9 formats).

Runtime commands (`prime`, `search`, `links`, `get`, `resolve`, `run`, `status`, `doctor`, cellar commands plus `serve --stdio`) never auto-discover `.nfrd/` from the current working directory. Callers must pass `--workspace <DIR>` explicitly. When `--workspace <DIR>` is supplied, `doctor` checks `memory.toml` and outputs `memory_entries_verified: <N>`.

`init` and `memory` subcommands remain strictly CLI-only. `crates/nfrd/src/mcp.rs` preserves the exact 9-tool read-only stdio MCP schema (`prime`, `search`, `links`, `get`, `resolve`, `run`, `scan`, `extract`, `status`).

### 5. Declarative Monorepo Scopes and Boundary Enforcement

`crates/nfrd-core/src/workspace_config.rs` extends `WorkspaceConfig` (`config_version = 1`, `SchemaKind::WorkspaceConfig`) with up to `MAX_WORKSPACE_SCOPES` (`64`) `[[scopes]]` entries of `WorkspaceScope { id, root, allow_deps }`:

- `validate_scopes` enforces `is_valid_scope_id` (`2..=64` ASCII lowercase, digit, `-`, or `_` characters starting with a lowercase letter or digit), `is_valid_scope_root` (local relative paths without leading `/` or `:`), unique scope IDs, plus duplicate-free, non-self-referential `allow_deps` entries pointing only to declared scope IDs.
- Manifest discovery (`crates/nfrd/src/workspace_cli.rs::discover_workspace_scopes`): `nfrd init --discover` and `nfrd workspace scopes [DIR] [--write]` walk non-symlink, non-ignored directories up to `MAX_DISCOVER_DEPTH = 6` and `MAX_DISCOVER_MANIFESTS = 512` for `Cargo.toml`, `pubspec.yaml`, `go.mod`, `package.json`, and `pyproject.toml`. `suggest_scopes_from_manifests` derives deterministic scope IDs and `render_scopes_toml` renders `[[scopes]]` blocks. `init --discover` populates `.nfrd/config.toml` when `scopes` is empty without overwriting non-empty `scopes`, while `workspace scopes --write` updates `cfg.scopes` atomically (`scopes_command`).
- Oversized-graph auto-suggestion (`workspace_cli::format_limit_with_scope_hint`): when `nfrd workspace index` exceeds `MAX_WORKSPACE_FILES` (`512`), `MAX_WORKSPACE_BYTES` (`4 MiB`), or snapshot `WorkspaceError::Limit` ceilings, the error appends up to `MAX_HINT_SCOPES` (`12`) discovered `[[scopes]]` entries with `nfrd init --discover` and `nfrd workspace scopes <ROOT> --write` remediation hints.
- Bounded scope indexing: `nfrd --workspace <DIR> workspace index --scope <ID>` (or `--config <PATH>`) resolves `scope.root` via `main.rs::resolve_scoped_root`, validates relative non-symlink components via `store::ensure_relative_components_no_symlink`, and indexes only that scope directory (mutually exclusive with positional `<ROOT>`).
- Boundary enforcement: when `--workspace` or `--config` loads non-empty `[[scopes]]`, `nfrd workspace audit` runs `audit_scope_boundaries` (`main.rs::append_scope_boundary_audit`). Each `WorkspaceRelation::Imports` edge maps source and target files to their longest matching `scope.root` (`longest_matching_scope`) and reports cross-scope imports omitted from `allow_deps` under `# scope_boundaries` (`scopes_checked`, `boundary_violations`, and sanitized TSV rows `from_scope\tto_scope\tfrom_file\tto_file`) within `--budget`.

## Security & Architecture Invariants

- Domain purity: ignore matching, memory validation, quarantine promotion, staleness evaluation, scope boundary auditing plus schema generation reside in `crates/nfrd-core/src/ignore.rs`, `memory.rs`, `workspace_config.rs` and `schema.rs` (`#![forbid(unsafe_code)]`, zero filesystem IO, clocks or network access).
- Fail-closed boundaries: symlinks are rejected during directory resolution and bounded file reads; `!` negation in `.nfrd.ignore` fails parsing; `AK-*` scanner findings, ignored anchor paths, oversized stores (`> 64 KiB` or `> 128` entries), `Proposed` entries inside `memory.toml`, plus invalid or self-referential `[[scopes]]` entries fail admission.
- Trust separation: verified memory entries remain `untrusted_repo_context; non_authoritative` hints in `prime` and never grant permissions or override host/user policy or `AGENTS.md`.

## Consequences

- Repositories can commit `.nfrd.ignore`, `.nfrd/.gitignore`, `.nfrd/config.toml` plus `.nfrd/memory.toml` in Git while keeping `proposed.toml`, `snapshot.json` and `store/` local and untracked.
- Monorepos exceeding snapshot limits can generate `[[scopes]]` via `nfrd init --discover` or `nfrd workspace scopes --write`, index individual packages via `--scope <ID>`, and check cross-scope import boundaries with `nfrd workspace audit`.
- Anchored memory entries surface drift when checked against updated Lattice `WorkspaceSnapshot` files, preventing stale prompt hints without executing repository code.
- Proposing, promoting, checking plus pruning learning memory requires explicit CLI invocation by a user or maintainer. MCP servers launched with `--workspace` can surface verified entries through `prime`, while write mutations remain outside MCP.
