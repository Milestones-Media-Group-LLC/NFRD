# Architecture baseline (proposed for maintainer review)

## Purpose

A package ecosystem for agent intelligence, with compiled context and native operations, delivered through a small self-discovering MCP and CLI. Preserve AGENTS.md for local project intent and an optional prime instruction. Never require agents to install copies of vendor-specific skill files.

## Object of Importance and boundaries

Capability is the stable addressable unit: ID, version, kind, feature, aliases, summary, named sections and typed links. Content is a discriminated union. Package is a separate future distribution unit (one package may supply multiple capabilities); feature is an activation selector. Do not conflate installed, compiled, enabled, executable, resolved or hydrated. First slice uses a static builtin catalog and session-scoped activation; no dynamic dependency or package resolver is claimed.

The dependency-free core is the functional core. Registry construction validates duplicate IDs, dangling edges, section IDs and cycles of mandatory requirements. Resolve performs explicit graph closure in dependency-first deterministic order and deduplicates nodes. Recommendations are links, never mandatory hydration. Disabled dependencies fail closed at resolution. Search uses stable sorting with exact IDs, exact aliases, keyword, prefix and bounded edit matching. Aliases cannot override canonical IDs. Ambiguous exact aliases fail rather than select arbitrarily. Static catalogs are small: linear scanning is sufficient until measured otherwise.

## Graph infrastructure

See [graph architecture](graph-architecture.md) and [the Lattice convergence ADR](adr-lattice-convergence.md). AgentKit consumes the shared bounded `lattice-graph::kernel` (`Graph<K, R>`) and `lattice-extract` (`docs-md`, plus `ast-core`/`lang-rust`/`lang-python`/`lang-js-ts` under feature `ast`, with `corpus-git` and `plugin-subprocess` disabled) across separate typed and trust-scoped projections. Graph edges are facts, never grants. Security analysis distinguishes call reachability from modeled data flow. Do not expose unrestricted graph traversal or index arbitrary files through MCP.

## Context delivery

Prime is a short navigation index, not a giant prompt. MCP tool descriptions are the bootstrap. Search returns a compact TSV index; get hydrates a node or section; resolve materializes required context; run invokes a registered native skill. Both CLI and MCP use the same registry instance semantics and core operations. Context budget is a hard UTF-8 byte ceiling for prime/get/resolve; exceeding it yields an explicit error. Token budget, model-specific tokenizers, adaptive projections, Textproto and content hashes are future work. Search result count is bounded; application-level input and catalog limits are implemented; transport-level and search-result byte limits and catalog indexing remain open. No dependency gets removed to satisfy a budget. Optional recommendation IDs may appear as references, without their bodies.

## Security and host authority

See [security architecture](security-architecture.md) for mandatory threat boundaries and release gates. Shared security scanning is always compiled in. All compiled capability metadata is screened on startup. CLI and MCP expose the same bounded non-executing lexical scanner. Core sample skill handles literal text only, with no ambient IO or subprocess. MCP is stdio-only. User chooses enabled features when starting the process; tools cannot enable features or install packages. Compiled guidance does not supersede host or user authority. Retrieved untrusted content and executable extensions will require separate provenance and permission enforcement. Do not advertise a sandbox until implemented and tested. Future package metadata must be inspectable without executing untrusted binaries.

## Distribution direction

Static build features first; later independently versioned signed native packages or sandboxed components. No unstable Rust dynamic ABI. A package manifest should declare capabilities, required runtime versions, artifacts, hashes, dependencies, provenance and permissions. Install and upgrade belong to a user-controlled CLI; agent-facing tools are discovery and execution only. Workspace manifests select versions/features, not copies of persona text. Pin a session snapshot to immutable artifacts. Distinguish registry/package metadata from project context.

## Verification and decisions outstanding

Runtime remains two workspace crates (`agentkit-core` consuming pinned `lattice-core`, `lattice-graph`, and `lattice-extract` — zero Tree-sitter C grammars under `--no-default-features` and zero process-spawning Lattice modules in any profile — plus `agentkit` for CLI/MCP/I/O adapters). No external inference, database, embeddings, daemon, or remote HTTP registry fetch exists. `rmcp 3.12.1` stdio handshake, `256 KiB` JSON-RPC frame limits, `search` UTF-8 byte budgets, local SHA-256 declarative package cellar (`AgentKit.toml` + `AgentKit.lock` + `history/history.toml` rollback revisions + strict SemVer `[dependencies]` closure), pure bounded backtracking dependency resolution (`solve_install` / `solve_upgrade`) with transactional batch execution (`apply_resolution_plan`), offline Ed25519 release stamps and M-of-N signed static package indexes (`StaticIndex`, `TrustRoot`, `pkg outdated`), pinned local registry anti-rollback state (`registries.toml`, `pkg registry`), explicit `--config` workspace session manifests (`WorkspaceConfig`), 8 closed Draft 2020-12 JSON Schemas (`pkg schema`), and Lattice-backed Tree-sitter Rust/Python/TypeScript extraction are compiled and verified locally. Remote registry transport, executable extension sandboxing (OS/WASM), public license selection, and token-aware budgets remain open for explicit maintainer review.
