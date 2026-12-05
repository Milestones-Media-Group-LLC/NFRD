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

## F1 — Verify and harden
- Compile, format, lint, commit Cargo.lock, require locked builds.
- MCP integration tests: initialize, tools/list, prime, resolve, invalid input, shutdown. Test actual target hosts and startup-hook fallback.
- Test disabled cross-feature dependencies, alias collisions, Unicode/escaping, no-default-features, exact budgets and malformed catalogs.
- Enforce transport frame limits, concurrency and search result byte caps; add fuzz/property tests, independent source and dependency audits, secrets scanning and locked builds; introduce versioned result contracts and provenance.
- Benchmark prime size, retrieval hit rate, adherence, total token cost (including tool schemas and repeated turns), and latency.

## F2 — Package framework
- Define Package, immutable release/artifact, manifest, version range, source and trust policy.
- Implement local package store and locked workspace activation. Design signed indexes, verified hashes, atomic install/update/rollback and explicit permission grants. Never execute metadata discovery.
- CLI install/list/enable/disable/upgrade/doctor; keep administrative operations outside MCP.
- Decide native subprocess protocol or WASM isolation, validate platform sandbox; no untrusted loading before review.
- Add YAML/Markdown/TSV/Textproto comparisons and optional model-aware token budgets; introduce static indexes only if measured.

## F3 — First real capability packages
Audit upstream revisions, licenses and tests before copying or porting. Start with Ponytail, Humanizer, and compatible existing Impeccable Rust components. Preserve source attribution and separate deterministic operations from semantic contracts. Add conformance fixtures and measure behavior against upstream.

## F4 — Expand
UI UX Pro Max, Hallmark, Diagram Design; then last30days/Scrapling, REA (authorized investigation), and Onyx (provider integration rather than a full platform rewrite). Reassess dependencies, redistribution rights and external services per package.
