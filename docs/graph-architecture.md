# ADR proposal: graph-first intelligence, security and retrieval

Status: graph kernel and catalog integration implemented in source; workspace extractors and package scanning planned. No upstream code copied. Inspiration: https://github.com/Graphify-Labs/graphify (upstream lists Apache-2.0 and MIT; audit applicable files and notices before reuse) and https://github.com/NVIDIA/SkillSpector. This is an independent implementation, not an official Graphify product.

## Decision

A shared, always-compiled graph kernel is infrastructure, not a user persona or feature package. Capability remains the addressable unit of agent intelligence; graph nodes/edges are representations of facts, not a new authority model. Keep distinct typed projections for compiled capability links, workspace structure, package dependencies and security evidence. Do not mix trusted catalog directives with repository or skill text. No external graph DB, embeddings, LLM or daemon required for structural extraction. Reuse algorithms, not trust.

The seed `Graph<K,R>` provides bounded adjacency, deterministic dependency closure and shortest typed path. The catalog uses it for admission checks and resolution. The `links` CLI/MCP query lists direct enabled, resolvable endpoints, with a hard byte budget. The security flow prototype uses the same kernel and separates call edges from data flow; it is a library analysis of supplied modeled facts, not a scanner of real source and not an admission signal yet. The existing text scanner is unchanged.

## Target workspace extraction pipeline (not implemented)

1. User-authorized workspace root and immutable revision or content manifest. Enumerate bounded regular files without following symlinks, escape paths, external imports or reading secrets; apply explicit ignore and size rules. No build, script or package execution. Treat archive contents, source, generated text and manifests as untrusted. Report skipped/unsupported files and parse errors.
2. Parse source via pinned Tree-sitter grammars; prioritize Rust and JS/TS, then Dart, Python and other upstream languages based on port needs. Extract declarations, scopes, imports, references, calls and source spans; resolve cross-file candidates conservatively. Tree-sitter is syntactic, not a full compiler/type checker. No invented edges for unresolved dynamic dispatch, reflection or generated code.
3. Produce typed graph facts: stable scoped symbol IDs, artifact digest, revision, byte spans, extractor version and derivation. Distinguish observed syntax, resolved structural links, inferred links and unresolved links. Facts remain untrusted even when an extractor is trusted. Store text separately; no raw code in a default graph response.
4. Construct immutable snapshots; atomically publish only completed graphs; incrementally replace facts originating in changed files, including invalidation of dependent resolution. Key cache by content, grammar/extractor/ruleset/config versions and scope. Readers pin snapshot identity. Missing or stale evidence is visible, never substituted silently. Graph limit errors must not become success.
5. Query bounded neighborhoods, paths, symbol definitions/references and impact sets using exact identifiers, aliases and fuzzy terms, with deterministic ranking and compact TSV/YAML/Markdown projections. Source snippets only via explicit authorized hydration. Include evidence pointers; check read grants both at index and query time. Query may never widen scope. Large workspace support needs measured scaling and partitioning beyond the seed kernel's 4096-node/32768-edge limits.

## Security extensions

Reuse structural extraction in skill inspection, catalog admission, CI, dependency analysis and native tool contracts. Model capability declarations separately from observed or inferred effects. Detect undeclared filesystem/network/process effects, potential source-to-sink flow, transitive dependencies and trust-domain crossings. Call edges alone cannot establish data flow. Inference is not proof. Start with audited AST patterns and explicit provenance; introduce language-specific conservative data-flow adapters and bounded interprocedural analysis later. Coverage status is independent of findings. Unresolved or unsupported code is not a clean verdict; require review or block under admission policy. Never treat an agent-supplied graph or scan result as trusted admission evidence. Existing `secret_to_network` is a testable kernel demonstration using numeric node IDs; it does not parse code, resolve aliases/sanitizers/control flow, or prove exploitability.

Threats to test: false/missing edges, stale snapshots, poisoning of extracted docs, identifier collisions, cycles, adversarial size/depth, symlink escapes, source disclosure, inferred-edge laundering, calls mistaken for taint, traversal beyond grants, and malicious grammar/input crashes. Keep optional semantic extraction behind explicit consent and isolate outputs from policy authority. Never execute inspected code to construct a graph. No sandbox claims until independently verified.

## API evolution

Keep existing prime/search/get/resolve/links/run/scan/status. Future workspace queries should use typed requests (`symbol`, `neighbors`, `path`, `impact`, `evidence`) with a pinned snapshot, scope, edge filter, result cap and byte/token budget; expose via a small graph tool or existing discovery projections after contract tests. Index creation and scope grants are user-controlled CLI/admin operations, not implicit MCP filesystem access.

## Verification and acceptance

Existing Rust CI runs the new kernel and security model tests in feature combinations; the stdio smoke suite exercises the new links tool and rejects path injection and disabled endpoints. Add parser parity fixtures with source spans, incremental-vs-full snapshot equivalence, mutation/adversarial tests, corpus-level security precision/recall, and cross-host tests before workspace graph exposure. Measure baseline raw-file search vs graph-first retrieval on identical commits/tasks/models: total input/output tokens (including tool schemas, calls, retries, cache behavior and index-generation cost), retrieval recall, task correctness, evidence accuracy, time, peak memory, binary size, and scanner false positives/negatives. Include tasks requiring raw source hydration and cases with missing edges. No claimed token savings until measured on representative repos. Benchmark Bullseye and SHAmen only with maintainer authorization and controlled local data.

## Implementation sequence

G0: shared graph kernel and catalog linkage query; modeled security path tests (this seed).
G1: bounded filesystem admission, Rust/JS/TS AST extraction and evidence contracts; parser and input fuzzing.
G2: deterministic symbol resolution, snapshot persistence, incremental invalidation and compact query projections.
G3: security effects and data-flow extraction, shared scanner/CI gates and package evidence verification; independent review before admission.
G4: Dart/Python and other adapters; semantic extraction only if justified; benchmark and scale before widening defaults.

## Strategy and factory boundaries

Implemented in the seed: a generic read-only `Strategy<K,R>` with typed associated output, used by catalog dependency resolution and modeled security paths. `InducedView` produces renderer-neutral topology from an explicitly pre-authorized node set and edge-type allowlist; it fails on limits or invalid IDs and never expands scope. The view is not a permission check or a security verdict. This is a library interface only; no raw graph view is exported to MCP. Graph storage and algorithms remain dependency-free and independent of the registry, MCP and rendering.

Future extraction strategies should map authorized artifact inputs to typed facts with source evidence and explicit coverage. An allowlisted factory selects a pinned built-in adapter using a discriminated artifact kind and configuration. No automatic loading of executable plugins or running repository scripts based on file extensions. Introduce the factory when at least two actual adapters exist; do not build a service locator or dynamic plugin framework prematurely. Separate extraction, analysis, projection, and layout/rendering strategies. Compile-time features may include optional extractors and rendering adapters; runtime permissions still govern access.

A future UI or diagram engine can consume the same scoped graph projection as the CLI and agent. Keep layout, visual encoding, viewport, selection and interaction state separate from canonical graph identity and evidence. UI-specific layouts may be layered, force-directed or hierarchical; rendering cannot modify facts or trust. Treat node labels as untrusted data and escape them at each output boundary. UI export must not expose hidden edges, denied nodes, or private metadata. No UI toolkit or graph renderer is included now.

## Implemented extraction adapters and CLI workspace snapshots

A closed `ArtifactKind` factory selects among `Markdown` (ATX heading hierarchy), `SkillText` (scanner findings), and — when compiled with feature `ast` — pinned Tree-sitter `Rust`, `Python` and `TypeScript` syntactic extractors (`MAX_AST_DEPTH = 256`, `MAX_AST_VISITED = 32768`, iterative cursor walk). Untrusted `extract` projections on CLI and MCP emit redacted symbol/effect fingerprints and line numbers without reflecting identifiers, titles, snippets or URLs.

`Graph<K, R>` now maintains both outgoing and incoming adjacency and supports `DependencyOrder`, `ShortestPath`, `InducedView`, `Neighbors` ($k$-hop bounded neighborhood) and `ImpactSet` (deterministic reverse-dependency/reverse-call closure). `links` supports `outgoing`, `incoming` and `impact` modes on enabled capabilities.

CLI-only `agentkit workspace index <root> --out <snapshot.json>` enumerates bounded regular files (`symlink_metadata`, no symlink following, sensitive credential filenames excluded), extracts scoped AST symbols/effects/unambiguous calls, and records a canonical SHA-256 snapshot digest verified before `workspace symbols|neighbors|impact|path` queries. Workspace filesystem indexing is never exposed on MCP, and incremental invalidation plus full interprocedural type/alias resolution remain future `G2`/`G3` work.
