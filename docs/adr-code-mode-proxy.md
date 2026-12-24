# ADR: Transparent MCP Aggregation and Sandboxed Code Mode (F4–F5)

- Status: Proposed
- Date: 2026-12-14
- Related: `docs/adr-token-economy.md`, `docs/adr-learning-memory.md`, `docs/security-architecture.md`, `docs/roadmap.md`

## Context

Most AI coding hosts connect directly to multiple Model Context Protocol (MCP) servers (source control, issue trackers, databases, design systems, browser automation). Two structural bottlenecks emerge as soon as a workspace connects more than a handful of servers:

1. **Upfront tool-definition bloat.** Each upstream server registers dozens to hundreds of JSON schemas in `tools/list`. Loading every schema into the model context on turn one consumes tens to hundreds of thousands of tokens before the user asks a question.
2. **Model-driven ping-pong latency and context pollution.** When a workflow needs pagination, filtering, joins across two servers, or retries over twenty items, traditional MCP forces every intermediate payload through the LLM context window for another inference round-trip.

Recent industry architectures (including Cloudflare Code Mode and programmatic tool calling in Anthropic and Goose) demonstrate that collapsing large API surfaces into compact discovery plus sandboxed workflow execution cuts upfront tool overhead by orders of magnitude while keeping intermediate data out of the model context.

NFRD already satisfies half of this model:

- A constant, bounded stdio MCP surface (`9` read-only tools totaling `3,598` bytes, under the `4,096`-byte ceiling).
- Graph-driven discovery (`search`, `links`, `resolve`) with `TokenBudget`, `ProjectionTier`, and `HydrationLedger` deduplication.
- Non-executing `mcp-tools` schema scanning (`NFRD-*` rules) and verified `.nfrd/` workspace configuration.

What NFRD does not yet provide is aggregation of external upstream MCP servers and isolated local execution of multi-step tool workflows.

## Decision

Adopt a two-stage architecture (`F4` and `F5`) that extends NFRD into a local-first, vendor-neutral, security-screened programmatic tool runtime without weakening existing core invariants.

### Stage 1 (F4): Transparent MCP Aggregator and Schema Collapsing

NFRD acts as an opt-in local MCP aggregator configured explicitly in `.nfrd/config.toml` (never auto-discovered from CWD):

1. **Upstream registration.** Workspaces declare named upstream servers (stdio subprocess or Streamable HTTP endpoint) with explicit enablement and per-upstream byte/timeout ceilings.
2. **Zero-touch authentication transparency.** NFRD never terminates OAuth flows, parses bearer tokens, stores secrets, or logs credential headers. Authentication remains strictly end-to-end between the host environment or upstream transport and the target server.
3. **Mandatory schema admission.** Before any upstream tool enters NFRD's local discovery index, its `tools/list` metadata is screened by the shared `mcp-tools` security scanner. Poisoned descriptions, hidden Unicode/BiDi controls, or malformed schemas fail closed and are quarantined from discovery.
4. **Constant meta-tool footprint.** Upstream tools are not re-exported as raw top-level MCP tools. Agents discover upstream tools on demand through `search` and hydrate exact parameter schemas through `get` or `resolve` under `TokenBudget` and `HydrationLedger` deduplication, keeping the top-level MCP schema size constant regardless of upstream catalog size.

### Stage 2 (F5): Sandboxed Programmatic Execution ("Code Mode")

Once `F4` aggregation and admission gates are verified, NFRD introduces an opt-in, isolated workflow execution runtime for multi-step orchestration:

1. **Isolated sandbox runtime.** Workflow scripts execute inside a deterministic, memory-safe sandbox (evaluating a Wasmtime/WASI component isolate or an embedded JS/TS isolate) with zero ambient filesystem access, zero raw socket access, strict memory ceilings, instruction/CPU fuel limits, and hard wall-clock timeouts.
2. **Capability-gated bindings.** A sandboxed script receives typed bindings only for the compiled NFRD skills and `F4` upstream tools explicitly enabled and admitted for the current session. No implicit privilege escalation or arbitrary shell execution is permitted.
3. **Local data reduction.** Loops, pagination, conditional branches, joins, and field filtering execute locally inside the sandbox. Only the compact, byte-budgeted final projection returns to the model context.
4. **Strict separation of administrative mutations.** Local cellar management (`install`, `upgrade`, `rollback`, `pkg *`), workspace initialization (`init`), and memory promotion (`memory promote`) remain CLI-only and are never exposed as sandboxed bindings.

## Security and Architecture Invariants

- `#![forbid(unsafe_code)]` remains enforced across `nfrd-core` and `nfrd`.
- Domain policy, schema admission, capability projection, and budget accounting remain pure in `nfrd-core`; transport and sandbox adapters stay behind explicit feature flags (`--no-default-features` remains pure std).
- Neither `F4` nor `F5` is enabled by default; both require explicit workspace opt-in and feature flags.
- Upstream credentials and OAuth tokens are never written to `.nfrd/`, snapshots, memory stores, or diagnostic logs.
- **No-redirect Streamable HTTP policy (`UPSTREAM_HTTP_FOLLOW_REDIRECTS = false`):** Upstream Streamable HTTP requests must never follow HTTP redirects, preventing cross-origin leakage of `Authorization` or session headers.
- **Ambient environment scrubbing for stdio subprocesses (`should_scrub_ambient_env`):** Spawning a stdio upstream must scrub sensitive ambient host variables matching `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*CREDENTIAL*`, `AUTHORIZATION`, or `COOKIE`, forwarding only explicitly allowlisted `pass_env` entries plus safe baseline variables.
- **Private temp-file offloading for binary/media payloads (`OFFLOAD_MEDIA_BYTES`, `should_offload_media`):** Upstream `image/*`, `audio/*`, and oversized binary blobs (`>= OFFLOAD_MEDIA_BYTES`) must offload to mode `0600` temporary files instead of flooding model context with inline base64.
- **Bounded, cycle-checked `tools/list` pagination (`MAX_TOOLS_LIST_PAGES`, `PaginationGuard`):** Upstream `tools/list` traversal must reject empty cursors, repeated cursors (cycles), and responses exceeding `MAX_TOOLS_LIST_PAGES` pages.
- Every new proxy transport rule and sandbox boundary requires both benign and adversarial test fixtures (schema poisoning, resource exhaustion, infinite loops, memory bombs, escape attempts, and unauthorized tool invocation) before release admission.

## Consequences

- **Local-first and vendor-neutral.** Unlike cloud-hosted code-execution sandboxes tied to a single platform, NFRD runs locally as a single Rust binary across any MCP-compatible host (Claude, Gemini, Cursor, or local models) while integrating directly with Lattice code graphs and `.nfrd/` verified memory.
- **Staged complexity.** Shipping `F4` (transparent aggregation and schema collapsing) before `F5` (sandboxed execution) delivers immediate token savings and schema-poisoning defense without taking on runtime isolation risk prematurely.
- **Deferred persistent stdio daemons (`ponytail`).** Persistent stdio MCP daemon processes over `0600` Unix sockets are explicitly deferred until `F4` transport is implemented and measured cold-start latency justifies daemon lifecycle complexity.
- **Dependency discipline.** Sandbox runtime selection in `F5` will be evaluated against binary size, cross-platform build reliability (Linux, macOS, Windows), auditability, and `#![forbid(unsafe_code)]` compatibility before any crate is added to `Cargo.toml`.
