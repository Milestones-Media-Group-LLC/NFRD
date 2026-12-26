# ADR: Agent-Enhanced, Not Driven Harness & Unified LLM Routing Directory

Status: Accepted (2026-12-25).

Related: [`adr-token-economy.md`](adr-token-economy.md), [`adr-learning-memory.md`](adr-learning-memory.md), [`adr-code-mode-proxy.md`](adr-code-mode-proxy.md), [`roadmap.md`](roadmap.md).

## Context

`NFRD` enforces hard byte/token ceilings (`TokenBudget`, `ProjectionTier`), session hydration deduplication (`HydrationLedger`), quarantine-gated learning memory (`.nfrd/proposed.toml` to `.nfrd/memory.toml`), compiled AST/prose/design audits, and F4 stdio MCP schema collapsing (9-tool read-only surface: `< 4 KiB` combined input schemas, ~`5.5 KiB` full `tools/list` response with descriptions).

Two gaps remained for disciplined multi-session token investment:

1. **No canonical cross-service routing directory:** When a workspace opts in to limited LLM assistance (such as distilling recurring trace friction into quarantined memory proposals or breaking a multi-failure spiral), different tools risk baking in vendor SDKs, hardcoding API keys, or bypassing locality/classification policies.
2. **No Streamable HTTP upstream transport or deterministic failure-loop detector:** `UpstreamTransport::StreamableHttp` existed in config validation (`nfrd-core::upstreams`), but runtime probing only supported `stdio` (`F4-stdio`), and repeated failing calls lacked a zero-token warning trailer.

## Decision

Adopt the **"Agent-Enhanced / Assisted, Not Driven"** doctrine and **Disciplined Token Investment** model across `NFRD` and its reusable `nfrd-llm` crate:

### 1. Deterministic Floor First (Tier 0), Opt-In Assist Second (Tier 1)

- **Tier 0 (always on, 0 LLM tokens):** Tree-sitter AST audits (`barberism`), prose/design audits, `HydrationLedger`, `FailureLoopTracker` (`[loop_warning]`), `TraceAggregator`, and F4 schema collapsing (`stdio` and opt-in `proxy-http`).
- **Tier 1 (strictly opt-in, disabled by default):** Only invoked when a deterministic gate justifies token spend (e.g., repeated failure churn or recurring friction across sessions). Every assisted response is treated as **untrusted input** and must pass closed JSON Schema validation, `NFRD-*` scanning, `IgnoreRules`, and explicit promotion (`memory promote`) before entering `.nfrd/memory.toml`.

### 2. Shared Public Contracts (`protos-public`)

`NFRD` adopts the public Apache-2.0 `mmg-public-proto` crate (`protos-public`, zero build-time `protoc`) for:

- `mmg.llm.v1`: Unified LLM routing directory (`LlmRoutesConfig`, `ProviderSpec`, `RouteRule`, `CircuitBreakerPolicy`).
- `mmg.trace.v1`: Vendor-neutral session trace envelopes (`TerminalEvent`, `ToolEvent`, `UsageEvent`, `SessionSummary`).
- `mmg.graph.v1`: Epistemic code-graph overlay contracts (`EdgeConfidence`, `EdgeCertainty`, `SemanticOverlay`).

### 3. Unified LLM Routing Directory (`crates/nfrd-llm`)

`crates/nfrd-llm` (`edition = "2021"`, `#![forbid(unsafe_code)]`) is a reusable, zero-SDK routing library composed behind a concrete `LlmRouter` struct and discriminated `DriverBackend` enum:

- **Fail-closed directory:** Unlisted `(service, capability)` pairs return `Denied(UnlistedCapability)`; disabled routes return `Disabled`.
- **Local vs Cloud & Data Classification:** `LocalityPolicy` (`local-only`, `local-first`, `cloud-allowed`) and `DataClass` (`public`, `internal`, `restricted`) filter `allowed_providers` deterministically.
- **No inline secrets:** Validation rejects inline secret patterns (`sk-`, `xai-`, `AIza`, `ghp_`, `github_pat_`, `Bearer `, `Basic `), enforces `https://` for cloud APIs and loopback-only `http://` for local APIs, and restricts credentials to env var names (`api_key_env`, `pass_env`).
- **First-class vendor coverage (via 2 thin feature-gated drivers):**
  - `driver-cli` (opt-in): Env-scrubbed, timeout-reaped, bounded-stdout subprocess runner supporting **Antigravity (`agy`)**, **Junie (`junie`)**, **Grok (`grok`)**, and **OpenAI (`codex`)**.
  - `driver-api` (opt-in): Pure-Rust TLS HTTP/JSON client (`ureq` with `rustls` and `redirects(0)`) covering **OpenAI API**, **Grok (xAI) API**, and **local OpenAI-compatible servers** (Ollama, vLLM, llama.cpp).
- **ROI Circuit Breaker:** `AssistCircuitBreaker` enforces hard ceilings on `max_tokens_per_call` (`<= 4096`), `max_calls_per_turn` (`<= 8`), and `max_spend_ratio_bps` (session spend ratio cap), falling back cleanly to `DossierOnly` or `Disabled`.

### 4. In-House Trace Normalization & F4 Streamable HTTP

- `nfrd-core::trace` normalizes **Antigravity**, **Grok**, **OpenAI (Codex)**, **Junie**, and canonical NDJSON logs strictly into `TraceEvent::{Terminal, Tool, Usage}` with zero prompt or thought reflection.
- Opt-in `proxy-http` implements `UpstreamTransport::StreamableHttp` (`UPSTREAM_HTTP_FOLLOW_REDIRECTS = false`, `PaginationGuard`, optional `auth_token_env` bearer forwarding without logging, and `NFRD-*` tool schema quarantine).

## Security & Architecture Invariants

- `--no-default-features` remains pure `std` in `nfrd-core`, `nfrd`, and `nfrd-llm` with zero network or subprocess code compiled.
- Zero ambient CWD loading: `--workspace <DIR>` or `--config <PATH>` remains mandatory.
- Exact 9-tool read-only stdio MCP surface (`< 4 KiB` combined input schemas; ~`5.5 KiB` full `tools/list` response with descriptions) is preserved; `distill`, `trace-report`, and `assist-dossier` stay strictly CLI-only.
