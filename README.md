# AgentKit (working name)

The Homebrew of agent contexts and toolkits. A binary-first, local-first Rust CLI and micro-MCP for self-discovering personas, policies, knowledge and executable skills. Git is for authoring; agents consume compiled capabilities, not copied skill directories.

## Status

Framework seed, not a released package manager. Original demonstration content only; no upstream ports. Rust compilation and MCP interoperability have not been verified in the authoring environment. CI is configured to build and test on three platforms. Generate and commit Cargo.lock on the first successful build, then enable locked CI and formatting/lint gates.

## Build and use

```sh
cargo build --release -p agentkit
./target/release/agentkit --enable engineering prime
./target/release/agentkit --enable engineering search "architect review"
./target/release/agentkit --enable engineering get arch --section approach
./target/release/agentkit --enable engineering links arch
./target/release/agentkit --enable engineering resolve arch rev --format yaml
./target/release/agentkit run core.text-metrics --input "Hello agent"
./target/release/agentkit status
```

The runtime defaults to core only. Compile without engineering or MCP via `cargo build -p agentkit --no-default-features`. Feature enablement is explicit per invocation/server session. There is no persistent package store yet.

Example MCP configuration (host-specific wrapper may vary):

```json
{"mcpServers":{"agentkit":{"command":"/absolute/path/to/agentkit","args":["--enable","engineering","serve","--stdio"]}}}
```

The server exposes nine tools: `prime`, `search`, `get`, `resolve`, `links`, `run`, `scan`, `extract`, `status`. `prime` explains discovery and emits a compact TSV shortcut index. `resolve` returns mandatory context with deterministic ordering and deduplication. Markdown, YAML and TSV are model-facing projections; JSON-RPC remains the MCP wire format. Budgets are currently bytes, not tokens. Section retrieval returns literal text.

A host may not call prime automatically. Keep a short project-specific AGENTS.md, or configure a startup hook. MCP is not a mechanism to override host policies.

## Security first

See [SECURITY.md](SECURITY.md) and [security architecture](docs/security-architecture.md). The same bounded native lexical scanner backs the CLI, MCP and built-in catalog admission. It does not execute inspected skills or certify safety. All compiled catalog models are checked at startup, even disabled ones.

```sh
agentkit scan < SKILL.md
agentkit audit
```

CLI scan exits 2 for findings or incomplete coverage. MCP scan accepts only literal text and reports its verdict; no file or network access. CI adds adversarial fixtures and a real stdio protocol smoke test. Rust tests and CI remain unexecuted in the authoring environment. Package signature verification, source AST analysis, semantic checks, transport limits and sandboxing remain future work.

## Graph-first infrastructure

See [graph architecture](docs/graph-architecture.md). A shared bounded graph kernel now drives catalog dependency validation and resolution, and a prototype modeled security data-flow analysis. `links` returns compact direct relations without hydrating full context. A closed extraction factory accepts literal Markdown (ATX heading hierarchy) and skill text (lexical findings from the shared scanner). Source AST extraction, workspace indexing, provenance-backed data-flow extraction and persistent snapshots are not implemented; the public scanner remains lexical. No Graphify upstream code is included. The graph kernel is always compiled, without new dependencies. Typed graph strategies drive dependency and path analysis; a bounded, renderer-neutral induced view provides a future UI boundary without exposing unrestricted topology.

```sh
agentkit extract --kind markdown < README.md
agentkit extract --kind skill-text < SKILL.md
```

Extraction returns bounded TSV with local node IDs, typed relationships, source line numbers and explicit partial coverage. It does not echo source snippets or execute code. A graph report is not a security verdict; use `scan` for the seed security gate. The adapters do not implement Graphify's full AST functionality or a complete Markdown parser.

## Development

- `crates/agentkit-core`: dependency-free domain, immutable registry, graph traversal, ranking, projections and a pure demonstration skill.
- `crates/agentkit`: CLI and optional official Rust MCP SDK adapter, sharing the core.
- `docs/architecture.md`: foundational decisions and invariants.
- `docs/roadmap.md`: staged package manager and upstream migration plan.

```sh
cargo test --workspace --all-features
cargo test -p agentkit --no-default-features
cargo fmt --all
cargo clippy --workspace --all-targets --all-features
```

No public license has been selected; maintainer decision required before distribution. No upstream code, assets or datasets included.
