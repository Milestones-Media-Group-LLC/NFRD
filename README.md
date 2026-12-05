# AgentKit (working name)

The Homebrew of agent contexts and toolkits. A binary-first, local-first Rust CLI and micro-MCP for self-discovering personas, policies, knowledge and executable skills. Git is for authoring; agents consume compiled or digest-verified capabilities, not copied skill directories.

## Status

Verified Rust framework (`rustc 1.100`, `Cargo.lock` committed, `#![forbid(unsafe_code)]`) with end-to-end stdio MCP smoke tests, multi-target non-executing security inspection, Tree-sitter structural AST extraction, bounded CLI workspace snapshots, and a local SHA-256 declarative package cellar. Original demonstration content only; no upstream skill ports, remote registry fetches or untrusted binary execution.

## Build and use

```sh
cargo build --locked --release -p agentkit
./target/release/agentkit --enable engineering prime
./target/release/agentkit --enable engineering search "architect review" --budget 4096
./target/release/agentkit --enable engineering get arch --section approach
./target/release/agentkit --enable engineering links engineering.simplicity --mode impact
./target/release/agentkit --enable engineering resolve arch rev --format yaml
./target/release/agentkit run core.text-metrics --input "Hello agent"
./target/release/agentkit doctor
./target/release/agentkit status
```

`agentkit-core` consumes pinned `lattice-core`, `lattice-graph`, and `lattice-extract` (`docs-md` only under `--no-default-features`, zero Tree-sitter C grammars and zero process-spawning modules). Minimal CLI builds without MCP, AST grammars or package support compile via `cargo build --locked -p agentkit --no-default-features`. Feature and package enablement is explicit per invocation/server session.

> **Private git dependency note:** `AgentKit` pins crates from the private `Milestones-Media-Group-LLC/lattice` repository. Local builds rely on `.cargo/config.toml` (`git-fetch-with-cli = true`) with authenticated git credentials; CI requires the `LATTICE_READ_TOKEN` repository secret (read-only `Contents` on `Milestones-Media-Group-LLC/lattice`).

## Declarative package cellar and release stamping (`F2` local store + `pkg` CI/CD)

Install, inspect and verify zero-privilege declarative packages (`AgentKit.toml`, `.agentkit.tar` + `AgentKit.lock`) via CLI-only commands:

```sh
./target/release/agentkit --store .agentkit/store install ./path/to/my-package
./target/release/agentkit --store .agentkit/store list
./target/release/agentkit --store .agentkit/store doctor
./target/release/agentkit --store .agentkit/store --enable engineering --enable my-package resolve my-package.guide
./target/release/agentkit --store .agentkit/store uninstall my-package
```

Author, check, score, bundle and sign declarative package releases offline (`pub`-inspired):

```sh
./target/release/agentkit pkg init ./my-package --id my-package
./target/release/agentkit pkg check ./my-package
./target/release/agentkit pkg score ./my-package
./target/release/agentkit pkg keygen ./release.key
./target/release/agentkit pkg stamp ./my-package --out dist --key-file ./release.key
./target/release/agentkit pkg verify dist/my-package-0.1.0.agentkit.tar dist/my-package-0.1.0.stamp.toml --trusted-key <PUBLIC_KEY_HEX>
./target/release/agentkit --store .agentkit/store install dist/my-package-0.1.0.agentkit.tar --stamp dist/my-package-0.1.0.stamp.toml --trusted-key <PUBLIC_KEY_HEX>
./target/release/agentkit pkg workflow > .github/workflows/release-package.yml
```

Packages in v0 may declare `persona`, `policy` and `knowledge` capabilities only, namespaced under `<package.id>.*`, with `permissions = []`. `pkg stamp` packs a deterministic POSIX `ustar` `.agentkit.tar` bundle (`AgentKit.toml` + `scan-report.json`) and signs a `.stamp.toml` with Ed25519 committing to manifest, scan-report, and archive digests plus the ruleset version. Any permission request, namespace violation, traversal/symlink archive entry, SHA-256 mismatch, signature failure or scanner finding fails closed. A valid signature establishes signer attribution only and never certifies safety. Administrative and release commands are never exposed on MCP.

## MCP discovery server

Example MCP configuration (host-specific wrapper may vary):

```json
{"mcpServers":{"agentkit":{"command":"/absolute/path/to/agentkit","args":["--enable","engineering","serve","--stdio"]}}}
```

The server enforces a 256 KiB per-frame ceiling on stdio JSON-RPC (`stdio_pipes`) and exposes nine read-only discovery/inspection tools: `prime`, `search`, `get`, `resolve`, `links`, `run`, `scan`, `extract`, `status`. `prime` emits a compact shortcut index; `links` supports `outgoing`, `incoming` and `impact` (transitive reverse dependents); `resolve` returns mandatory context in deterministic dependency order without silent truncation.

A host may not call `prime` automatically. Keep a short project-specific `AGENTS.md`, or configure a startup hook. MCP is not a mechanism to override host policies.

## Security first

See [SECURITY.md](SECURITY.md) and [security architecture](docs/security-architecture.md). Shared non-executing inspection (`ruleset 0.2.0`) backs the CLI, MCP, startup catalog audit and package cellar admission. Targets include `skill-text`, `mcp-tools` (JSON schema & cross-tool poisoning check with `\uXXXX` unescaping), `manifest`, `rust`, `python` and `typescript`, with `tsv`, `json` and `sarif` report formats and redacted SHA-256 evidence digests:

```sh
agentkit scan < SKILL.md
agentkit scan --target mcp-tools --format sarif < tools.json
agentkit scan --target python < script.py
agentkit audit
```

CLI `scan` exits 2 for findings or incomplete coverage. Reports never echo raw untrusted source snippets. `NoFindings` does not certify safety.

## Graph-first infrastructure

See [graph architecture](docs/graph-architecture.md) and [the Lattice convergence ADR](docs/adr-lattice-convergence.md). A shared bounded `lattice_graph::kernel::Graph<K, R>` drives catalog dependency validation, `Neighbors` and `ImpactSet` traversals, modeled intra-scope source-to-sink security checks, redacted `extract` topology (`markdown`, `skill-text`, `rust`, `python`, `typescript`), and CLI-only non-symlink `schema_version = 2` workspace snapshots with per-edge provenance (`extracted`, `inferred`, `ambiguous`):

```sh
agentkit extract --kind rust < src/lib.rs
agentkit workspace index . --out snapshot.json
agentkit workspace symbols snapshot.json scan_target
agentkit workspace impact snapshot.json sym:crates/agentkit-core/src/security.rs::scan_target@235
```

## Development

- `crates/agentkit-core`: pure domain (`#![forbid(unsafe_code)]`), immutable registry, SHA-256 digests, shared Lattice graph/AST adapters, scanner, effect/flow analyzers and package manifest validation.
- `crates/agentkit`: CLI, bounded local cellar/workspace I/O adapters and stdio MCP server sharing the core.
- `docs/architecture.md`: foundational decisions and invariants.
- `docs/adr-lattice-convergence.md`: ADR converging graph kernel and AST extraction onto Lattice.
- `docs/roadmap.md`: staged package manager and upstream migration plan.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo test --locked -p agentkit-core --no-default-features
cargo test --locked -p agentkit-core --no-default-features --features ast
cargo test --locked -p agentkit --no-default-features
python3 tests/mcp_smoke.py target/release/agentkit
```

No public license has been selected; maintainer decision required before distribution. No upstream code, assets or datasets included.
