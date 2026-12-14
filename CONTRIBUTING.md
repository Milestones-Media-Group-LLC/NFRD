# Contributing to NFRD

Thank you for your interest in contributing to NFRD.

## Core Invariants

Before opening a pull request, review `AGENTS.md`, `SECURITY.md`, and `docs/architecture.md`. Every change must preserve the following invariants:

- The workspace forbids unsafe Rust via `#![forbid(unsafe_code)]`.
- Domain logic belongs in `crates/nfrd-core`, while `crates/nfrd` and `crates/nfrd/src/mcp.rs` remain thin projections over core.
- Both crates must build and pass tests under `--no-default-features`, `--features ast`, and `--all-features`.
- Scanner admission, bounded limits, and closed Draft 2020-12 JSON schemas (`additionalProperties: false`) must never be weakened, and findings must never echo raw untrusted input.
- The MCP server stays read-only within the bounded tool schema budget (`< 4,096` bytes combined).
- Workspace configuration (`.nfrd/config.toml`) and memory stores remain strictly opt-in via `--workspace` or `--config`, with zero ambient CWD loading.

## Local Verification Gate

Run the full verification suite before submitting a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked -p nfrd-core --all-targets --no-default-features -- -D warnings
cargo clippy --locked -p nfrd --all-targets --no-default-features -- -D warnings
cargo test --locked --workspace --all-features
cargo test --locked -p nfrd-core --no-default-features
cargo test --locked -p nfrd --no-default-features
cargo test --locked -p nfrd-core --no-default-features --features ast
cargo build --locked --release -p nfrd
cargo run --locked -p nfrd -- audit
cargo run --locked -p nfrd -- doctor
python3 tests/mcp_smoke.py target/release/nfrd
```

## Pull Request Guidelines

Target the `integration` branch using Conventional Commit messages (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`). Include both benign and adversarial test fixtures for any new scanner rule, capability, schema, or parser change, and report the exact verified commit SHA in your PR description.

## Licensing

By contributing to NFRD, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
