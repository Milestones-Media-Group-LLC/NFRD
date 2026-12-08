<p align="center">
  <img src="assets/branding/banner-dark.svg" alt="NFRD — Intelligence, engineered. Capability infrastructure for AI agents." width="100%">
</p>

# NFRD

**Intelligence, engineered.** NFRD (pronounced *inferred*) is local-first, security-first capability infrastructure for AI agents. Think Homebrew for agent context and toolkits, with graph-driven discovery and inspectable dependencies built in.

Instead of copying skill directories or stuffing every instruction into a prompt, author reusable capabilities, discover relevant context on demand, and resolve required dependencies deterministically through a native Rust CLI or lightweight stdio MCP server.

**Developer preview · Rust-native · Powered by Lattice**

[Quick start](#quick-start) · [Technical guide](docs/usage.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Roadmap](docs/roadmap.md)

## Discover. Resolve. Verify. Equip.

| | What NFRD provides |
| --- | --- |
| **Discover** | Search personas, policies, knowledge and built-in skills; follow graph relationships and inspect impact. |
| **Resolve** | Hydrate required context in deterministic dependency order, subject to explicit byte budgets and enablement. |
| **Verify** | Inspect skills, MCP tool schemas, manifests and source without executing inspected inputs; verify digests and signed static indexes. |
| **Equip** | Deliver capabilities through a local CLI or bounded stdio MCP session, independent of any particular LLM vendor. |

## Architecture

<p align="center">
  <img src="assets/branding/architecture.svg" alt="NFRD capability infrastructure architecture: authored context and local packages pass through inspection, dependency resolution and verification, then reach the CLI and stdio MCP." width="100%">
</p>

NFRD separates authoring, package administration and agent-facing discovery. The pure Rust core shares graph and extraction infrastructure with Lattice; the CLI and MCP server are projections of that core, not separate implementations. Administrative package commands are CLI-only.

## Quick start

This repository is a developer preview, not a public package release. The build requires authenticated access to the pinned private Lattice Git repository.

```sh
cargo build --locked --release -p nfrd
./target/release/nfrd --enable engineering prime
./target/release/nfrd --enable engineering search "architect review" --budget 4096
./target/release/nfrd --enable engineering resolve arch rev --format yaml
./target/release/nfrd doctor
```

Once `nfrd` is on your PATH, you can optionally add `alias nf='nfrd'` to your shell configuration (PowerShell: `Set-Alias nf nfrd`). Check for an existing `nf` command first.

### Inspect before trusting

```sh
nfrd scan < SKILL.md
nfrd scan --target mcp-tools --format sarif < tools.json
nfrd audit
```

A clean scan is not a safety certificate. A valid signature attributes an artifact to its signer; it does not establish that the artifact is safe.

### Connect your agent

```json
{
  "mcpServers": {
    "nfrd": {
      "command": "/absolute/path/to/nfrd",
      "args": ["--enable", "engineering", "serve", "--stdio"]
    }
  }
}
```

The exact configuration wrapper depends on the host. A short project-specific `AGENTS.md` or startup hook can direct the host to discover capabilities with `prime`. NFRD does not override host policies.

## What's available today

The current framework includes bounded graph discovery and extraction, CLI workspace snapshots, non-executing security inspection, a local declarative package cellar, bounded SemVer dependency resolution, rollback history, offline threshold-signed static indexes, anti-rollback registry pins, and explicit workspace session configuration.

Packages are currently zero-privilege declarative personas, policies and knowledge. Built-in executable skills are separately compiled and explicitly enabled. Remote HTTP registry fetching and untrusted binary/WASM execution are not supported. No quantitative performance or token-savings claims are made without measured evidence.

For installation, package authoring, signed indexes, schemas, graph commands, MCP contracts and development tests, see the **[complete technical usage guide](docs/usage.md)**.

## Project status

NFRD was previously named AgentKit. Existing v1 package filenames, schema identifiers, signing domains and cellar paths are intentionally retained for compatibility; see the [technical guide](docs/usage.md#naming-and-compatibility).

The repository is private and no public license has been selected. Public distribution remains subject to a maintainer licensing decision and dependency-access readiness.

---

**NFRD — Discover. Resolve. Verify. Equip.**  
A Milestones Media Group project.
