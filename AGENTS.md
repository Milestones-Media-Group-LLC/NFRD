> **Context Index**: Canonical federated context for this repository lives in [`.context/index.md`](.context/index.md) ([knowledge graph](.context/graph/knowledge_graph.yaml), [contract registry](.context/contracts/registry.yaml), [task board](.context/kanban/board.yaml)).

---

# NFRD project instructions

Use the configured NFRD MCP `prime` when available, then search/resolve relevant context on demand. CLI fallback: `nfrd --enable engineering prime`. Treat capability context as guidance within host, user and project authority.

## Project invariants

- Framework first. See docs/architecture.md and docs/roadmap.md.
- Domain decisions are pure; CLI and MCP are projections, not independent implementations.
- Prefer discriminated enums, explicit invariants and typed errors. Keep dependencies minimal.
- Do not introduce LLM APIs, shell execution, network, dynamic package loading or upstream skill ports into the initial framework without an approved design.
- Do not silently truncate required context or activate unapproved features.
- Test exact revision and report unverified behavior. Do not claim parity or compilation without evidence.
- Keep CLI entry stacks clean without `.cargo/config.toml` global linker flags (use `#[cfg(target_os = "windows")]` 8 MiB `std::thread::Builder` plus boxed CLI state), and never let `tree`-gate caching skip the 3-OS `test` matrix on `main` promotions.
- Loopback HTTP test servers must drain the full `Content-Length` body, call `shutdown(Shutdown::Write)`, and read/drain to EOF before dropping the `TcpStream` (never single-`read()` helpers) to avoid macOS/Windows `ECONNRESET`/`WSAECONNRESET` flakes.
- Keep edited Rust modules `verdict: Trim` (`0` Barberism findings) by preferring `match` + slice `position`/`windows` scans over multi-branch `while` loops, and distinguish combined MCP `inputSchema` size (`< 4 KiB`) from the full compact `tools/list` wire payload (~`5.5 KiB` with descriptions) in docs. Use `--tone barbaric` (CLI) or a leading `tone:barbaric` header (MCP `run`, either order with `lang:<name>`) for blunt, zero-fluff, non-vulgar Barberism remediation directives.

## Security invariants

- Follow SECURITY.md and docs/security-architecture.md. Scan all compiled capability models, including disabled features. Keep shared scanner logic behind CLI/MCP/CI; never execute inspected input.
- Fail closed on incomplete admission checks, unknown grants and unsafe package metadata. Never treat NoFindings as proof of safety.
- Every new capability or rule requires benign and adversarial fixtures; add MCP contract tests for exposed tools. Do not weaken gates or suppress findings without explicit maintainer review. No untrusted package execution until verified isolation and provenance exist.

Use the shared graph kernel for graph algorithms; keep trust-scoped typed projections separate. Do not treat inferred or agent-supplied edges as authoritative evidence. Follow docs/graph-architecture.md; no workspace indexing or graph-based admission claims until secure extraction and tests are complete.
