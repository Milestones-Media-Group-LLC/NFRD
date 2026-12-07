# Third-Party Notices & Attributions

AgentKit includes original clean-room Rust implementations and concise steering policies
inspired by open-source skills and grammar crates:

1. **Humanizer (`writing.humanizer` / `writing.humanizer.analyze`)**
   - Inspiration: `blader/humanizer` (MIT License) and Wikipedia's
     "Wikipedia:Signs of AI writing" guide (CC BY-SA 4.0).
   - Implementation: Clean-room compiled Rust rule engine and rhythm detector in
     `crates/agentkit-core/src/skills/humanizer.rs`, paired with concise policy prose.

2. **Barberism (`barberism.*`)**
   - Inspiration: `DietrichGebert/ponytail` (MIT License) — high-signal minimal
     engineering and repo/PR audit discipline.
   - Implementation: Clean-room compiled Tree-sitter AST simplicity auditor and
     unified-diff scope auditor in `crates/agentkit-core/src/skills/barberism.rs`,
     plus repo-scale `lattice-graph` architecture checks in
     `crates/agentkit-core/src/graph/workspace.rs`.

3. **Tree-sitter HTML & CSS Grammars (via `lattice-extract`)**
   - `tree-sitter-html` (MIT License)
   - `tree-sitter-css` (MIT License)
