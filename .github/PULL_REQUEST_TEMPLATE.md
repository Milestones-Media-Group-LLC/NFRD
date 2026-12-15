## Summary

<!-- Describe what changed and why. -->

## Verification

- Exact tested SHA: `<sha>`
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --locked` (`--all-features` and `--no-default-features`)
- [ ] `cargo test --locked` (`--all-features`, `--no-default-features`, `--features ast`)
- [ ] `cargo run --locked -p nfrd -- audit` and `doctor`
- [ ] `python3 tests/mcp_smoke.py target/release/nfrd`

## Security & Invariant Checklist

- [ ] No `unsafe` code introduced
- [ ] New capabilities/rules include both benign and adversarial test fixtures
- [ ] No weakening of scanner gates, closed schemas, or bounded limits
