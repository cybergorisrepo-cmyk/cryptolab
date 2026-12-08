## Summary

<!-- What does this PR change, and why? Link related issues, e.g. "Closes #12". -->

## Type of change

- [ ] Bug fix
- [ ] New feature / new tab
- [ ] Documentation
- [ ] Refactor / tooling / CI

## Checklist

- [ ] `cargo fmt --all` has been run
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes, and new core logic has unit tests
- [ ] Core math lives in `cryptolab-core` (no GUI code there)
- [ ] Any toy / user-designed crypto is labeled **EXPERIMENTAL — educational only, not for production**, and nothing presents homemade crypto as secure
- [ ] Real algorithms come from established, reviewed crates
- [ ] No `unwrap()` / `expect()` on user input; long computations don't block the UI
- [ ] Docs updated if needed (README, docs/USER_GUIDE.md, CHANGELOG.md under *Unreleased*)

## Screenshots

<!-- For UI changes, before/after screenshots help a lot. -->
