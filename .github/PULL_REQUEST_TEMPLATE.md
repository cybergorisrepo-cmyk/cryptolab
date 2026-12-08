## Summary

<!-- What does this PR change, and why? Link issues, e.g. "Closes #12". -->

## Type of change

- [ ] Bug fix
- [ ] New feature / new tab / new attack demo
- [ ] Notebook function or Emulator instruction / template / challenge
- [ ] Threat Map entry (sources linked below)
- [ ] Documentation / teaching material / translation
- [ ] Refactor, tooling, CI or dependencies

## Checklist

**Quality gates** (the same checks CI runs — see [DEVELOPMENT.md](../docs/DEVELOPMENT.md))

- [ ] `cargo fmt --all` has been run
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace --all-targets` passes; new core logic has unit tests (known answers + error cases)
- [ ] New parsers / user-input paths are covered by the proptest fuzz tests where it makes sense
- [ ] No `unwrap()` / `expect()` / panics on user input or file I/O; errors are shown in the UI
- [ ] Long computations run on a background thread and don't freeze the UI
- [ ] Core math lives in `cryptolab-core` (no GUI code there); no `unsafe`

**Safety labelling** ([ADR 0006](../docs/adr/0006-experimental-labelling-policy.md))

- [ ] Every toy or user-designed construction shows **EXPERIMENTAL — educational only, not for production**
- [ ] Nothing presents homemade crypto as secure; vetted alternatives are named where it makes sense
- [ ] Real algorithms come from established, reviewed crates

**Docs**

- [ ] User-facing changes are documented (USER_GUIDE, NOTEBOOK / EMULATOR reference, FAQ, primer as relevant)
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] New dependencies are justified below and pass `cargo deny check`

## Screenshots (UI changes)

<!-- Before/after screenshots, ideally in both the dark and the light theme
     (scripts/screenshot.sh <tab> out.png, or SHOT_ARGS=--light). -->

## Notes for reviewers

<!-- Anything tricky, open questions, sources for Threat Map entries, new dependencies. -->
