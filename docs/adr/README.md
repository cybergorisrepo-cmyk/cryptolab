# Architecture Decision Records

This folder records the significant architectural decisions behind CryptoLab, in the
[MADR](https://adr.github.io/madr/) (Markdown Architectural Decision Records) format. Each record explains the
context, the options that were considered, the decision and its consequences, so future contributors know *why* the
project looks the way it does.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-rust-and-egui.md) | Use Rust with egui/eframe for a native desktop app | accepted |
| [0002](0002-core-app-crate-split.md) | Split the code into a GUI-free core crate and an app crate | accepted |
| [0003](0003-gnu-toolchain-on-windows.md) | Build Windows binaries with the GNU toolchain by default | accepted |
| [0004](0004-sandboxed-vm-for-user-algorithms.md) | Run user-designed algorithms in a sandboxed virtual machine | accepted |
| [0005](0005-forbid-unsafe-code.md) | Forbid `unsafe` code in CryptoLab's own crates | accepted |
| [0006](0006-experimental-labelling-policy.md) | Label every toy construction EXPERIMENTAL and point to vetted standards | accepted |

## Writing a new ADR

1. Copy the structure of an existing record into `NNNN-short-title.md` with the next free number.
2. Fill in the front matter (`status: proposed`, `date: YYYY-MM-DD`) and the sections: *Context and Problem
   Statement*, *Decision Drivers*, *Considered Options*, *Decision Outcome* (with *Consequences*), and optionally
   *Pros and Cons of the Options* and *More Information*.
3. Open a pull request; discuss it there. When merged, set `status: accepted`.
4. Never rewrite an accepted ADR's decision. If the decision changes, write a new ADR and set the old one's status to
   `superseded by NNNN`.
5. Add it to the table above.
