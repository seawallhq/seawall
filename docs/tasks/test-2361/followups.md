# Follow-ups: TEST-2361

*   [P3] From spec review round 1, for task 9: the comment "Installs the channel and components of rust-toolchain.toml." above `rustup toolchain install` in `.github/workflows/ci.yml` and `.github/workflows/integration.yml` leaves out the targets, which `rust-toolchain.toml` lists from this task on. Fix: say "channel, components and targets" in both comments when task 9 edits the workflows.
*   [P3] From spec review round 2, for task 8: after task 7, `helper/` holds `SHA256SUMS` and `SHA256SUMS.previous`, but the "Files" list of `helper/README.md` does not name them. Fix: list both files when task 8 rewrites that README.
*   [P3] From diff review round 1: `crates/xtask/README.md`, "helper-build", says "When both lines match but the file holds more", but the message also covers swapped lines, a missing final newline and CRLF line ends. Fix: say "When both lines are present but the file is not exactly those two lines in order".
*   [P3] From diff review round 1: A6 of `docs/check-library-answers.md`, "The helper's bytes on each host", leaves `linux-raw-sys` out of its list of crates. Fix: put `linux-raw-sys` in the group it belongs to.
