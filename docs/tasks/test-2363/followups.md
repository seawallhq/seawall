# Follow-ups: TEST-2363

*   [P2] From spec review round 1, carried from TEST-2361: the comment "Installs the channel and components of rust-toolchain.toml." above `rustup toolchain install` in `.github/workflows/ci.yml` leaves out the targets. This task fixes the copy in `integration.yml` only. Fix: say "channel, components and targets" in `ci.yml` when a task next edits that workflow.
