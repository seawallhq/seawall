# Follow-ups: TEST-2363

*   [P2] From spec review round 1, carried from TEST-2361: the comment "Installs the channel and components of rust-toolchain.toml." above `rustup toolchain install` in `.github/workflows/ci.yml` leaves out the targets. This task fixes the copy in `integration.yml` only. Fix: say "channel, components and targets" in `ci.yml` when a task next edits that workflow.
*   [P3] From diff review round 2: AGENTS.md "The integration check" (line 77) says `scripts/tests/test_check_integration.sh` checks both steps "with stub range scripts", leaving out the stub `cargo` it puts first on PATH for the `helper-test` call. Fix: "with stub range scripts and a stub `cargo`".
*   [P3] From diff review round 2: the header comment of `scripts/tests/test_check_integration.sh` (lines 4-11) has two lines far over the ~95-column width of the rest and one cut short. Fix: rewrap the paragraph to that width.
