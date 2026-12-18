# Follow-ups: TEST-2355

*   [P3] From diff review round 1: `docs/check-library-answers.md` A6 has no record of the macOS trial that a reader can follow, unlike the runner trial. Fix: add one line that says the trial crate was the same as the workflow's (Cargo.toml, rust-toolchain.toml, src/main.rs, tests/binary.rs), so that the macOS commands can be repeated.
*   [nit] From the code review: `docs/check-library-answers.md` A6 says the macOS and runner SHA-256 sums differ because the trial does not set `--remap-path-prefix`, but no run tested that cause. Fix: in CL0 task 11, compare a macOS build and a Linux build with the remap flags, besides the two-folder build, and state the cause in A6 from that run.
