# Follow-ups: TEST-2356

*   [P3] From diff review round 1: `crates/protocol/src/args.rs` lines 29-31, `ArgError::Count` prints "takes 1 arguments, got 2". Fix: print "argument" when `expected == 1`, and update `errors_name_the_position_only` in `crates/protocol/tests/args_tests.rs` to match.
*   [P3] From diff review round 1: `crates/README.md`, the paragraph under the table says "The design sections are in docs/designs/seawall.md", which no longer holds for the `protocol/` row. Fix: "The design sections are in docs/designs/seawall.md, except where a row links another design."
