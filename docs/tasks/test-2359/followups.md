# Follow-ups: TEST-2359

*   [P2] From spec review round 1: `match_flags` in `crates/protocol/src/parse/sshd.rs` takes an `expand` callback that returns the texts of every match of a pattern, and `scan` checks the depth after the read. `ssh_scan` checks the depth first and reads and scans one file at a time, so with two errors the Rust helper can give another `cannot` reason than the shell. Fix: make the callback lazy, one file at a time, with the depth checked before the read.
*   [P3] From spec review round 1: `glob` in `crates/helper/src/fsops.rs` matches a backslash and a `[[:class:]]` form only literally, where dash's pathname expansion reads them as an escape and a character class. Fix: support both, and change the unit test that pins the literal reading.
