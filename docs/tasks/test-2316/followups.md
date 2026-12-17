# Follow-ups: TEST-2316

## From diff review round 2

*   [P2] Test the rollback path of `Writer::append` in `crates/evidence/src/writer.rs`. The failed-write test in `crates/evidence/tests/chain_tests.rs` fails at `fs::metadata`, before the file is opened, so no test reaches the `set_len` rollback or the `failed` flag. Add a `#[cfg(test)]` hook that makes `write_line` fail after `write_all`, then a unit test in `writer.rs` that checks three things: the file length is back to the length before the append, a retry gets the same `seq` and `prev`, and a failed rollback makes every later `append` return `Err` until `Writer::open` runs again.
