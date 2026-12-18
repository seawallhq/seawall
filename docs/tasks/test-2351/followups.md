# Follow-ups: TEST-2351

*   [P3] From diff review round 1: the module comment of crates/gateway/src/main.rs, line 5, says "every request writes one or more record lines", but a request whose record write fails answers `record_failed` and can write no line. Fix: "every request writes one or more record lines through the `evidence` crate, or answers that the record failed".
