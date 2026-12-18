# Follow-ups: TEST-2339

*   [P3] From diff review round 1: in crates/gateway/src/check_flow.rs, test `a_failed_read_gives_its_reason_and_detail`, the comment "guest is a finding, and the other accounts are unread" is wrong: the fake reads the other accounts, each read gives `cannot_read`, and the assertions on `admin` rely on that. Fix: say "the other accounts fail with cannot_read".
*   [P3] From diff review round 1: in crates/gateway/tests/gateway_tests.rs, `check_lines` checks only that each entry's `fingerprint` is a string and that the last one equals the chain head. Fix: assert that entry i carries the fingerprint of record line i, by the SHA-256 of each record line or the `prev` of the next line.
