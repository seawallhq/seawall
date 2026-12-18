# Follow-ups: TEST-2337

*   [P2] From diff review round 1: crates/checks/README.md line 9 holds both bullets of "## Files" on one line, so they render as one list item. Fix: put a line break before "*   [tests/format_tests.rs]".
*   [P3] From diff review round 1: `valid_debian_version` in crates/checks/src/lib.rs checks the epoch with `e.parse::<u32>()`, which accepts a leading `+` (`+1:2.0`), though deb-version(7) allows digits only. Fix: also require `e.bytes().all(|c| c.is_ascii_digit())`, and add `"+1:1.0"` to the `bad` list of the `debian_version_forms` unit test.
*   [P3] From diff review round 2: `StepType::repairs` in crates/checks/src/lib.rs accepts `non-local firewall=restricted` as a `firewall_restrict_port` finding, but the design's "Check files" bullet does not say why a restricted port is a finding, while `apply` counts `restricted` as a successful result. Fix: add one sentence to that bullet that says why (for example, to narrow an existing source list).
