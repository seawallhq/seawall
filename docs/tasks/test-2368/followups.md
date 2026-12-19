# Follow-ups: TEST-2368

*   [P3] From code review: the `health check:` line that `seawall fix plan` prints for `ssh_reconnect` (`health_text` in crates/cli/src/commands/fix.rs, line 215) does not say that the checksum must be the one of the helper that ships with Seawall, while the docs/agents.md row of that line (line 260) does. Fix: add the sentence to `health_text` and to the expected lines in crates/cli/src/commands/fix.rs (line 475) and crates/cli/tests/cli_tests.rs (line 1131), or keep the docs/agents.md row to what the CLI prints.
