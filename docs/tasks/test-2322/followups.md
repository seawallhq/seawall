# Follow-ups: TEST-2322

*   Spec review round 1, [P2]: check the `ring`-only `russh` client against OpenSSH in a `debian:13` container with the forced command of `helper/install.md` section 5 and a stub helper, if the range test comes late.
*   Spec review round 1, [P3]: give the record lines of one `scope_check` request for every target one `corr` value, so that they tie to their request.
*   Diff review round 1, [P2]: write the algorithm lists that the `russh` build offers (key exchange, ciphers, MACs, host key type) next to the `[⚠️ UNVERIFIED]` interop item, so the range-test task checks each one.
*   Diff review round 1, [P3]: `closed_port()` in `crates/gateway/tests/gateway_tests.rs` drops its listener before the gateway connects, so another process can take the port. Keep the listener alive or use a port that refuses.
*   Diff review round 2, [P3]: `.gitleaksignore` line 3 ignores a finding in commit `bbcef8c`, which only the task branch holds. After a squash merge the line is dead on `main`. Say so in its comment, or drop it in a later cleanup.
*   Diff review round 2, [P3]: `.gitleaks.toml` line 10 allowlists `(^|/)target/`, which also hides a tracked folder such as `crates/x/src/target/`. Anchor it to `^target/`.
*   Diff review round 2, [P3]: `crates/gateway/src/scope.rs` `parse` records `e.message()` without the line and column. Add the line number from `e.span()` to the `scope_file_invalid` record.
*   Diff review round 2, [P3]: `crates/gateway/src/read.rs` `inspect` records a server that sends its exit status but never closes the channel as `unreachable` after the 30-second timeout. Once the command has started, map the call timeout to `helper_failed`.
