# Follow-ups: TEST-2322

*   Spec review round 1, [P2]: check the `ring`-only `russh` client against OpenSSH in a `debian:13` container with the forced command of `helper/install.md` section 5 and a stub helper, if the range test comes late.
*   Spec review round 1, [P3]: give the record lines of one `scope_check` request for every target one `corr` value, so that they tie to their request.
*   Diff review round 1, [P2]: write the algorithm lists that the `russh` build offers (key exchange, ciphers, MACs, host key type) next to the `[⚠️ UNVERIFIED]` interop item, so the range-test task checks each one.
*   Diff review round 1, [P3]: `closed_port()` in `crates/gateway/tests/gateway_tests.rs` drops its listener before the gateway connects, so another process can take the port. Keep the listener alive or use a port that refuses.
*   Diff review rounds 2 and 3, [P3]: the cipher-name entry in `.gitleaks.toml` (lines 14-21, which replaced `.gitleaksignore` in the code-review fix) matches only the line of commit `bbcef8c`, which only the task branch holds. After a squash merge the entry is dead on `main`. Say in its comment that it matters only before the merge, or drop it in a later cleanup.
*   Diff review round 2, [P3]: `.gitleaks.toml` line 10 allowlists `(^|/)target/`, which also hides a tracked folder such as `crates/x/src/target/`. Anchor it to `^target/`.
*   Diff review round 2, [P3]: `crates/gateway/src/scope.rs` `parse` records `e.message()` without the line and column. Add the line number from `e.span()` to the `scope_file_invalid` record.
*   Diff review round 2, [P3]: `crates/gateway/src/read.rs` `inspect` records a server that sends its exit status but never closes the channel as `unreachable` after the 30-second timeout. Once the command has started, map the call timeout to `helper_failed`.
*   Code review, nit: the comment on `HOST_KEY_TYPE` in `crates/gateway/src/scope.rs` says the client negotiates only `ssh-ed25519`, but `read::call` keeps russh's default host-key list. Set `preferred.key` to Ed25519 only in the client config, or correct the comment and the `Certificate` arm comment in `read.rs`.
*   Code review, nit: a full `scope_check` in `crates/gateway/src/main.rs` has no bound on its total time, up to 30 seconds for each target of a scope file of up to 1 MiB. Cap the number of targets or the total time of a request, or document the bound.
