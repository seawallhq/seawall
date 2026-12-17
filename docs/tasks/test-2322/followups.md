# Follow-ups: TEST-2322

*   Spec review round 1, [P2]: check the `ring`-only `russh` client against OpenSSH in a `debian:13` container with the forced command of `helper/install.md` section 5 and a stub helper, if the range test comes late.
*   Spec review round 1, [P3]: give the record lines of one `scope_check` request for every target one `corr` value, so that they tie to their request.
*   Diff review round 1, [P2]: write the algorithm lists that the `russh` build offers (key exchange, ciphers, MACs, host key type) next to the `[⚠️ UNVERIFIED]` interop item, so the range-test task checks each one.
*   Diff review round 1, [P3]: `closed_port()` in `crates/gateway/tests/gateway_tests.rs` drops its listener before the gateway connects, so another process can take the port. Keep the listener alive or use a port that refuses.
