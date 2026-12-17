# Spec review: TEST-2322

## Round 1

[✅ LGTM]

Versions checked on crates.io on 2026-12-17: `russh` 0.66.2, `tokio` 1.54.2, `toml` 1.2.3+spec-1.1.0, `serde` 1.0.230, `sha2` 0.11.3 and `rand` 0.10.5 are each the newest stable release. The `russh` features `ring` and the `toml` features `std`, `parse` and `serde` exist in those versions. No rule 20 finding.

[P2] Decisions, "Scope file" and "Host-key pin": with `default-features = false, features = ["ring"]`, `russh` has no `key-ecdsa` and no `key-rsa`, so it negotiates only an `ssh-ed25519` host key. `PublicKey::from_openssh` still parses an `ecdsa-sha2-nistp256` or `ssh-rsa` line. An operator who pins the ECDSA or RSA key of a target, for example the first line of `ssh-keyscan` or `/etc/ssh/ssh_host_ecdsa_key.pub`, gets `host_key_mismatch` on every check. The record then says that the host key changed, which reads like an attack, and the SHA-256 fingerprints do not show the algorithm. Fix: make a `host_key` that is not `ssh-ed25519` a scope file error with a detail that names the algorithm, and add that case to the unit tests of `scope.rs`.

[P2] "Checked on 2026-12-17", the `ring` back end: the claim that a ring-only `russh` client agrees on key exchange, cipher and host key with OpenSSH on Debian 13 and Ubuntu 24.04 was tested only against a `russh` server. It is an external contract without a tag, and the range test that would show it is excluded. The Docker step already planned can check it cheaply: start `sshd` in a `debian:13` container with the forced command of `helper/install.md` section 5 and a stub helper, and run one `inspect helper_checksum` from the Linux test run. Either do that or tag the claim `[⚠️ UNVERIFIED]`.

[P2] Decisions, "Outcomes and record lines": "Read key unreadable" gets `outputs` `{"reason":<that reason>}`, but the checklist names no reason string for it. The test plan has no case for a missing or unreadable read key either. Fix: name the reason, for example `read_key_invalid`, and add an integration case in which `--read-key` points to a missing file, the target is `check_failed` with that reason, and the test server sees no connection.

[P2] Decisions, "Runtime" and the 30-second timeout: `tokio` resolves a DNS name in `spawn_blocking`, and dropping a `Runtime` waits for its blocking tasks with no limit. A slow resolver can then hold the connection thread past the 30-second bound that `read.rs` promises. Fix: end each runtime with `shutdown_timeout` or `shutdown_background`, and say so in the decision.

[P2] Test plan, request shape: the decision "A `target` that is not a string is `malformed_request`" has no test. Fix: add `{"op":"scope_check","target":5}` to the integration cases. Expect `malformed_request`, one `refusal` line and no connection to the test server.

[P3] Decisions, `read.rs` exit mapping: through the forced command, a missing helper or permission rule makes `sudo -n` exit 1, so the result is `cannot_read` with the message from `sudo`, not a helper refusal. That is safe, because the target is `check_failed`, not `clean`. A note in the Messages bullet would help the operator read such a line.

[P3] Decisions, "Outcomes and record lines": a request for every target writes several lines with `corr` null. Giving them one `corr` value would tie them to their request. The design does not require it.

[P3] `crates/gateway/src/main.rs` change target: the doc comment of the module says that every request writes one record line and that no operation is built yet. Add it to the rule 18 updates together with the Messages bullet.

### Triage

1.  [P2] Only `ssh-ed25519` host keys with the `ring` build: PROPOSE FIX, applied to the checklist. A `host_key` of another type is a scope file error whose detail names the type, with a unit test for an `ecdsa-sha2-nistp256` line.
2.  [P2] The `ring` back end against OpenSSH is untested: PROPOSE FIX, applied to the checklist. The claim is in the test plan with an `[⚠️ UNVERIFIED]` tag, and the range test of a later task checks it. The `sshd` container check is in followups.md.
3.  [P2] No reason string for a bad read key: PROPOSE FIX, applied to the checklist. The reason is `read_key_invalid`, with an integration case for a missing read key and no connection.
4.  [P2] Runtime drop can wait on a slow DNS lookup: PROPOSE FIX, applied to the checklist. The runtime ends with `shutdown_background`.
5.  [P2] No test for a `target` that is not a string: PROPOSE FIX, applied to the checklist. The integration cases have `{"op":"scope_check","target":5}`.
6.  [P3] `sudo -n` exit 1 reads as `cannot_read`: PROPOSE FIX, applied to the checklist. The Messages bullet of the design says so.
7.  [P3] One `corr` value for the lines of one request: not trivial, and the design does not require it. Written to followups.md.
8.  [P3] The module doc comment of `main.rs`: PROPOSE FIX, applied to the checklist. The `main.rs` change target updates it.

Final verdict: LGTM
