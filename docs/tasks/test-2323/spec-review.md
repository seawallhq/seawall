# Spec review: TEST-2323

## Round 1

[P1] Decisions, `scope check` JSON output, and Change targets, the "Record" edit: the checklist says that with `--json` "standard output is exactly one JSON object on one line, with `ok`, `error`, `detail`, the fields of the command, and `fingerprint` (the 64 hex or null)", and the planned "Tamper evidence" text says that `--json` gives the key `fingerprint`. The `scope check` decision then says the JSON output is "the gateway's response object as it came". Those two rules disagree. The gateway's `record_failed` response is `{"ok":false,"error":"record_failed"}` with no `fingerprint` key ("Processes on the tool's machine"), and its `ok` true response has no `error` or `detail` key. So in exactly the case where the fingerprint is unknown, `seawall --json scope check` prints an object with no `fingerprint` key, which breaks the acceptance criterion "every command ... ends by printing the latest fingerprint" for a JSON consumer and breaks the design text that this task adds. The test plan does not catch it, because it checks only that "standard output is the response object". Fix: print the gateway's object with any missing `error`, `detail` and `fingerprint` keys added as `null`, and change nothing else in it. Add a `--json` test of the `record_failed` response that checks `"fingerprint":null`, and one of an `ok` true response that checks `"error":null`.

[P2] `scope check`, `bad_response`: the checklist calls a response `bad_response` when "a fingerprint ... is not 64 lower-case hex". It does not say what happens to an `ok` true response with no `fingerprint` key, or with a `targets` value that is not an array of objects with string `target` and `state`. As written, such a response could print `fingerprint: unknown` and exit 0. Fix: say that `ok` true needs a valid `fingerprint` and a well-formed `targets` list, otherwise `bad_response`, and that only `ok` false may leave out `fingerprint`. Add one unit case for each.

[P2] `evidence anchor`: `<file>.tmp` is "created new". After a crash between the create and the rename, the stale `.tmp` file makes every later `evidence anchor <file>` fail until someone removes it by hand. Fix: remove a leftover `<file>.tmp` first, or create it with truncate instead of `O_EXCL`. Then sync the parent folder after the rename so that the new anchor survives a power loss.

[P2] `init` rollback has no test. The only failing `init` case, an unknown `--executor-user`, fails at the user lookup before anything is created, so the "removes what this run created, in reverse order" path never runs in a test. Fix: add a case that fails after the keys exist, for example an `--etc` folder that the test makes read-only (mode 0500) so that the write of `<etc>/installation` fails. Check that `<keys>/gw`, `<keys>/exec` and the `.pub` files are gone and that a rerun with a writable `--etc` succeeds. Skip the case when the test runs as root, where the mode does not stop the write.

[P2] Test plan, the `[⚠️ UNVERIFIED]` Linux item: the claim is that `fchown` to the caller's own user and primary group works without root. A `rust:1.100.1` container runs as root by default, so the planned container check does not settle that claim. Fix: run the container with `--user "$(id -u):$(id -g)"` and a writable `HOME` and `CARGO_HOME`, or record that the CI job, which runs as a non-root user, settles it. Also check that the image has `python3` for the anchor test before you count the run as a pass.

[P2] `init` exit code: the checklist does not say what `init` exits with when the keys and the identifier were written but the record folder exists and does not verify, so the fingerprint is `unknown`. Fix: say that `init` exits 0 and prints `fingerprint: unknown` (or exits 1 without a rollback), and test that case.

### Triage

*   [1] [P1] PROPOSE FIX. Confirmed: "Processes on the tool's machine" gives `record_failed` with no `fingerprint` key, so "the response object as it came" breaks the `--json` rule. The `scope check` JSON decision now adds any missing `error`, `detail` and `fingerprint` key as `null` and changes nothing else. A unit case and a `cli_tests.rs` case check `"fingerprint":null` for `record_failed` and `"error":null` for an `ok` true response.
*   [2] [P2] PROPOSE FIX, trivial. The `bad_response` decision now requires a 64-hex `fingerprint` and a well-formed `targets` array for `ok` true, a string `error` for `ok` false, and lets only `ok` false leave out `fingerprint`. Unit cases added for each.
*   [3] [P2] PROPOSE FIX, trivial. `evidence anchor` now removes a leftover `<file>.tmp` first and syncs the parent folder after the rename. A test case for a leftover `.tmp` added.
*   [4] [P2] PROPOSE FIX, trivial. A rollback case with a read-only `--etc` (mode 0500), skipped as root, added to `cli_tests.rs`.
*   [5] [P2] PROPOSE FIX, trivial. The Linux container check runs as a non-root user with a writable `HOME` and `CARGO_HOME`, and counts only when `python3` is present.
*   [6] [P2] PROPOSE FIX, trivial. `init` with a record that does not verify keeps what it wrote, prints `fingerprint: unknown` and exits 0. A test case added.

Final verdict: findings 1 P1, 5 P2

## Round 2

[✅ LGTM]

[P2] Decisions, `scope check`, `bad_response`: the gateway answers every `clean` target with `"reason":null` (crates/gateway/src/main.rs, the `results.push(json!({... "reason": reason ...}))` of `scope_check`, where `reason` is an `Option`), as the design's `"reason":<reason or null>` says. The checklist's rule "a string `reason` when there is one" can be read as "a `reason` key must hold a string", which would turn every clean answer of the real gateway into `bad_response`. Fix: say that `reason` is a string, null or missing, and that each target item may carry a `fingerprint` of 64 lower-case hex. Add a unit-test case of an `ok` true response whose clean target has `"reason":null` and its own `fingerprint`, the exact shape the gateway sends, and use that shape in the fake gateway of the `cli_tests.rs` "all targets `clean`" case.

[P3] Decisions, `scope check` read timeout: the 660 seconds rest on a "design size" of 20 targets, but the scope file has no limit on the number of targets. With a larger scope, the CLI reports `gateway_unreachable` while the gateway goes on checking and writing record lines. Fix: either state the 20-target assumption next to the timeout in the design's section 7, or make the `detail` of a read timeout say that the gateway may still be checking and that `evidence verify` shows the record.

### Triage

*   [1] [P2] PROPOSE FIX, trivial. Confirmed: the gateway's `scope_check` sends `"reason":null` for a clean target and a `fingerprint` on each item. The `bad_response` decision now accepts a `reason` that is a string, null or missing, and an item `fingerprint` of 64 lower-case hex. A unit case and the `cli_tests.rs` "all targets `clean`" case use that exact shape.
*   [2] [P3] Deferred to followups.md: the 660-second read timeout rests on 20 targets, while the scope file has no limit.

Final verdict: LGTM
