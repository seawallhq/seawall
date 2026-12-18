# Spec review: TEST-2350

## Round 1

[P1] Decisions "A failed health check" and change target `range/test-m2.sh`, case `health-fails` for `management-port-public`: the `gateway-port-health` build will not fail `tcp_connect` on the range. The planned forward `<address>:8080` is a QEMU user-mode (slirp) `hostfwd`. QEMU holds the listening socket on the host, so the host kernel completes the TCP handshake before slirp tries the guest at all. `health::tcp_connect` (crates/gateway/src/health.rs) passes as soon as `TcpStream::connect` returns and then drops the stream, so it passes whether the guest's nftables table accepts `10.0.2.2` or drops it. The flow then ends `applied`, not `reversed`, and the case fails on both planted targets. The checklist's blind spots cover the bind and the source address, but not this. Fix: drive the `health-fails` case of `management-port-public` with `gateway-ssh-health` too. The file's `health` list is `["ssh_reconnect", "tcp_connect"]`, so a 1 ms `ssh_reconnect` fails it first with `timeout`. Then drop `gateway-port-health` and its scratch check file. This cuts the build count from five to four, so update the `build` case. Expect only `timeout` as the reason. If a real `tcp_connect` failure is wanted, list it as [⚠️ UNVERIFIED] and say which observation in the first range run settles it.

[P1] Decision "Disconnected tool" and cases `fix-closes` / `reverse` / `guard-reverse` (fact reads and direct helper calls "over SSH ... with the run's `write_key` and `known_hosts`"): `range/up.sh` writes `known_hosts` only with `[127.0.0.1]:<ssh_port>` entries (the `printf '[127.0.0.1]:%s %s\n'` line). The checklist also has `test-m2.sh` give each planted target its new loopback address. An `ssh` to `127.0.0.2` or `127.0.0.3` with that `known_hosts` and strict host-key checking fails host-key verification, so every direct read and apply fails. Fix: say which address the test's own SSH calls use. Either use `127.0.0.1:<ssh_port>`, which stays, for the test's own `ssh` calls, or pass `-o HostKeyAlias=[127.0.0.1]:<ssh_port>`. Alternatively, have `up.sh` also write `[<address>]:<ssh_port>` lines to `known_hosts` and list that in the `up.sh` change target and in range/README.md.

[P2] Change target `range/test-m2.sh`, "a scratch `config.toml` with `guard_delay_seconds = 30`": "Processes on the tool's machine", `fix_plan`, makes `plan_expiry_seconds` (1 to 604800) required as well. With only the guard delay, every `fix_plan` refuses the file. Fix: name both keys, for example `guard_delay_seconds = 30` and `plan_expiry_seconds = 3600`.

[P2] `fix-closes` with a guard delay of 30 seconds: the guard timer races the gateway's `confirm`. The flow is the executor gate, then the apply, then up to 20 s of `ssh_reconnect` plus up to 10 s of `tcp_connect` for `management-port-public`. On a slow CI runner, the timer can reverse the step before `confirm` runs, and the case then fails for a reason that has nothing to do with the code. Fix: either use a larger guard delay (for example 120) for the gateways of `fix-closes`, `reverse` and `health-fails`, or say why 30 seconds is safe.

[P2] Change target `.github/workflows/integration.yml`: name the planned pin. The newest stable release of `actions/upload-artifact` today is v7.0.2 (2026-10-07). Write `actions/upload-artifact@<sha of v7.0.2> # v7.0.2` into the change target, so the diff review can check it against rule 20.

[P3] Change target `docs/runs/m2/` README: the published record comes from a CI run on an earlier head of the branch, not on the merged commit. Name the record's commit as "the commit that the run tested", so a reader does not expect it to match the merge commit.

### Triage

*   [1] [P1] PROPOSE FIX: confirmed. `range/up.sh` line 307 forwards with QEMU's user-mode `hostfwd`, so QEMU holds the listening socket on the host and the host kernel completes the handshake. `connect_outcome` in crates/gateway/src/health.rs passes as soon as `TcpStream::connect` returns. checks-library/management-port-public.toml has `health = ["ssh_reconnect", "tcp_connect"]`. The checklist drops `gateway-port-health` and its scratch check file, drives the `health-fails` case of `management-port-public` with `gateway-ssh-health`, expects only `timeout`, and has four builds. The decision on `tcp_connect` now says why it passes on the range, and a blind spot says that a real `tcp_connect` failure is not tested.
*   [2] [P1] PROPOSE FIX: confirmed. `range/up.sh` line 238 writes only `[127.0.0.1]:<ssh_port>` lines to `known_hosts`. The gateway pins the `host_key` of the scope file and does not read `known_hosts`, so only the test's own `ssh` calls are affected. The test's own `ssh` calls use `127.0.0.1:<ssh_port>`, which stays, and `up.sh` does not change its `known_hosts`.
*   [3] [P2] PROPOSE FIX: confirmed in "Processes on the tool's machine", `fix_plan`: both keys are required. Trivial: the scratch `config.toml` has `guard_delay_seconds = 120` and `plan_expiry_seconds = 3600`.
*   [4] [P2] PROPOSE FIX: trivial. The gateways use a guard delay of 120 seconds (finding 3). The `guard-reverse` case calls the helper with its own delay of 30 seconds and does not depend on the gateway's delay.
*   [5] [P2] PROPOSE FIX: trivial. `gh api repos/actions/upload-artifact/releases/latest` gives v7.0.2 (2026-10-07), and its tag is commit cf430e030ddbb5b0abf93d22962f4752f3646cd9. The change target names `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`, and the blind spot on the release is closed.
*   [6] [P3] PROPOSE FIX: trivial. The `docs/runs/m2/` README names "the commit that the run tested" and says that it is an earlier head of the branch, not the merge commit.

No finding goes to followups.md: each fix is in the checklist.

Final verdict: findings 2 P1, 3 P2, 1 P3

## Round 2

[P1] Change targets, documentation made out of date: scripts/README.md, the row of `check-integration.sh`, says "Any other change runs the M1 range test on a range of its own". After this change, step 2 also runs `range/test-m2.sh` and writes `<dir>/m2-record`, so the row becomes false. The root README.md, line 47, describes only "The M1 range test" (`range/test-m1.sh`) as what runs in CI, and says nothing of the M2 test or of the published record in `docs/runs/m2/`. Neither file is a change target. Fix: add scripts/README.md (the `check-integration.sh` row: the M1 and M2 range tests, and the `m2-record` folder) and README.md (an item for the M2 range test, its CI run and the record in `docs/runs/m2/`) to the change targets. Both are user-facing documents under rule 18, so add them to the writing audit item as well.

[P2] Change target docs/runs/m2/ (README: "the commit that the run tested (an earlier head of the branch, not the merge commit)"): the `integration` workflow runs on `pull_request`, and `actions/checkout` with no `ref` checks out `refs/pull/<n>/merge`. That is a merge commit that GitHub makes of the head and the base, and it is not on the branch. So the commit that the run tested is not "an earlier head of the branch". Fix: have the README name both commits: the merge commit that the run checked out, from the job's checkout log or `github.sha` of the run, and the head of the branch that it was made from (`gh run view <id> --json headSha`). Or say which one it names and why.

[P2] Test plan, "`--list` prints the same number of cases that a run counts": a run without `--on-target` counts the `refused` cases and the `accepted` cases (`accepted inspect os_release` and the 14 valid inputs), and its last line is "refused_input: PASS <n> cases". `--list` prints the refused cases only, as the decision says, so the two numbers differ by 15 and the planned check fails. Fix: compare `--list` with the number of `refused` calls, for example by having the run print the refused count as well, or state the expected difference.

[P3] Change target range/test-m2.sh: it "writes the address of each planted target into its scratch copy of the scope file", but the checklist does not say where it reads the addresses. `range/up.sh` reads the machines file named by `SEAWALL_RANGE_MACHINES` (default `range/machines.toml`), so a run with another machines file can give `up.sh` and `test-m2.sh` different addresses. Fix: say that `test-m2.sh` reads `address` from the same file, honouring `SEAWALL_RANGE_MACHINES`, and fails at `setup` when a planted machine has no `address`.

[P3] Decision "The refused-input list on the range": the case with no words (`refused` with no argument) prints as `''` with `printf %q`, the same line as the case of one empty word. Say how `--list` prints the zero-word case, so that the two stay apart in the counts. Both are not sendable either way.

### Triage

*   [1] [P1] PROPOSE FIX: confirmed. scripts/README.md line 15 says "Any other change runs the M1 range test on a range of its own", and README.md line 47 names only `range/test-m1.sh` as the range test in CI. The checklist adds both files as change targets (the `check-integration.sh` row with the M1 and M2 tests and `<dir>/m2-record`; an item for the M2 range test, its CI run and `docs/runs/m2/`) and adds both to the writing audit item.
*   [2] [P2] PROPOSE FIX: trivial. .github/workflows/integration.yml runs on `pull_request`, and the checkout then takes `refs/pull/<n>/merge`. The `docs/runs/m2/` README names both commits: the merge commit that the run checked out (`github.sha`) and the head of the branch (`gh run view <id> --json headSha`).
*   [3] [P2] PROPOSE FIX: trivial. helper/tests/refused_input.sh lines 191 to 207 hold 15 `accepted` calls (one always, 14 without `--on-target`), and `accepted()` adds to `total`. The test plan now says that `--list` prints one line for each `refused` call, the run's count without `--on-target` less 15.
*   [4] [P3] PROPOSE FIX: trivial. range/up.sh line 33 reads `SEAWALL_RANGE_MACHINES`. The decision now says that `test-m2.sh` reads `address` from the same file and ends `FAIL setup` when a planted machine has none.
*   [5] [P3] PROPOSE FIX: trivial. `--list` prints the case with no words as an empty line and the case of one empty word as `''`, and the test counts both as not sendable.

No finding goes to followups.md: each fix is in the checklist. No P0 or P1 stays open, and the checklist's "## Known risks" says so.

Final verdict: known risks
