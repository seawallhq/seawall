# crates/gateway

This crate is `seawall-gatewayd`, the gateway service of Seawall.
It listens on a Unix socket, gives each caller a role by group, writes every request to the record, and runs `scope_check` and `check` over SSH.
`check` runs the checks of the area files of [checks-library/](../../checks-library/), which are built into the gateway.
It starts a run and answers at once with the run's `corr`.
The run checks the targets one after the other, each with one `inspect batch` call.
Each target runs the checks of its profile, `baseline` or `strict`.
It writes `run`, `read` and `check` lines with its `corr`.
One run of `check` and one of `retest` go at a time.
`status` with a `corr` answers with the run's state, each target's counts and the exit code.
It gives the results of one target in pages.
It reads a running run from memory, and an ended run from the record.
It writes no line.
`report` answers with the current state of each target from its latest complete run of `check` with the profile that the scope file gives it (`src/report.rs`).
The answer has the counts by area and exposure, the findings by rank and the exit code.
It writes no line.
The fix operation `fix_plan` keeps a plan of a finding.
For a finding of a human-only check, it keeps no plan.
It refuses with `not_reversible` and gives the advice: the items of the finding, then the text of the check.
For a finding whose step the helper does not perform yet, it also gives the advice, and refuses with `fix_not_yet_available`.
Each plan holds its plan block, which an approver signs.
`plan_show` gives the block and the fix card of a pending plan, and writes no record line.
`fix_approve` needs the approver's signature over the block.
The gateway checks it against the approvers files of the tool's machine before any target call (`src/approvers.rs`).
It then sends the plan with the block and the signature to the executor, runs its health checks and reverses the plan when a check fails.
`fix_reverse` reverses an applied plan.
`stop` makes the gateway refuse new plans and finish no further steps of running ones.
It also stops the runs that are going, each before its next target.
`resume`, by an approver, clears the stop.
`retest` reads the record and starts a run of the checks behind closed findings and open human-only findings (`src/retest.rs`).
It also runs every check with `retest = "always"` on every target (`src/check_flow.rs`).
The packaged timer runs it once a day.
At start, before it binds the socket, the gateway reads the record and takes the stop state from it.
Then it settles each fix action that the record leaves unfinished (`src/recover.rs`).
It implements "Processes on the tool's machine" and "5. `crates/gateway/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md).
The socket protocol is in [docs/agents.md](../../docs/agents.md).

## Run

```text
seawall-gatewayd --socket <path> --record <dir> --installation <id> --scope <file> --approvers <file> --approvers-revoked <file> --read-key <file> [--operators-group <name>] [--approvers-group <name>] [--config <file>] [--executor-socket <path>] [--lookup-socket <path>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--socket` | Required | The Unix socket to listen on, mode 0666 |
| `--record` | Required | The record folder. The gateway locks `gateway.lock` in it. |
| `--installation` | Required | The installation identifier that `seawall init` wrote |
| `--scope` | Required | The scope file, read at each `scope_check`, `check`, `report`, `retest`, `fix_plan`, `fix_approve` and `fix_reverse`, and at start when the record leaves plans open |
| `--approvers` | Required | The approvers file of the tool's machine, `/etc/seawall/approvers` when packaged: one `<key id> <user> <key type> <base64 public key>` line for each approver key, at most 64, and `#` comments. It is read whole at each `fix_approve` and `scope_check`, at most 64 KiB, and not through a link. |
| `--approvers-revoked` | Required | The revoked keys, `/etc/seawall/approvers-revoked` when packaged: one `SHA256:<base64>` fingerprint for each line, and `#` comments. It is read as the approvers file is, so a revocation takes effect at the next `fix_approve`. The next `scope_check` lists each target that still holds the revoked key. |
| `--read-key` | Required | The private key of `seawall-read`, read at each `scope_check`, `check`, `retest`, `fix_plan` and `fix_approve`, and at start when the record leaves plans open |
| `--operators-group` | `seawall-operators` | The group of the operator role |
| `--approvers-group` | `seawall-approvers` | The group of the approver role |
| `--config` | `/etc/seawall/config.toml` | The configuration file. The gateway reads it at each `check` and `retest` for `check_deadline_seconds`, the time for one target of a run. At each `fix_plan`, it reads the guard delay and the plan expiry from the file. `check` and `retest` read no other key, and a missing file gives them 900 seconds. |
| `--executor-socket` | `/run/seawall-executor/executor.sock` | The socket of the executor `seawall-executord` |
| `--lookup-socket` | `/run/seawall-lookup/lookup.sock` | The socket of the lookup service `seawall-lookupd`. No operation asks it yet. |

It exits 2 for a usage error, and 1 when it cannot start.
For example, another gateway holds the record lock, the record cannot be read, or a recovery line cannot be written.
A build whose profile `strict` has no check does not start either.
A socket that another process listens on stops the start too.
On Linux, that includes a process that accepts nothing and has a full backlog.
The gateway never waits for it.

## Files

*   [src/lib.rs](src/lib.rs): the library target with the public modules `scope`, `read`, `approvers`, `config`, `limits` and `lookup_client`.
    The gateway's binary uses the first four.
    Its tests and [crates/cli](../cli/README.md) use `limits`, and nothing but the tests uses `lookup_client` yet.
    The executor in [crates/executor](../executor/README.md) uses `scope` and `read`, so both services check a target the same way.
    The integration tests use `config`.
    `seawall uninstall` in [crates/cli](../cli/README.md) uses `scope` for the target names.
*   [src/main.rs](src/main.rs): the service, its socket, the caller's role, the refusals and the record writes.
    It holds the run table, with one place for a run of `check` and one for a run of `retest`.
    It also holds the thread of a run, `status` of a run with its pages, and the `report` request.
    The run table keeps no `results`, only what `status` needs of each line.
    In an interrupted run, `status` gives the progress `partial` for a target with some check lines missing.
*   [src/scope.rs](src/scope.rs): the scope file and its checks, the profile of each target, the `[[domain]]` tables, the host-key pin and the expected helper checksum.
    No operation reads the domains yet.
*   [src/lookup_client.rs](src/lookup_client.rs): `LookupClient`, the client of the lookup service ([crates/lookup](../lookup/README.md)).
    `ask` sends one request on a connection of its own and parses the response against it.
    It has at most 16 connections open, and a request ends within 90 seconds.
    A service that gives no whole response is `lookup_unavailable`, and a response outside the messages is `lookup_bad_output`.
    A refusal such as `busy` is a response.
    The client never sends a request again by itself.
*   [src/approvers.rs](src/approvers.rs): the two approvers files of the tool's machine, and the check of a signature for `fix_approve`.
    The refusals come in this order: `key_unknown` or `signature_invalid` from `protocol::sshsig::verify`, then `key_revoked`, then `key_not_yours` for a key of another user.
*   [src/config.rs](src/config.rs): the configuration file: its size limit, its keys, their ranges and their defaults.
*   [src/limits.rs](src/limits.rs): the limits of one page of results, of the line of one check, of a response line and of the calls of a `fix_plan`.
    The command line takes its limits from them.
    They follow from the limits of one check, so a new check does not change them.
    Unit tests of `src/check_flow.rs` hold the built-in library and a library of 400 of the largest checks to them.
*   [src/fix_flow.rs](src/fix_flow.rs): the plan table with one plan per target and the stop flag, the plan id, the plan block with its nonce, the executor client, the map from an executor response to an outcome state, and the run of `fix_approve` and `fix_reverse`.
*   [src/recover.rs](src/recover.rs): the recovery at start.
    It scans the record for the fix actions with no settled outcome and for the stop state.
    It maps the helper's fact `pending` on each target to an outcome state, and gives the plans to keep in the plan table.
*   [src/check_flow.rs](src/check_flow.rs): the checks of one target that passed the gate, and the run id.
    `batch_reads` gives the reads of a batch: `os_release` first, then each read of the checks once.
    `run_batch` evaluates the checks of a profile, or of a re-test, from the batch's results.
    It marks a required check outside the profile with the profile `requirement`.
    The lines of a re-test have no profile.
    `run`, for `fix_plan`, reads `os_release` first and each read once with its own call.
    It stops reading a target after an unreachable read or a host key mismatch, and when `os_release` gives no distribution.
    `fits` says whether the argument of a `fix_plan` can be an item of the check, and `advice` gives the text of a finding with no plan.
    Both evaluate each check with `Check::evaluate`, a required check first.
    They take the day of the tool's machine as a text and pass it to each check.
    They give one record line for each check that runs on the target's distribution.
    The target line comes before them in two cases.
    In the first, no check has a line.
    In the second, the request has checks that name exact releases, and none of them names the target's release.
    `has_every_line` says whether a target of a run has all its check lines, and the target line when it needs one.
    `retest_checks` gives the checks that `retest` runs on a target: the checks of its pairs and every check with `retest = "always"`.
*   [src/clock.rs](src/clock.rs): the clock of the gateway.
    `now` gives the time, `unix_secs` the time in seconds, and `today_utc` the day in UTC as a `Date`, which prints `YYYY-MM-DD`.
*   [src/report.rs](src/report.rs): the current state of each target for `report`.
    It scans the record and keeps the lines of the latest complete run of each target and profile.
    Only the run with the profile of the scope file counts.
    A run of a target with another host, port or host key than in the scope file does not count.
    From them it gives the counts, the ranked findings and the exit code.
    The area and the exposure of a check come from the built-in library.
*   [src/retest.rs](src/retest.rs): the pairs of target and check id that `retest` runs, from the record lines.
    The checks with `retest = "always"` need no pair.
    A pair is closed by a `clean` line or an applied plan after a finding, and stays closed.
    An open finding of a human-only check runs too.
    A closed pair whose check id names no built-in check goes to `skipped_checks`.
*   [src/read.rs](src/read.rs): connects over SSH with the pinned host key and runs the helper.
    `KEX_ORDER` lists the key exchanges that it offers: Curve25519 first, then the three NIST curves, for a server that has no Curve25519.
    `inspect` reads a fact as `seawall-read` and maps its exit status to a reason.
    A fact that the helper does not know gives `helper_too_old`, in a batch too.
    `inspect_batch` batches reads, so one connection and one `inspect batch` call read a list of facts on one target.
    The stdout of a batch can hold the sum of the facts' limits plus 32 bytes per entry, at most 24 MiB.
    The values of `pending`, `approver_keys`, `sshd_option`, `sshd_match_keywords`, `listening_ports`, `seawall_tables`, `active_units`, `glob_meta`, `pam_stack`, `accounts`, `groups`, `shells`, `root_path`, `shell_settings`, `sudo_defaults` and `sudo_rules` can have more than one line.
    The channel timeout is 120 seconds, or 300 with a `scan`.
    It does not grow with `check_deadline_seconds`.
    When the caller's deadline passes, the entries that arrived keep their values, and the other reads get `deadline`.
    A channel can close with no exit status, such as after a lost session.
    Then the entries that arrived keep their values too, and the other reads get `unreachable`.
    A helper from before `inspect batch` refuses the call.
    The gateway then reads each fact with its own `inspect` on the same connection, within the same channel timeout and deadline.
    The text of a failed read is cut at 4 KiB.
    A run of `check` or `retest` reads each target with one batch: the gate's `helper_checksum`, then the reads of the checks.
    The gate of `scope_check` and the fix flow still read each fact with its own `inspect`.
    The executor uses its connect, its gate read of `helper_checksum` and its command run as `seawall-write`.
    `connect` makes one attempt.
    `ssh_reconnect` uses `connect_again`, and so does the executor for `confirm` and `reverse`.
    For `apply`, the executor uses `connect`.
    When the target refuses, resets or closes the connection before it shows its host key, `connect_again` tries again after 250 milliseconds.
    No other failure is tried again.
    Its caller sets the time limit, and `Attempts` keeps the number of attempts for the detail.
    A command run whose channel open gets no answer sent no command, so it counts as not started.
    It can write bytes to the helper's standard input before its end: the executor's `apply` writes the signed plan block there.
*   [src/health.rs](src/health.rs): the health checks `ssh_reconnect` and `tcp_connect`.
    Each runs under a time limit and gives a pass, or a fail with a reason.
    `ssh_reconnect` connects through `connect_again`, because the step before it can reload sshd.
    `fix_approve` runs them after an apply.
*   [tests/gateway_tests.rs](tests/gateway_tests.rs): the framing, the refusals, a failed record write, and `scope_check` and `check` against a test SSH server.
    The `check` cases follow each run through `status`, as `seawall check` does.
    They check one connection and one `inspect batch` per target, and the `run` and `read` lines.
    They also check the `corr` on every line of a run, and the `profile` and `reads` of each check line.
    The run cases cover the scope file's `profile` and the request's, `profile_unknown` in `check` and `scope_check`, `config_invalid`, and a `check` with no configuration file.
    They cover the shortest deadline, and `status` of a complete, running, stopped, interrupted and unknown run.
    They cover the results of one target, and that `status` writes no line.
    The page cases use a record that the test writes.
    They check that every line comes once, also when another run writes lines between two pages.
    A record of an interrupted run gives `done`, `partial` and `not_run`, by the check lines that the last target has.
    The `report` cases cover the whole answer after a finding, for both roles, and a clean target.
    They cover a target that was never checked, a target whose host key changed after its run, a `baseline` run of a `strict` target, a target that the gate stopped, the refusals and a record that cannot be read.
    They check that an answered `report` writes no line and connects to no target.
    The run cases also cover a second `check` during a run, two `check` requests at once that start one run, and a `stop` during a run.
    The approver key cases of `scope_check` cover every key enrolled, a missing key and a revoked key that a target still holds.
    They also cover an invalid approvers file on the target, an invalid approvers file of the tool's machine with no read, and a failed read.
    A refused gate reads no keys, and `check` never reads them.
    A target of another distribution gets the target line from `check`, `retest` and `fix_plan`.
    A target on Debian 10 gets the target line and the finding of `boot-os-supported` from `check`, `status`, `report` and `retest`.
    A failed `os_release` read gives `no_distribution` on every check.
    A fact that the helper does not know gives `helper_too_old` on its check, with one batch, with single reads and in `retest`.
    A helper that does not know the firewall facts leaves the other checks as they are.
    The fix cases use a fake executor on a Unix socket.
    They cover a signed approval that reaches the executor with the block and the signature, and each refused signature with no executor request.
    They cover the order of the refusals of `fix_approve`, and `plan_show`.
    They cover the plans of a port and an account through `Check::plan`.
    They cover a non-approver who approves, a second plan for a busy target and a record write that fails before the apply.
    They also cover a failed health check that reverses, connections reset after the apply that do not reverse the fix, passed health checks and a reverse, a plan that expires, the range of `check_deadline_seconds`, and a `fix_plan` with no finding.
    A human-only `fix_plan` of a package below its fixed version gives `not_reversible` with the advice.
    At or above that version, it gives `not_a_finding`.
    A finding of an SSH option, a service or the firewall whose step the helper does not perform yet gives `fix_not_yet_available` with the advice, twice in a row and with no reservation.
    A `fix_plan` of `ssh-match-overrides` takes the keyword as its argument.
    A finding with 23 services on one port names 20 of them in the advice.
    A check of lines with no argument in the request gives `argument_not_in_file`.
    A batch in which the helper does not know the reads of some checks gives `not_checked` for those checks only.
    A server that has one NIST key exchange only is read, and a server that also has Curve25519 gets Curve25519.
    An argument that no read of the check takes gives `argument_not_in_file` with no connection.
    The stop cases cover a stop then a resume across a restart, and a resume by an operator.
    They also cover an unfinished action that the gateway finds in the record at start.
    The `retest` cases cover a weakness that returns after a fix (CUJ 5), with the exact batch.
    They follow the run of each re-test, which goes on after the answer.
    During a re-test, they send a second `retest`, a `check` and a `stop`, restart the gateway and make a record write fail.
    A check with `retest = "always"` runs on every target each time.
    A `findings` check runs only with a closed finding.
    The cases cover an empty scope file, and a package finding that stays open until the version changes (CUJ 4).
    They also cover an unknown check id and a target that has left the scope file, a target that fails the gate, an invalid scope file, a `retest` while stopped and a record that cannot be read.
    The target that fails the gate is tried with and without a line in the record.
    The batch cases call `inspect_batch` against the test SSH server.
    They cover the values of one call, the fallback for a helper from before `inspect batch`, a refused or failed batch, the output limits and the framing.
    They also cover the deadline, a channel open that the target never answers, the channel timeout and the refusals before any connection.
    The batch cases also cover a channel that closes with no exit status and the channel timeout of the fallback.
    A command run whose channel open gets no answer is not started, and one whose command start gets no answer times out.
*   [tests/lookup_client_tests.rs](tests/lookup_client_tests.rs): the client of the lookup service against a fake service: the responses, the two reasons, the time limit, the connection limit, dropped requests and a service that starts again.
*   [tests/scope_domain_tests.rs](tests/scope_domain_tests.rs): each rule of the `[[domain]]` tables, with and without the feature `test-ranges`.
*   [tests/test_hooks_off.rs](tests/test_hooks_off.rs): a build without the feature has no test argument and refuses 10.0.0.1.
*   [tests/support/fake_lookup.rs](tests/support/fake_lookup.rs): the fake lookup service.
    The test accepts each connection and sends what comes back.
*   [tests/support/backlog.rs](tests/support/backlog.rs): a socket whose backlog is full, for the tests on Linux.
*   [tests/support/signing.rs](tests/support/signing.rs): approver keys made from fixed seeds, their approvers lines and their signatures over a block.
*   [tests/support/ssh_server.rs](tests/support/ssh_server.rs): the test SSH server on `127.0.0.1`.
    The integration tests, the unit tests of `src/health.rs` and `src/read.rs`, and the unit tests of [crates/range-test](../range-test/README.md) share it.
    A test can change a reply while the server runs, and make the server reset the next connections, or every connection, before any byte.
    The server answers `inspect batch` from its single replies and keeps the standard input of each command.
    A test can make a batch stop after some entries, or close its channel after some entries with no exit status.
    It can also make a command get no reply, or answer no channel open.
    It can hold a command, such as `inspect batch`, until the test releases it.
    So a test can act while a run checks a target.
*   [Cargo.toml](Cargo.toml): the crate, its binary `seawall-gatewayd` and the feature `test-ranges`.
    The feature turns on the test hooks of [crates/domain](../domain/README.md#the-feature-test-ranges).

## Test

Run the tests of this crate from the repository root, without the feature and with it:

```sh
cargo test -p gateway --locked
cargo test -p gateway --locked --features test-ranges
```