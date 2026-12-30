# crates/gateway

This crate is `seawall-gatewayd`, the gateway service of Seawall.
It listens on a Unix socket, gives each caller a role by group, writes the requests to the record, and runs `scope_check` and `check` over SSH.
For users without a role, it writes only a few lines and counts the other requests (`src/no_role.rs`).
It also counts connections that it closed because no place was free.
It does so when the user has no role, or when it did not read the role.
Each role has its own places for connections, and `stop` has places of its own (`src/places.rs`).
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
`plan_show` gives the block and the state of a plan with values for its fix card, and writes no record line.
`fix_approve` needs the approver's signature over the block.
The gateway checks it against the approvers files of the tool's machine before any target call (`src/approvers.rs`).
It then sends the plan with the block and the signature to the executor, runs its health checks and reverses the plan when a check fails.
`fix_decline`, by an approver, ends a pending plan and writes a `decline` line with the reason.
The answers for a later plan of the same finding name that decline.
A check line says when a declined finding is gone (`src/declines.rs`).
`fix_reverse` reverses an applied plan.
`fix_settle` settles the plans of one target that are `unknown`.
It takes the steps of the recovery at start.
`stop` makes the gateway refuse new plans and finish no further steps of running ones.
It also stops the runs of `check` and `retest` that are going, each before its next target.
`resume`, by an approver, clears the stop.
`retest` reads the record and starts a run of the checks behind closed findings, open findings that only a person can fix and open findings with a declined plan (`src/retest.rs`).
It also runs every check with `retest = "always"` on every target (`src/check_flow.rs`).
The packaged timer runs it once a day.
`advisories_import` reads the security data that [crates/fetch](../fetch/README.md) wrote to its folder (`src/advisories.rs`).
The gateway also imports that data at start and before the first target of each run.
It keeps a copy of its own.
A run uses one set of data to its end.
`advisories_status` answers which data is in use and how old it is.
No check uses the data yet.
`draft_add` stores a draft check file and says whether it is valid.
`check_approve`, by an approver, approves the exact bytes of a draft, and `check_withdraw` withdraws them (`src/drafts.rs`).
No command sends these three operations, and an approved file does not run yet.
`domain_add` makes the proof token of a domain of the scope file.
`domain_prove` asks the lookup service for the proof record and writes the result (`src/domain_flow.rs`).
`discover` starts a run that checks the proof of one domain and then its mail and DNS settings (`src/runs.rs`, `src/passive.rs`).
The run then searches for the hosts of the domain, in the certificate logs and in DNS (`src/discovery.rs`).
`domain_daily` starts a run that checks the proof of every domain.
One run of domains goes at a time, one `domain_daily` more can wait, and `stop` ends both at once.
At start, before it binds the socket, the gateway reads the record once (`src/startup.rs`).
It takes the stop state, the state of the domains, the approved check files, the taken ids, the declined findings and the imports of security data from it.
It removes the unfinished files that a stopped gateway left in the content folder (`src/content.rs`).
Then it writes the outcome of each interrupted run of `discover` and `domain_daily` and settles the fix actions that the record leaves unfinished, as far as it can (`src/recover.rs`).
After that, it imports the security data.
Last, it looks up the roles of the users in the member lists of the two groups.
It waits at most 5 seconds for that.
It implements "Processes on the tool's machine" and "5. `crates/gateway/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md), and "Import" of [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md).
The four domain operations implement "Ownership proof", "Runs" and "Passive runs (part one)" of [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md).
The socket protocol is in [docs/agents.md](../../docs/agents.md).

## Run

```text
seawall-gatewayd --socket <path> --record <dir> --installation <id> --scope <file> --approvers <file> --approvers-revoked <file> --read-key <file> [--operators-group <name>] [--approvers-group <name>] [--config <file>] [--executor-socket <path>] [--lookup-socket <path>] [--advisories-dir <dir>] [--content <dir>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--socket` | Required | The Unix socket to listen on, mode 0666 |
| `--record` | Required | The record folder. The gateway locks `gateway.lock` in it. |
| `--installation` | Required | The installation identifier that `seawall init` wrote |
| `--scope` | Required | The scope file, read at each `scope_check`, `check`, `report`, `retest`, `fix_plan`, `fix_approve`, `fix_reverse`, `fix_settle`, `domain_add`, `domain_prove`, `discover` and `domain_daily`, and at start when the record leaves plans open |
| `--approvers` | Required | The approvers file of the tool's machine, `/etc/seawall/approvers` when packaged: one `<key id> <user> <key type> <base64 public key>` line for each approver key, at most 64, and `#` comments. It does not take the line `hardware-keys-only` of a target's file. It is read whole at each `fix_approve` and `scope_check`. It is also read before each `cancel`: at start, after a failed `apply` and for a `fix_settle`. It has at most 64 KiB and is not read through a link. |
| `--approvers-revoked` | Required | The revoked keys, `/etc/seawall/approvers-revoked` when packaged: one `SHA256:<base64>` fingerprint for each line, and `#` comments. It is read as the approvers file is. So a revocation takes effect at the next `fix_approve`, `fix_settle` or start. The next `scope_check` lists each target that still holds the revoked key. |
| `--read-key` | Required | The private key of `seawall-read`, read at each `scope_check`, `check`, `retest`, `fix_plan`, `fix_approve` and `fix_settle`, and at start when the record leaves plans open |
| `--operators-group` | `seawall-operators` | The group of the operator role |
| `--approvers-group` | `seawall-approvers` | The group of the approver role |
| `--config` | `/etc/seawall/config.toml` | The configuration file. The gateway reads it at start and at each `check`, `retest`, `advisories_import` and `advisories_status`. These use two parts of it. `check_deadline_seconds` is the time for one target of a run. The table `[advisories]` gives the folder and the releases of the security data. At each `fix_plan`, it reads the guard delay and the plan expiry, and checks the whole file. Only `fix_plan` needs the file: without it, the others use 900 seconds and the defaults of the table. |
| `--executor-socket` | `/run/seawall-executor/executor.sock` | The socket of the executor `seawall-executord` |
| `--lookup-socket` | `/run/seawall-lookup/lookup.sock` | The socket of the lookup service `seawall-lookupd`, which `domain_prove`, `discover` and `domain_daily` ask |
| `--lapse-seconds` | 3600 | The time from the first failed proof to the lapse of a domain, from 1 to 3600 seconds. Only a build with the feature `test-ranges` has it. |
| `--advisories-dir` | `/var/lib/seawall/advisories` | The folder of the gateway's own copy of the security data. The gateway uses the copy at start when the folder of `seawall-fetch` is missing or bad. The packaged unit creates the folder. Without that unit, the gateway creates it. When the gateway cannot write there, it says so on standard error and works without the copy. |
| `--content` | `/var/lib/seawall/content` | The folder of the draft check files, each named by the SHA-256 of its bytes. The gateway also starts without the folder. It creates the folder at the first draft, when the parent folder exists. |

On SIGTERM or SIGINT, it writes the open counts of the requests without a role and of the closed connections, then exits 0.

It exits 2 for a usage error, and 1 when it cannot start.
For example, another gateway holds the record lock, the record cannot be read, or a line of the recovery or of the import cannot be written.
A `proof` line that the gateway does not know stops the start too.
A build whose profile `strict` has no check does not start either.
A socket that another process listens on stops the start too.
On Linux, that includes a process that accepts nothing and has a full backlog.
The gateway never waits for it.

## The feature `test-faults`

The Cargo feature `test-faults` is off by default, and only tests turn it on.
A gateway built with it reads the environment variable `SEAWALL_TEST_NOW` once at start and runs at that time.
The value is a UTC time from 1970 to 9999 in the form `YYYY-MM-DDTHH:MM:SSZ`, such as `2031-03-04T05:06:07Z`.
Without the variable, the gateway uses the time of the machine.

The time stands still, so a test starts the gateway again with another value to move it.
A value in another form, the empty value included, ends the start with code 1 before the gateway makes a file:

```text
seawall-gatewayd: SEAWALL_TEST_NOW is not a UTC time in the form YYYY-MM-DDTHH:MM:SSZ
```

The times of the record and of the plans follow the set time.
So do the recovery at start, the age of the security data and the day of the checks.
Timeouts and the count of the requests without a role follow the real time.

The targets and the other services keep their own clocks.
So a target refuses a signed plan with `plan_expired` when the set time is far from its own time.

Use a set time only with a test record.
In a record that mixes set and real times, two failed proofs of a domain can look an hour apart.
The domain then lapses at once.

A normal build ignores the variable.
The step `feature-leak` of [scripts/check.sh](../../scripts/check.sh) fails when a manifest turns the feature on.

## Files

*   [src/lib.rs](src/lib.rs): the library target, with the modules that the gateway shares with other crates and its tests.
    The executor in [crates/executor](../executor/README.md) uses `scope` and `read`, so both services check a target the same way.
    The command line in [crates/cli](../cli/README.md) uses `limits`, and `scope` for the target names of `seawall uninstall`.
*   [build.rs](build.rs): refuses a build when `helper/SHA256SUMS` is missing.
    When the file belongs to other sources of the helper, a release build fails and a debug build gives a warning.
    [crates/xtask](../xtask/README.md) holds the comparison.
*   [src/main.rs](src/main.rs): the service, its socket, the caller's role, the refusals and the record writes.
    It accepts the connections, looks up each role in the thread of the connection, and serves a connection that can only send `stop`.
    It also holds the thread of a run, `status` of a run with its pages, and the `report` request.
    Its run table has one place for a run of `check` and one for a run of `retest`.
*   [src/log.rs](src/log.rs): the thread that prints every message of the gateway, and the text of a panic, on standard error.
    A standard error that blocks holds up neither an answer, nor a line of the record, nor the stop, nor new connections.
*   [src/no_role.rs](src/no_role.rs): which refused requests of users without a role get a record line, and the counts of the others and of the closed connections.
*   [src/places.rs](src/places.rs): the places of the connections for each role, for a `stop` and for the role lookup, and the last role of each user.
*   [src/scope.rs](src/scope.rs): the scope file and its checks, the profile of each target, the `[[domain]]` tables, the host-key pin and the expected helper checksum.
    It also compares the approver keys of a target with those of the tool's machine.
    For a target with the line `hardware-keys-only`, a key of the file type is not missing.
*   [src/lookup_client.rs](src/lookup_client.rs): `LookupClient`, the client of the lookup service ([crates/lookup](../lookup/README.md)).
    Every request and every run shares one client, each on a runtime of its own.
    "Connections" and "Checks on both sides" of [domain_assessment.md](../../docs/designs/domain_assessment.md) give its limits and its refusals.
*   [src/domain_flow.rs](src/domain_flow.rs): `domain_add`, `domain_prove`, and the one function that writes a `proof` line and keeps the state of the domains with it.
    It reads that state from the record again only after a panic with the lock of the state held.
*   [src/runs.rs](src/runs.rs): `discover` and `domain_daily`, with the running and the waiting place, the thread of a run, its stop, and its record lines.
*   [src/passive.rs](src/passive.rs): the mail and DNS checks of a `discover`: which records the run asks for, how many requests are open at once, and the result of each check.
    It sends no request itself and writes no line.
*   [src/discovery.rs](src/discovery.rs): the search for the hosts of a domain in a `discover`: which names and addresses the run asks about, which names are hosts, and what each line about a host says.
    It gets its requests and its writes from `runs.rs`, so its tests need no socket and no record.
*   [src/approvers.rs](src/approvers.rs): the two approvers files of the tool's machine, and the check of a signature for `fix_approve` and before each `cancel`.
*   [src/config.rs](src/config.rs): the configuration file: its size limit, its keys, their ranges and their defaults.
    The loader of the table `[advisories]` is in [crates/advisories](../advisories/README.md).
*   [src/advisories.rs](src/advisories.rs): the import of the security data, the data in use, the gateway's own copy, and the answers to `advisories_import` and `advisories_status`.
*   [src/limits.rs](src/limits.rs): the limits of one page of results, of the line of one check, of a response line and of the calls of a `fix_plan`.
    These follow from the limits of one check, so a new check does not change them.
    The file also has the limit of one request to the executor, with its reason.
    It has the times of the parts of a `fix_approve` and the limits of the connections of `ports_unchanged` too.
    `result_bytes` gives the most bytes of one result, and the tests hold each check to the limit of a line with it.
    `valid_reason` gives the form of the reason of a decline.
    The command line takes its limits and that form from this file.
*   [src/fix_flow.rs](src/fix_flow.rs): the plan table, the stop flag, the plan block with its nonce, the executor client, and the run of `fix_approve`, `fix_decline` and `fix_reverse`.
    `Table::start_approve` and `Table::start_decline` check and move a pending plan under one lock, so only one of the two gets it.
    `call` sends every request to the executor, with one deadline for the connect, the write and the read together.
    A `confirm` or `reverse` waits inside that deadline while the backlog of the executor's socket is full.
    An `apply` does not wait.
    `Table::start_settle` gives a `fix_settle` the `unknown` plans of its target, and keeps the wait before the next attempt.
    `approve` settles a plan whose `apply` failed or gave no answer, through the steps of `src/recover.rs`, before it writes the outcome.
*   [src/startup.rs](src/startup.rs): the one read of the record at start, for the recovery, the check files, the state of the domains, the declined findings and the imports of security data.
*   [src/declines.rs](src/declines.rs): the declined findings, folded from the record lines.
    It gives the last decline of a finding, and the marks of a check line that shows a declined finding gone.
    Only texts depend on it: a declined plan cannot run because of the plan table.
*   [src/drafts.rs](src/drafts.rs): the drafts, the approved check files and the taken ids, built from the record lines.
    It holds the validation of a draft and the rules of `check_approve` and `check_withdraw`.
    It reads and writes no file.
*   [src/content.rs](src/content.rs): the files of the content folder, written and read by digest.
    It also has the sweep of unfinished files at start.
*   [src/recover.rs](src/recover.rs): the recovery at start, and the settlement of plans in the running gateway, after a failed `apply` and for a `fix_settle`.
    It scans the record for the fix actions with no settled outcome and for the stop state.
    It also finds the runs of `discover` and `domain_daily` with no outcome, and the domains that have their line of the run.
    For each target, it runs the gate and uses up the signed blocks of the open plans with the executor's `cancel`.
    It sends no `cancel` for a block whose key the approvers files no longer accept, such as a revoked key.
    Then it reads the helper's facts `nonce` and `pending`.
    It settles a plan only when its block can never run again and `pending` does not list it.
    At start, the module gives the outcome lines, and the plans to keep in the plan table.
*   [src/check_flow.rs](src/check_flow.rs): the reads and the evaluation of the checks on one target that passed the gate.
    A run of `check` or `retest` reads a target with one batch, and `fix_plan` reads each fact with its own call.
    When a line leaves out items or has packages without an answer, `add_counts` writes their numbers into the line.
*   [src/clock.rs](src/clock.rs): the clock of the gateway, the one place that reads the time of the tool's machine.
    It gives the time of plans and answers, and the day in UTC that the checks compare with.
    With the feature `test-faults`, it takes the time from `SEAWALL_TEST_NOW`.
*   [src/report.rs](src/report.rs): the current state of each target for `report`, from the record.
    "Current state" of [docs/designs/check_library.md](../../docs/designs/check_library.md) says which run counts.
    The module is in the library, because [crates/web](../web/README.md) uses the same rule.
*   [src/role.rs](src/role.rs): the role of a user by group, for the gateway and for the page of [crates/web](../web/README.md).
*   [src/run_line.rs](src/run_line.rs): one record line of a run, as `status`, `report` and [crates/web](../web/README.md) read it.
*   [src/retest.rs](src/retest.rs): the pairs of target and check id that `retest` runs, from the record lines.
    A closed pair stays closed, so a weakness that returns after a fix is found again.
    An open finding runs too when only a person can fix it, or when a person declined its plan.
*   [src/ssh.rs](src/ssh.rs): the one SSH client: it accepts only the pinned host key and runs commands for a user that the caller names.
    `KEX_ORDER` also offers the three NIST curves after Curve25519, for a server that has no Curve25519.
    `session_config` turns on TCP_NODELAY for every session, so that a small message does not wait until the server confirms the one before.
    `exec_lines` hands over each line of a command's output as it arrives, within the limits of "Reuse" in [domain_assessment.md](../../docs/designs/domain_assessment.md).
    No program uses `exec_lines` yet.
*   [src/read.rs](src/read.rs): connects to a target through `src/ssh.rs` and runs the helper, for one fact, for a batch and for the executor's commands.
    "Batched reads" of [docs/designs/check_library.md](../../docs/designs/check_library.md) gives the limits, the timeouts and the fallback of a batch.
*   [src/health.rs](src/health.rs): the health checks of a plan.
    Each runs under a time limit and gives a pass, or a fail with a reason.
    `ssh_reconnect` connects through `connect_again`, because the step before it can reload sshd.
    `ports_unchanged`, `units_unchanged` and `fact_value` compare the target with its state from before the step, which `read_before` reads.
    `fix_approve` runs them after an apply.
*   [src/unchanged.rs](src/unchanged.rs): the comparisons of `ports_unchanged` and `units_unchanged`.
    It also holds the list of the ports and services that end in normal use, which the two checks leave out.
*   [tests/gateway_tests.rs](tests/gateway_tests.rs): the operations of the gateway against a test SSH server and a fake executor.
    The names of the test functions say what each case covers.
    The module `set_time` runs only with the feature `test-faults`.
*   [tests/ssh_tests.rs](tests/ssh_tests.rs): the SSH client against the test SSH server: its limits, its errors and each way that a run ends.
*   [tests/lookup_client_tests.rs](tests/lookup_client_tests.rs): the client of the lookup service against a fake service: the responses, the two reasons, the time limit, the connection limit, dropped requests and a service that starts again.
    Two tests use one client on several threads.
*   [tests/domain_tests.rs](tests/domain_tests.rs): the four domain operations against the fake lookup service: the roles, each refusal in order, the exact record lines, a failed DNS answer, the waiting run, the stop, the restart, and another record at the path.
*   [tests/lapse_tests.rs](tests/lapse_tests.rs): the lapse with `--lapse-seconds`, also in a `discover`, and the values of that argument.
    It runs only with the feature.
*   [tests/scope_domain_tests.rs](tests/scope_domain_tests.rs): each rule of the `[[domain]]` tables, with and without the feature `test-ranges`.
*   [tests/test_hooks_off.rs](tests/test_hooks_off.rs): a build without the feature has no test argument and refuses 10.0.0.1.
*   [tests/support/fake_lookup.rs](tests/support/fake_lookup.rs): the fake lookup service.
    The test accepts each connection and sends what comes back.
*   [tests/support/domain_gateway.rs](tests/support/domain_gateway.rs): a gateway in a temporary folder with the fake lookup service.
    Each test ends with a check of the record by [scripts/verify_chain.py](../../scripts/verify_chain.py).
*   [tests/support/backlog.rs](tests/support/backlog.rs): a socket whose backlog is full, for the tests on Linux.
    The unit tests of `src/fix_flow.rs` use it too.
*   [tests/support/full_pipe.rs](tests/support/full_pipe.rs): a full pipe whose reader does not read, for a standard error that blocks.
    The unit tests of `src/main.rs` use it too.
*   [tests/support/clock.rs](tests/support/clock.rs): moves tokio's clock past a time limit while a call runs, so a test does not wait in real time.
    The unit tests of `src/health.rs`, the tests of [crates/domain](../domain/README.md) and the unit tests of [crates/range-test](../range-test/README.md) use it too.
*   [tests/support/closed_port.rs](tests/support/closed_port.rs): a port that refuses each connection and that no other program can get during the test.
    The unit tests of `src/health.rs` and the tests of [crates/fetch](../fetch/README.md) and [crates/modeld](../modeld/README.md) use it too.
*   [tests/support/feed.rs](tests/support/feed.rs): folders of security data as `seawall-fetch` writes them, with small made-up data.
    The unit tests of `src/advisories.rs` use it too.
*   [tests/support/fix_approve_unknown.json](tests/support/fix_approve_unknown.json): the response of a `fix_approve` that ended `unknown`.
    A unit test of `src/fix_flow.rs` builds it, and a test of [crates/cli](../cli/README.md) reads it.
*   [tests/support/fix_settle.json](tests/support/fix_settle.json): the response of a `fix_settle` that left a plan `unknown`.
    A unit test of `src/main.rs` builds it, and a test of [crates/cli](../cli/README.md) reads it.
*   [tests/support/signing.rs](tests/support/signing.rs): approver keys made from fixed seeds, their approvers lines and their signatures over a block.
    The unit tests of `src/main.rs` use it too.
*   [tests/support/ssh_server.rs](tests/support/ssh_server.rs): the test SSH server on `127.0.0.1`.
    The integration tests, the unit tests of `src/main.rs`, `src/health.rs` and `src/read.rs`, and the unit tests of [crates/range-test](../range-test/README.md) share it.
    A test can change, hold or cut off a reply, or reset a connection, while a run checks a target.
    It can also name the user and give a command a script, so that the server streams lines as a probe does.
*   [tests/support/whole_lines.rs](tests/support/whole_lines.rs): reads a record while a gateway writes it, and waits for the end of its last line.
    The unit tests of `src/main.rs` use it too.
*   [Cargo.toml](Cargo.toml): the crate, its binary `seawall-gatewayd` and the features `test-ranges` and `test-faults`.
    `test-ranges` turns on the test hooks of [crates/domain](../domain/README.md#the-feature-test-ranges).

## Test

The build needs `helper/SHA256SUMS`.
In a new clone, write it first with `cargo run --locked -p xtask -- helper-build`.

Run the tests of this crate from the repository root, without a feature and with each one:

```sh
cargo test -p gateway --locked
cargo test -p gateway --locked --features test-ranges
cargo test -p gateway --locked --features test-faults
```