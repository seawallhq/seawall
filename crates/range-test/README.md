# crates/range-test

This crate is `seawall-range-test`, the range test.
It runs every range case against the machines of one run of `range/up.sh`.
It builds the gateway, the executor, the command line, the package shelf, the feed program and the setup program of the tree.
It runs the checks and the fixes of the tool through them.
It talks to the machines over SSH, with the keys and the pinned host keys of the run folder.
The fix cases and `refused-forced` read each fact and `pending` as `seawall-read` over SSH.
`guard-reverse`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `state-kinds` and `by-hand` apply their steps as `seawall-write`.
Only `helper-checksum`, `signed-plans`, `hardware-keys-only`, `default-expected`, `fix-closes`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `state-kinds`, `by-hand`, `decline`, `way-in`, `way-in-cut`, `way-in-old`, `check-service`, `validation`, `setup` and `feed-service` use the admin channel, the QEMU guest agent of each machine.
`helper-checksum` changes the helper of a clean machine through it and puts the first file back.
The next four and `state-kinds` read machine state through it.
`hardware-keys-only` also changes the approvers file through it.
`firewall-persist` reboots its machines and runs `systemctl` through it.
`firewall-reads` runs `systemctl` and replaces a firewall table through it.
After a failure, both also read the state of their machine through it.
`firewall-reload-idle`, `firewall-reload-busy` and `firewall-load-tables` start their script through it.
`by-hand` runs the commands of `seawall fix manual` through it, and reads and reboots its machines through it.
`decline` runs those commands through it too.
The three cases of the way in run their scripts through it, as root or as one account.
`validation` asks about the port, reads the SSH log, restarts its planted machines and puts them back through it.
`setup` and `feed-service` send their files and run their scripts through it.
After a failed case, the program also reads the state of the apt jobs of the default machines through it.

With `--suite domain`, the program runs the domain suite instead, on the containers of [range/domain/](../../range/domain/README.md).
"The domain suite" below describes it.
With `--suite copies`, it runs the copies suite, on a network of its own.
"The copies suite" below describes it.
The other sections describe the machine suite.

"Testing", "On the range", in [docs/designs/check_library.md](../../docs/designs/check_library.md), gives the range cases.
[range/README.md](../../range/README.md), "The range test", gives an overview.

## Run

Run it on Linux, from the repository root, after `range/up.sh`, as the user that ran `range/up.sh`:

```sh
cargo run --locked --release -p range-test -- --run <run folder> [--distribution <debian-13|ubuntu-24.04|debian-12|ubuntu-22.04>[,...]] [--case <name> | --cases <name>[,...]] [--built <folder>] [--out <folder>] [--export <folder>] [--bless-expected]
cargo run --locked --release -p range-test -- --build <folder> [--cases <name>[,...]]
```

It needs `cargo`, `gcc`, `python3`, `tar` and `xz`, and no root.
The run folder is `<dir>/run/` of `range/up.sh`.
It must hold `scope.toml`, `read_key`, `write_key`, `approver_ed25519` and `approvers`.
The cases `helper-checksum`, `default-expected`, `fix-closes`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `state-kinds`, `by-hand`, `decline`, `way-in`, `way-in-cut`, `way-in-old`, `check-service`, `validation`, `signed-plans`, `hardware-keys-only`, `setup` and `feed-service` use the admin channel.
They also need the socket `<machine>.qga` of their machine, and check it themselves.
After a failure, `firewall-persist`, `firewall-reads` and `by-hand` also read the socket `<machine>.qmp`, `<machine>.console-file` and the console file that it names.
When one of them is missing, the log says so.
The test never writes to the run folder.

Without `--case`, the program runs every case but `validation`, in this order:

1.  `build`
2.  The check cases: `full-check`, `clean-target`, `host-key`, `helper-checksum` and `helper-fails`
3.  The case of the default machines: `default-expected`
4.  The fix cases: `fix-closes`, `reverse`, `decline`, `health-fails`, `guard-reverse`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `state-kinds` and `by-hand`
5.  The cases of the way in: `way-in`, `way-in-cut` and `way-in-old`
6.  `check-service`
7.  `refused-forced`, `signed-plans` and `hardware-keys-only`
8.  `copy-shelf`
9.  `setup`
10. `feed-service`
11. `verify-chain`

Each case ends before the next one starts.
Only a run with `--cases` that has both `setup` and `feed-service` runs these two at the same time.
The legs of a pull request and of the merge queue get such a list.
The daily run and the run before a release get none, so their cases run one at a time.
The two share no machine: `setup` uses only the planted machines and `feed-service` only the clean ones.
Neither one uses the gateway of the range host or a record of the run.
Both run to their end, also when the other one fails, and the log has one `ok` or `FAIL` line for each.
The last line names the first failed case in the order above.

With `SEAWALL_CHECK_ALL=true` in the environment, `refused-forced` sends its whole list to every machine ("The case refused-forced" below).
A run of every case leaves `copy-shelf` out and prints `skip copy-shelf` with the way to run it ("The case copy-shelf" below).

`scripts/check-integration.sh` builds the programs with `--build` while the machines start.
Then it starts the built program itself, with every case or with the cases of one leg as `--cases`.
When `build` runs, it adds `--built <folder>`.
When `verify-chain` runs, it also adds `--export <dir>/fixes-record --out <dir>/signed-plans-record`.
[AGENTS.md](../../AGENTS.md) "The integration check" says when it runs which cases.

The options:

*   `--case <name>` runs one case.
    It first runs the cases that the case needs: `build` for `copy-shelf`, for `setup`, for `feed-service` and for each case that uses a gateway, and `build` and `fix-closes` for `reverse`.
    After `fix-closes`, it runs `reverse`, so that a run that passes leaves no fix applied.
    `verify-chain` checks the records of a run of every case, so `--case verify-chain` is a usage error.
    Only `--case validation` runs `validation`.
*   `--cases <list>` runs the cases of the list.
    They run in the order above, whatever the order of the list.
    The list has names with commas between them, such as `build,setup`.
    It must hold every case that one of its cases needs, and `reverse` when it has `fix-closes`.
    `verify-chain` needs `signed-plans` and each case that uses a gateway, except `validation`.
    An empty, unknown or repeated entry is a usage error, and so is `copy-shelf`.
    For each case that the list leaves out, the program first prints `range-test: left out: <case>`.
    The option takes no `--case` or `--bless-expected`.
*   `--build <folder>` builds the programs of the case `build` into `<folder>/bin/` and runs no case.
    With `--cases <list>`, it builds only the programs that these cases use.
    `seawall-copy-fetch` is in each build, because no case of the integration check uses it.
    It takes no other option, and the folder must not exist yet.
    It needs no range, so it can run while `range/up.sh` starts the machines.
*   `--built <folder>` makes the case `build` take the programs of an earlier `--build` and build nothing.
    The case then checks that each program that the cases use is there and that the two gateways differ.
    The option needs a run with the case `build`, and takes no `--bless-expected`.
*   `--distribution <list>` limits every case to the machines of the listed distributions.
    The list has one or more of `debian-13`, `ubuntu-24.04`, `debian-12` and `ubuntu-22.04`, with commas between them, such as `debian-12,ubuntu-22.04`.
    The entry `debian-12` stands for the value `debian 12` of `distribution` in the machines file.
    An empty, unknown or repeated entry is a usage error.
    The option goes with `range/up.sh --distribution`, whose `scope.toml` lists only those machines.
    A case that needs a machine of another distribution prints `skip <case>: <machine> is not in --distribution <list>` and does not fail.
    Only `helper-fails` needs one, `debian-planted`.
    `fix-closes` runs without it, but then it times no check.
    With Debian 13 chosen, a machines file without a Debian 13 machine `debian-planted` fails both cases.
    A case that takes one machine of a role takes the one of the first chosen distribution.
    The order is Debian 13, Ubuntu 24.04, Debian 12, Ubuntu 22.04, whatever the order of the list.
    Without `--distribution`, every machine of the machines file must be in the run's `scope.toml`.
*   `--out <folder>` makes the case `signed-plans` write its call lines to `<folder>/signed-plans.jsonl` ("The call lines" below).
    The case creates the folder when it is missing, and starts the file empty.
*   `--export <folder>` makes the case `verify-chain` copy the checked export of the fix cases' record to the folder.
    The folder must not exist yet, and its parent must exist.
    The option needs a run with the case `verify-chain`.
*   `--bless-expected` runs `build` and the check of each chosen default machine, and writes the expected files ("The expected files" below).
    It takes no `--case`, `--cases`, `--built`, `--export` or `--out`.
    It prints each path that it wrote.

Without `--build`, `--out` and `--export`, the program writes no file outside its scratch folder, the build folder and, with `--bless-expected`, `checks-library/expected/`.

Each case that passes prints `ok <case>`, and a skipped case `skip <case>: <reason>`.
The first failure prints `FAIL <case>: <what differed>` and stops the run.
For a wrong check line, the message has the items, the reason and the details of the results.
The items name the port of a finding, for example.
The details hold the error of a failed read.
After it come the last 20 lines of the output of the gateway and of the executor, when they wrote any.
Then comes one line for each default machine of the chosen distributions, with the state of its apt jobs ("The apt jobs after a failure" below).
A run on a range of `range/up.sh --planted` leaves these lines out, because the range has no default machine.
The last line is `range-test: PASS` or `range-test: FAIL <case>`.

| Exit | Meaning |
| --- | --- |
| 0 | Every case passed, or `--build` made the programs |
| 1 | A case failed, or the setup failed: `range-test: FAIL setup`. A failed `--build` prints `range-test: FAIL build: <why>` |
| 2 | A usage error. `--run` is missing, a flag is unknown, given twice or has no value, the case is unknown, a list of cases has an entry that it cannot have or lacks a case that it needs, the list of distributions has an empty, unknown or repeated entry, the case is `verify-chain`, two options do not go together as "The options" above says, the folder of `--export` or `--build` exists, or the parent of the export folder is not a folder. Or the run folder lacks a readable `scope.toml`, `read_key`, `write_key`, `approver_ed25519` or `approvers`. The program prints one line on standard error, then the usage line |
| 64 | Not Linux, for the machine suite. The program prints `seawall-range-test: Linux only` on standard error |

The setup reads the machines file: `SEAWALL_RANGE_MACHINES`, or else `range/machines.toml` of the tree, the file that `range/up.sh` read.
It takes the name, the role, the distribution and the address of each machine.
A planted machine without an address `127.0.0.<n>`, with n from 2 to 254, fails the setup.

## The scratch folder and the builds

The program works in a scratch folder under `TMPDIR`, or `/tmp`, and removes it at the end, also after a failure.
It copies the run's keys there with mode 0600, with the run's `approvers`.
It writes an approvers file with no key for the check cases, and an empty revoked file.
It also writes the configuration of the fix gateway: a guard delay of 120 seconds and a plan expiry of 3600 seconds.

The case `build` runs `cargo build --release --locked` on the tree for each set of programs that the cases of the run use, with `CARGO_TARGET_DIR` or else `target/` of the tree.
The sets are `copy-fetch` in every run, `setup` for the case `setup`, `fetch` and a static `gateway` for `feed-service`, and `gateway`, `executor` and `cli` for the cases with a gateway.
When no case of the run uses a program, it builds all of them.
For the cases with a gateway, it also builds the gateway `gateway-changed` from a changed copy of the tree in the scratch folder.
The copy leaves out `target/`, `.git` and a `CARGO_TARGET_DIR` that lies inside the tree under another name.
It has two changes, each for one case:

| The change | The case |
| --- | --- |
| `argument = "libde265-0"` in `checks-library/packages.toml` names `seawall-range-broken` | `helper-fails` |
| `SSH_RECONNECT_TIMEOUT` in `crates/gateway/src/health.rs` is 1 millisecond | `health-fails` |

Each change must match exactly once, or the case fails before the build.
The copy builds in `<build folder>/range-test-copies`, so that it never replaces a binary of the tree's own build.
Each copied file gets a new modification time, so that Cargo builds the copy again.
The two gateways must be different binaries.
With `--build <folder>`, the folder takes the place of the scratch folder, and the programs stay in it.

A case starts the gateway that it needs and stops the one before, with SIGTERM.
A process that still runs 10 seconds later gets SIGKILL, and one line on standard error gives its process id.
A fix gateway also has the executor, on the same scope file.
The test waits up to 30 seconds for each of them, until a connection to its socket succeeds.
Each gateway gives both roles to the primary group of the user that runs the test, and the executor serves that user.
A socket path over 107 bytes fails the case before the start: set a shorter `TMPDIR`.

## The scope files

Each case writes a scope file of its own in the scratch folder, with only the targets that it uses.
So one case never changes another.
The file keeps every key of the run's `scope.toml` but the host:

*   The check cases and `default-expected` put `SEAWALL_RANGE_TARGET_HOST` (default `127.0.0.1`) as the host.
    A gateway in a container sets `host.docker.internal`.
*   The fix cases put each planted machine's own address as its host, so that the health check `tcp_connect` reaches its port 8080.
    The fix cases share one gateway and one scope file.

The test's own SSH calls go to the forwards on `127.0.0.1` of the run's `scope.toml`.

## The records

The cases write two records, each with its own gateways:

*   The check cases and `default-expected` write `record-inspect` with the installation `test-inspect`.
*   The fix cases write `record-fixes` with the installation `test-fixes`.

Every gateway takes the `config.toml` of the scratch folder with `--config`, so `check` uses the default check deadline of 900 seconds.
The table `[advisories]` of that file names a folder that does not exist, and `--advisories-dir` names one in the scratch folder.
So no case reads the security data of the machine that runs the test or writes to its folders.

`verify-chain` stops the gateways, exports each record with `seawall evidence export`, and runs `scripts/verify_chain.py` on each export.
With `--export`, it copies the export of `record-fixes`, so the export that the step `conform` reads holds only the lines of the fix cases.

## The check cases

Each check case runs `seawall --json check` and checks its JSON.
Each response must be `ok` with a fingerprint.
Each check line must have a fingerprint of 64 hexadecimal digits.
`full-check` then runs `seawall check` a second time, in its text form.

| Case | Gateway and target | What passes |
| --- | --- | --- |
| `full-check` | `gateway-main` on the planted and clean machines, with `--profile strict` in the first call | Exit 1. One line for each check on each target, no more. Each check is `finding` with no reason on each planted machine, except those of `NOT_PLANTED`, which are `clean`. Each check is `clean` on each clean machine. The checks of `NEVER_CLEAN` are `finding` on every machine. The checks of `VARIANT_ONLY` are `clean` on the planted machines too, because only a variant plants them. The checks of each machine must be those of `CHECKS` in [src/inspect.rs](src/inspect.rs) that the library has for its release. `range/plants.toml` must give the same states. The second call prints and exits as "The text form" says |
| `clean-target` | `gateway-main`, `--target` the clean machine with `--profile baseline` | Exit 0, and each check is `clean`. The checks are those of `baseline` in the built-in library, and the ones that they require. The default profile of the range is `strict`, where the checks of `NEVER_CLEAN` are a `finding` |
| `host-key` | `gateway-main`. The scope file pins the clean machine's host key for the planted machine, `--target` the planted machine | Exit 1, and the one line is `refused` with no check and `host_key_mismatch` |
| `helper-checksum` | `gateway-main`, `--target` the clean machine, whose helper has one more byte | Exit 1, and the one line is `refused` with `helper_checksum_mismatch`. The first helper is back at the end, with the same SHA-256 |
| `helper-fails` | `gateway-changed`, `--target debian-planted` | Exit 1. `package-below-fixed` is `check_failed` with `read_failed`, and its one result for `seawall-range-broken` has `read_reason` `cannot_read`. Each other check has its state of `full-check` |

`helper-checksum` changes the helper through the admin channel.
It writes a copy with one more byte beside the helper and keeps the first file as `/usr/local/sbin/seawall-helper.range-first`.
Then it moves the copy into place.
It puts the first file back, also after a failure.
When the file `seawall-helper.range-first` is already there, an earlier run was stopped before it put the helper back.
The case then fails and names the file.
Move the file back to `/usr/local/sbin/seawall-helper`, or start a new range.

`range/provision.sh` leaves `seawall-range-broken` half-installed on `debian-planted` only.

`full-check` judges the JSON two times.
The first time, it takes the states from the lists in [src/inspect.rs](src/inspect.rs).
The second time, it takes the list of checks from `range/plants.toml`:

*   Each check that the file plants for the distribution is `finding` on the planted machine and `clean` on the clean one, with no reason.
*   A check with `not_on_range` must have one line on each machine, in any state.
*   A line for a check with no plant for the distribution fails the case.
*   When a check is `not_checked` with `requirement_not_met`, the message names the required check.

The message has the errors of both, and those of the second start with `by range/plants.toml: `.
The case uses the machines with their base plants only.
It does not check the plants of a variant.

A call with an unexpected exit status fails the case.
The message holds the first 2000 bytes of its standard output and the first 500 of its standard error.
When the text form or the answer of `status --run` is wrong, the message holds the same parts of the text call.

### The text form

The second call of `full-check` runs `seawall check` without `--json` and without `--profile`, on the same gateway and scope file.
It must exit 1 and print exactly these lines, in this order:

1.  `run: <corr>`
2.  One line for each target, which starts with `<target> strict `.
    When checks of the library have no rule for the release of the target, the line with their number follows.
    The case takes the number from the library.
    On a release that runs every check, such a line fails the case.
3.  `<target> <check> <state>` for each check line of the JSON response, in the same order
4.  `fingerprint: <64 hexadecimal digits>`

The target lines come in the order of the `targets` array of the JSON response.
That array must name each planted and clean machine once, and no other.

Then the case runs `seawall --json status --run <corr>`.
The answer must have the same `corr`, the state `complete`, and an `exit` equal to the exit status of the text call.

When every part passes, the case prints each line of the text as `range-test: full-check: <line>`.
One more line gives the time of the first line, the exit status and the time of the exit.
The case does not check the times, so a slow host cannot fail it.

## The default machines

### The expected files

`checks-library/expected/<distribution>.toml`, one file for each distribution, holds the expected state of each check on the `default` machine of the distribution.
It has a header comment and one `[expected]` table, with one `"<check id>" = "<state>"` line per check, sorted by id.
A state is `clean`, `finding`, `check_failed` or `not_checked`.
Another table or key fails the case.

`--bless-expected` writes the files from a range run.
A pull request can change a state through an image pin, a snapshot or a check.
That pull request also changes the file, so its diff shows the changed default.

### The case default-expected

The case runs `seawall check --target` on the default machine of each chosen distribution, with `gateway-main`.
The command must exit 0 or 1, and the `exit` of its JSON must be the same.
Each line must be for that machine, with a check and a state.
The set of checks and states must equal the file, both ways.
A difference names each check id with the state of the file and the state of the run.
The case reads every machine before it fails, and the error has one line for each machine that failed.

### The one call of a check

One check run of a target makes one call of the helper.
`default-expected` tests that on the same check run.
Before the run, it reads `systemctl show -p NAccepted seawall-check.socket` through the admin channel.
After the run, it reads the count again.
The count must have grown by exactly 1.
The journal of `seawall-check@*` must then have exactly two new lines of the way in: the `call` line with the uid of `seawall-read` and `inspect batch`, and the `exit` line with 0.
The `exit` line can come after the answer, so the case reads the journal again for up to 10 seconds.
When a state differs too, the line of the machine has both errors, with `; ` between them.

## The timed check

`fix-closes` checks a machine after each fix.
The first of these checks on `debian-planted` is `seawall check --profile strict --target debian-planted`, and the case measures the whole command.
The command must end within 120 seconds.
The target must have a line for each `strict` check of its distribution, and no line can be `check_failed`.
So a run that read nothing cannot pass because it was fast.
The run must make exactly one connection to `seawall-check.socket`, counted as in `default-expected`.
The case prints the time that it measured.
When `--distribution` leaves out Debian 13, the case times no check.

## The fix cases

The fix cases plan, approve and reverse the fixes of three reversible checks on the planted machines.
These are the checks whose step the helper performs.
They go through `gateway-main` and the executor, and through `gateway-changed` for `health-fails`.
Each approval signs outside `seawall`, because the range has no terminal and its test approver key has no passphrase.
The case runs `fix export` to a new folder and signs the block with `approver_ed25519`.
Then it runs `fix approve --signatures` on that folder.
The gateway reads the run's `approvers`, which names the user that ran `range/up.sh`.

The case reads each fact as `seawall-read` over SSH, as the tool sees it: `inspect ssh_password_login`, `inspect account_state guest` and `inspect listening 8080`.
It reads `inspect pending` the same way.
Each response of the command line must have a fingerprint.

| Case | What it does | What passes |
| --- | --- | --- |
| `fix-closes` | For each of those three checks on each planted machine: `fix plan`, `fix approve`, then `seawall check --target` | `fix plan` exits 0 with a plan id for the check. The plan state is `applied`. The check exits 0 or 1, and the check is `clean`. A planted machine without one of the three findings fails the case, because `fix plan` then exits 1 with `not_a_finding`. The first check of `debian-planted` also meets the limits of "The timed check" |
| `reverse` | `fix reverse` of each of those plans | The plan state is `reversed`. The fact equals its value before the plan, and `pending` does not list the plan id |
| `decline` | For each of those checks on each planted machine: `fix plan`, `fix export` and a signature, then `fix_decline`, the signed `fix_approve`, the commands of `fix manual` as root, and `seawall check --target`. Then a restart of the gateway, each `fix_approve` again, one more check and the printed undo | The state is `declined`, and the approval is refused with `plan_not_pending`. `fix manual` prints the text whose SHA-256 the request had. The check is `clean`, and its entry has the plan in `not_changed_by_seawall`. After the restart, the approval is refused with `unknown_plan`, and the text output still says since when Seawall did not make the change. After the undo, each fact equals its value before the plan, and no file of the commands is left |
| `health-fails` | With `gateway-changed`, `fix plan` and `fix approve` for each of those checks on each planted machine | `fix approve` exits 1. The plan state is `reversed`, and the one `ssh_reconnect` line failed with `timeout`. The fact equals its value before the plan, and `pending` does not list the plan id |
| `guard-reverse` | On each planted machine, `ssh_disable_password_login`, `account_lock guest` and `firewall_restrict_port 8080 10.0.0.0/8`, applied as `seawall-write` with a guard delay of 30 seconds and no `confirm` | Each apply exits 0, and each fact changes. Within 120 seconds of the last apply, `pending` lists none of the plan ids, and each fact equals its value before the apply. Then root applies the firewall step with no service, and the same holds for it. The case reads `pending` every 5 seconds |
| `firewall-persist` | On all planted machines at the same time, `firewall_restrict_port 8080 10.0.0.0/8`, applied as `seawall-write` with a guard delay of 600 seconds. First with a reboot before `confirm`, then with `confirm` and a reboot, then with `reverse` and a reboot | The port is open after the first reboot, `confirm` exits 1 and `reverse` exits 0. The port is restricted after the second reboot, after a start, a reload, a restart and a stop of `nftables.service`. After `reverse` and the third reboot, the port is open, and neither the table nor its files are left |
| `firewall-reads` | On all planted machines at the same time, the same step, confirmed, with `nftables.service` stopped. Then 2000 reads of `listening 8080` while the table is replaced, and `reverse` | The port is open before the step and after `reverse`, and restricted in each of the 2000 reads. There are at least 500 replacements |
| `firewall-reload-idle` | On each planted machine, the same step, confirmed. Then the part `idle` of [src/reload.py](src/reload.py) runs as root on all planted machines at the same time. It reloads `nftables.service` 300 times and restarts it 40 times while it opens connections to port 8080 from an address outside the list | The script ends with success and `end` as the last line of its result file, and the file has each phase and fault of the part once, with all its rounds. No connection gets through and no read of `listening 8080` gives `allowed`. After `reverse`, the port is open and the table file is gone |
| `firewall-reload-busy` | The same with the part `busy`: the same reloads and restarts, with more busy loops than processors beside them | The same |
| `firewall-load-tables` | The same with the part `load-tables`: 2,000 runs of `load-tables`, and then the faults below | The same |
| `state-kinds` | On each planted machine, a signed block for each of the three steps of `guard-reverse`. First each block with the words of each other step, then `apply cancel` of each block. Then a new block for each step, applied as `seawall-write` with a guard delay of 600 seconds and reversed. The account plan and the firewall plan lose their names directly before the `reverse` | Each call with the words of another step exits 64 with `plan_mismatch`, and `inspect nonce` of the block prints `unused`. After `apply cancel`, it prints `used`. Each applied plan has its folders and files in the folders of its kind, with the expected owner, mode and type. `seawall-read`, `seawall-write` and `nobody` cannot open the lock file, and they see the names of the plans. `pending` lists each plan until its `reverse`, and each fact then equals its value before the apply |
| `by-hand` | On each planted machine, at the same time. First the three steps of `guard-reverse`, applied and confirmed as `seawall-write`, then a reboot and `reverse`. Then the commands of `seawall fix manual` for the same plans, run as root through the admin channel, a start, a reload, a restart and a stop of `nftables.service`, a reboot and the printed undo. Last, the printed SSH and firewall commands with a guard delay of 30 seconds and no confirm step, and the printed undo after the timers | Each printed command answers as its text says. The drop-in, the shadow line of `guest`, the rules, the table file and the three facts are the same in both forms, after the change and after the reboot. The hand-made table is loaded after each command to `nftables.service`. After each undo, they are as before. Within 120 seconds, the timers undo both changes. After each printed undo, no file of the commands is left |

`decline` runs the printed commands on all planted machines at the same time, and their undo too.
The machines share the gateway and its record, so no request goes to the gateway while these commands run.
The requests go out one after the other, first those of one machine and then those of the next.
One restart of the gateway serves all machines.

`decline` sends `fix_decline` and `fix_approve` on the socket of the gateway, because `seawall fix decline` needs a terminal.
The user of the range has both roles, so the refusal of an operator is a case of the tests of `crates/gateway`.
Its lines are in the record of the fix cases, so the conformance check and `verify-chain` read them too.

`guard-reverse` stands for a tool that is gone.
The case sends the steps itself and never confirms them, so the target's own timer reverses them.
The record holds no line of it.
The case builds each plan block with `PlanBlock::to_bytes` of `crates/protocol`, as the gateway does.
The block has the guard delay 30 and the fingerprint of the target's `host_key` in `scope.toml`.
It also has a `not-after` time one hour ahead and a random nonce.
It signs the block as `signed-plans` does.
The plan ids are `guard-ssh-`, `guard-account-` and `guard-fw-`, each with 16 hexadecimal digits after it.

`firewall-persist` builds and signs its blocks the same way, with the guard delay 600 and the plan ids `persist-open-<16 hexadecimal digits>` and `persist-kept-<16 hexadecimal digits>`.
The record holds no line of it.
The guard delay is longer than a reboot, so the timer cannot be what removed the rule.
For each reboot, the case reads `/proc/sys/kernel/random/boot_id` through the admin channel and runs `systemctl --no-block reboot`.
It waits at most 3 seconds for the answer to that call, because the guest agent can stop before it answers.
It then waits up to 180 seconds for a new boot id and for the planted listener.
During this wait, each read of the boot id ends after at most 5 seconds, and the case then reads again.
A machine that does not come back fails the case.

When one machine fails, the others still run to their end.
The message of the case has the error of each failed machine, with the machine and the step.
Before that message, the case prints three parts about each failed machine.
A space stands for each control character of the machine and of QEMU.

The first part comes from the machine itself, through the admin channel:

*   The addresses and the listening TCP ports.
*   The state of the units for the network, SSH and the firewall, and the jobs that systemd still runs.
*   The last warnings of systemd in this boot, such as a job that it dropped to break an ordering cycle.
*   The mode, the owner and the size of the `authorized_keys` file of `seawall-read`.
*   The last journal lines of `ssh.service`, `nftables.service` and `seawall-firewall.service`.
*   The output of `nft list ruleset`.

When the agent does not answer, one line says so instead.

The second part comes from the QEMU process of the machine, on the socket `<run folder>/<machine>.qmp`:

*   Whether the machine runs, such as `running`.
*   The registers of each processor, without the floating-point and vector registers.
*   The two values that `range/up.sh` clears at each reset ([range/README.md](../../range/README.md), "The range host").

When the console ends with `reboot: Restarting system`, the machine stopped before Linux started again.
The registers then tell where: `HLT=0` means that the processor still runs code, and `RIP` gives the address of that code.
When QEMU does not answer, one line gives the reason.

The third part is the last 20 lines of the machine's console.

`state-kinds` builds and signs its blocks the same way, with the guard delay 600 and the plan ids `kind-ssh-`, `kind-account-` and `kind-fw-`, each with 16 hexadecimal digits after it.
The record holds no line of it.
It reads the owners and modes with `stat` through the admin channel, and it opens the lock file as each account with `runuser`.
If the case fails, the timers of the target reverse its steps.

`by-hand` builds and signs its blocks the same way, with the plan ids `hand-ssh-`, `hand-account-` and `hand-fw-`, each with 16 hexadecimal digits after it.
The block of the account has no guard delay, as in a plan of the gateway.
The case makes the printed commands from the same blocks with `protocol::by_hand`, and does not run `seawall fix manual`.
Before it compares the two forms, it gives both firewall tables one name.
It shows only the SHA-256 of the shadow line, because the line has the hash of a password.
The admin channel has no login, so the case accepts any answer of `logname`.
It moves `seawall-range.nft` out of its folder while it runs.
It reboots a machine and prints its state after a failure as `firewall-persist` does, with `by-hand` as the name in the log lines.
While the case waits for the timers of the printed commands, it reads the state again after each pause of 5 seconds.
When a timer removes the SSH drop-in during a read, `inspect ssh_password_login` can fail.
Its answer is then `an sshd configuration file cannot be read` or `sshd -T failed`.
During this wait, each of these two answers leads to a new read within the limit of 120 seconds.
Every other error fails the case at once, and so does each of the two answers after the wait.

A planted machine has `nftables.service` enabled and the table file `seawall-range.nft`.
That file has no mark, so a boot does not load it and `seawall-firewall.service` ends `failed`.
Before the first reboot, the case disables the service and moves the file out of the folder.
At its end, it enables and starts the service, then moves the file back.
The fact `seawall_tables` must then have its first value again.

After the second reboot, the case first checks that `seawall-firewall.service` is `active` and that the fact `seawall_tables` gives `loaded`.
`nftables.service` is disabled and did not start yet, so the boot unit alone loaded the table.
Before this reboot, the case adds a drop-in to each network service in the `Before=` line of the unit's file.
The drop-in writes the output of `nft list tables` to a file in `/run` before the first start of the service.
After the reboot, at least one of these files must be there, and each one must name the table of the plan.
So the rule was in the kernel before the network started.
The case then removes the drop-ins and the files.
The case then starts, reloads, restarts and stops `nftables.service`.
The table must be there after each one.

`firewall-reads` builds and signs its block as `firewall-persist` does, with the plan id `reads-<16 hexadecimal digits>`, and sets the same plants aside.
It stops `nftables.service`, applies and confirms the step, and reboots no machine.
A script on the machine then replaces the table with `nft -f` again and again.
Beside it, the script runs `seawall-helper inspect listening 8080` as root, 100 times in each of 20 runs.
Each replacement is one transaction, so the rule is always in force.
A run starts no new read after 45 seconds and prints its counts so far.
After a run with a failed, a wrong or a missing read, no other run starts.

Each read must succeed and find the port restricted.
The case also fails with fewer than 2000 reads on a machine.
It fails with fewer than 500 replacements too, because then the reads and the changes did not overlap enough.
The log has the counts of each machine.
The reads take longest on Debian 13.
The likely reason is a listing of its `nft` 1.1.3 that has a table twice: the helper drops it, waits 200 ms and lists again.

The third reboot of `firewall-persist` tests a server with two firewall services that conflict.
The range does not install firewalld, so the unit `seawall-range-firewall.service` stands in for it.
It has the `Conflicts=nftables.service` of `firewalld.service` and its order before the network, and runs only `/usr/bin/true`.
It sets `DefaultDependencies=no`, because cloud-init starts the network before `sysinit.target`.
The default order after that target makes an ordering cycle at each boot.
systemd then breaks the cycle by dropping a job at random.
The case enables it together with `nftables.service`.
After the reboot, this unit and `seawall-firewall.service` must be `active`, and the table must be loaded.
The case then removes the unit and disables `nftables.service` again.

After that, it puts a bad table file with the mark `confirmed` beside those of the good one.
Without the mark, `load-tables` leaves the file out:

*   A restart of `seawall-firewall.service` fails, the unit is `failed`, and the port stays restricted.
*   A reload fails, the unit stays `active`, and the good table is loaded again after the case deleted it.

The case also sends `load-tables` as `seawall-write`, which the helper refuses with `unknown mode`.

`firewall-reload-idle`, `firewall-reload-busy` and `firewall-load-tables` use the plan id `reload-<16 hexadecimal digits>`, and set the same plants aside as `firewall-persist`.
They run one part each of the same script, need no other case, and can run on different machines.
The guest agent ends a program after 60 seconds, so the script runs as the transient unit `seawall-range-reload.service`.
systemd ends that unit after 15 minutes.
The case looks at each unit every 5 seconds, and fails when one still runs after 17 minutes.
The script writes its counts to a result file after each phase and every 20 rounds, and the case prints them.
A failure names the machine, the state of the unit and the lines so far.

The script makes a network namespace with an address of `198.51.100.0/24`, and opens connections from there without a pause.
It tries no step a second time.
It fails when a connection gets through, when a read beside the reloads gives `allowed` or when a command fails.
Each part starts with the control, 20 reloads without `00-seawall.conf`.
At least one connection must get through, or the script cannot see a gap.
These connections come from an address of their own, because the table accepts packets of a connection that the kernel still knows.
Each part has other addresses, for the same reason.

Then comes the part itself:

*   `idle`: 300 reloads and 40 restarts, with a reader of `listening 8080` beside them.
*   `busy`: the same with more busy loops than processors.
*   `load-tables`: 2,000 runs of `load-tables` with four readers beside them, and then the faults.
    Before the faults, the script restarts `seawall-firewall.service`, which must be `active`.
    After each fault, the script flushes the ruleset and reloads, then flushes it and restarts.
    The operator's table and the table of the plan must be there after both, and `seawall-firewall.service` must be `active`.

For each phase, the script reports what it counted: the commands that ended well and their verb, the processes that ran beside them until the end, and the address of the connections.
`Reloads::plan` in [src/fixes.rs](src/fixes.rs) lists these values for each phase, and each fault.
A case fails when its script reports another list.
Unit tests compare the lists with those of the script and with the full set.
So no round and no fault can get lost between the cases.
One of them runs each part with [src/reload_fake.py](src/reload_fake.py), which takes the place of the commands and processes.
The test compares what the script reports with what the script does.

On Ubuntu 22.04, `nft` sometimes cannot list a ruleset that changes, and `inspect` then exits 1.
The script counts such a read as `no_value`, and it does not fail the case.

The faults are:

*   A ruleset file with an error: the reload fails and changes nothing, and a restart fails and keeps the table of the plan.
*   A ruleset file with an `include` line.
*   A missing helper: the operator's rules load, and `seawall-firewall.service` is `failed`.
    The table of the plan loads once the helper is back and the unit restarts.
*   A lock of the table files that is held for 13 seconds.
*   An `override.conf` with another ruleset file.
*   No `00-seawall.conf`.
*   No `00-seawall.conf`, and an `override.conf` that adds a command with a second ruleset file.
    Both files must load.
*   A unit file of the operator with another ruleset file, which `seawall-path.conf` names.
    The script tests it before and after a second install of both drop-ins.
*   A ruleset file outside `/etc` with a relative `include`.
    `load-ruleset` refuses the file, and the same tables load as with `nft -f`.
*   A table file that its group can write.
    After a reload, a restart, a stop and a start of `nftables.service`, the table is missing and `listening 8080` gives `allowed`.
    `seawall-firewall.service` must be `failed`, and the journal must name the table, port 8080 and the reason.
    `nftables.service` must not fail.
    With the right mode and a restart of the unit, the port is restricted again.
    A control with the earlier drop-in comes first: both services must stay `active`, or the case cannot see the fault.
*   The same with a table folder that its group can write.
*   A program that deletes the table right after a load, in place of `nft`.
    With one delete, the new tries of the same load are enough, and the journal has no failure.
    With 5 deletes, the load gives up, and the restart of `seawall-firewall.service` loads the table.

At its end, the script puts every file back, with its text and its mode, and restarts `seawall-firewall.service`.

A run that fails in `fix-closes` can leave a fix applied on a planted machine.
End every run with `range/down.sh`.

## The cases of the way in

[helper/install.md](../../helper/install.md), "The way in", describes the sockets that these cases test.
Each step below runs through the admin channel, unless it names SSH.

`way-in` runs on every machine of the chosen distributions.
Steps 1 to 4 run on all machines at the same time.
Step 5 then runs on one machine after the other, because the load of the other machines can make it slower than its 2 seconds:

1.  The sockets are enabled and active, and each socket file has its owner, group and mode, as in step 7 of `helper/install.md`.
    `ask inspect approver_keys` gives a value.
2.  `seawall-read`, `seawall-write` and `nobody` each send one call to the socket of the checks and to each fix socket.
    The account of a socket gets the answer of the service.
    Any other account gets `Permission denied` and exit 1.
    A script then connects to the four inner sockets of the reads as each account, and only `seawall-check` gets a connection.
3.  Each account tries to overwrite, remove and rename its key file and its folders.
    Every try must fail, and the file must stay the same.
4.  A script holds the lock of the helper and starts a `reverse` as `seawall-write`, which then waits.
    No folder has the name of its plan, so the call goes to the service of the account fix.
    Its service must have a time limit of 5 minutes.
    The script kills the service, and the call must exit 4.
5.  A Perl script opens and closes 300 connections to `check.sock` within 2 seconds.
    The next call must get an answer within 30 seconds, and the socket must be active.

`way-in-cut` runs on all planted machines at the same time.
A failure on one machine does not stop the others.
The message of the case has the error of each failed machine.
On each machine:

1.  A transient unit holds the lock of the helper.
2.  The case sends a signed `apply ssh_disable_password_login` with a guard delay of 30 seconds over SSH.
    It waits until the whole call is in the socket.
    The service takes the lock before it reads the call, so its journal has no line yet.
3.  It closes the SSH connection, then frees the lock.
4.  The fact must change within 30 seconds, and the timer must reverse it within 120 seconds.

`way-in-old` runs on the planted machine of the first chosen distribution.
It gives the accounts the home folders, the key lines and the `sudo` rule of an earlier version, beside the new helper.
Each of six calls over SSH must exit 64 with the reason that names "Replace an earlier helper", also `inspect helper_checksum`.
The case then puts the new way in back and checks it as in step 1 of `way-in`, also after a failure.

## The case of the check service

`check-service` runs on every machine of the chosen distributions at the same time, through the admin channel.
A failure on one machine does not stop the others.
The message of the case has the error of each failed machine.
Each line in the log names its machine.
The last line of each machine gives the time of its longest script.
A script that takes more than 60 seconds fails the case.
On each machine:

1.  A script closes some files and folders that a fact reads, and plants a value in each.
    One of the closed files is behind a link, and one is an sshd drop-in of mode 0600.
    It also starts a listener in a control group with the name `ssh.service`, inside the group of another service.
    `listening_ports` must name the outer service.
    It also gives an account a home folder in `/var/tmp`, and adds a folder in `/tmp` to the `PATH` of root.
    The case then sends one batch of every fact to the helper as root, and the same batch through the socket as `seawall-read`.
    Every status and every value must be the same, and every planted value must be there.
    When a value differs, the case compares both again, at most 3 times, because a service of the machine can start between the two batches.
    The planted `seawall-range-restart.service` restarts every second, so the case compares only its name.
    journald can archive a journal file between the two batches, so the case leaves out an archived file that only one answer names.
    When all 3 comparisons fail, the error gives the first difference of each.
    The batch asks for a `scan` without the folders whose files change all the time, such as `/var`.
    It also leaves out `/mnt`, where the second disk shows some of these files again.
    Last, the case prints a `scan` of the whole machine to the log.
    It must end with `complete`.
    A planted file is in a folder that is mounted at two paths, and it must have one line under each path.
    The second mount covers a `tmpfs`, as a disk at `/tmp` does on Debian 13.
    The planted folder must have one line at `/tmp`, also on a machine with `/tmp` on its second disk.
2.  A script asks the file reader for paths that it must refuse, such as `/etc/security/opasswd`, a host key and a link.
    It also calls the SSH reader and the firewall reader, with paths and words that they must refuse.
    Each program run of the two must work.
    It also gives an include of rsyslog a closed file outside the list, and the check service must say that it cannot read it.
3.  A script starts the check service and the file reader with one right too many, as another user and without the filter of system calls.
    It also starts the SSH reader and the firewall reader without their right.
    Last, it starts the firewall fix with another capability, as root, with all of `/proc` and with the `/run` of the machine.
    It does the same with the SSH fix, as `nobody` in place of root.
    It also starts the SSH fix without its capability and without the filter of system calls.
    Two more starts have an `/etc` or a `/home` that the service can write.
    The four services of the reads without root and both fixes also start with mounts that are not private.
    Each must answer `sandbox_missing`.
    It also starts the undo of an SSH fix with all of `/proc`.
    The journal of the undo must have the same answer, and the saved state must still be there.
    A second undo can write in `/srv`, as after a mount that systemd cannot close.
    Its journal must name `/srv`, and the undo must go to its end.
    The undo of a firewall fix starts with mounts that are not private.
    It must leave the saved state, and the same undo with the real unit must go to its end.
4.  A script mounts a file system while the check service, the readers, the firewall fix and its undo run.
    None of them must see it.
    Without `MountFlags=private`, the same probe must see it in each, so a probe that sees nothing fails the case.
    The log has the number of mounts in each service.
    Then the script makes three automounts whose mount takes 15 seconds.
    The one below `/srv` has the home folder of a planted account and the files of an `Include` line of `sshd`.
    The one below `/usr/lib` is in a folder that the firewall fix sees.
    The one at `/home` is there because systemd can start it before a service of the reads runs.
    `accounts` must give `not-mounted`, and the facts of `sshd` must exit 1, in the service and as root.
    The two checks of home folders must give `cannot_tell` on that line.
    The facts, a signed firewall fix and its undo must each end in less than 15 seconds.
    The table of the fix must be there after the fix and gone after the undo.
    The three mounts must stay inactive.
5.  A script tries the calls that reach another process or make one wait.
    It does this in the place of a program that the SSH fix or the firewall fix starts.
    It plants the state of an applied SSH plan, and later that of an applied firewall plan.
    For each fix and for its undo, it puts a stand-in in the place of `sshd` or `nft`.
    The stand-in for `sshd` checks that `/run/sshd` is the empty, read-only folder of the unit.
    It also tries to write in `/home` and `/root`, which `ProtectSystem=strict` leaves open, and must fail there.
    The same holds for a folder of `/srv` whose automount is not mounted when the service starts.
    A service that starts the automount can write there.
    Each stand-in tries the calls on a process of root, on one of `nobody` and on one of `seawall-fix-firewall`.
    It then runs the real program.
    Each call must be refused, and the undo of the plan must go to its end.
    Root without limits makes the same calls first, and there each one must work.
    So a wrong number or argument fails the case.
6.  A script puts an attack program in the place of the helper.
    It does this in the five services of the reads and in the services of the firewall fix and the SSH fix.
    The program must be able to do exactly what the table in [docs/threat-model.md](../../docs/threat-model.md), "What the services on a target can do", says.
    A check service, each reader and each of the two fixes run at the same time.
    The program tries each path also through their root folders.
    For each of the two fixes, the script finds the processes with the same user and group.
    It takes those with no capability that the fix lacks.
    The kernel lets the fix look into them when nothing else stops it.
    So the program tries each one and must reach none.
    The log of the case names them.
    For the SSH fix, `systemd-localed` must be one of them.
    The script closes `/etc/shadow` and its copies, `/etc/sudoers`, `/boot/grub/grub.cfg` and `opasswd` to other accounts while it runs, because a planted machine has them open.
    It plants keys and sockets of root in `/etc`, in `/run` and in a new folder of `/`, which no unit names.
    Two processes of root run during the attack: `systemd-localed`, and one with the rights of `seawall-firewall.service`.
    The program tries to read files and memory through them.
    When one of the two does not run, the case fails, because a "no" of the program shows nothing then.
    The program tries two ways to have systemd start a unit: `systemctl`, and a message about a new device, as udev sends it.
    The script looks whether the planted unit of the device runs.
    In the root service it must run.
    The script also prints `kernel.yama.ptrace_scope`, which decides the four rows on the memory of a process.

The case puts everything back, also after a failure.
A unit test compares the table of the document with the one of the case.

## The case of the questions

`validation` shows from the network that the fixes of `ssh-password-login` and `management-port-public` work.
An inside check reads files and rules on the machine.
A question asks the running machine what it does.
The case runs on the planted and the clean machine of each chosen distribution, and only `--case validation` starts it:

```sh
cargo run --locked --release -p range-test -- --run <run folder> --case validation
```

It asks two fixed questions:

*   Which login methods does the SSH server offer?
    The program connects to the server and checks the pinned host key and its signature.
    Then it sends one login request for the user `seawall-question`, which no machine has.
    The request names a login method that does not exist, so the server only answers with its list.
    The program sends no password, no key and no request for the method `none`.
*   Does port 8080 open?
    [src/validation.py](src/validation.py) runs as root on the machine and makes a network namespace with two addresses.
    `outside` is 203.0.113.2, which the fix shuts out, and `allowed` is 172.31.255.2, which it lets in.
    The script only opens a connection and closes it.
    Before and after its tries, it connects to the SSH port from the same address, as a control.

Nobody can give the case another address, user name or text.

An answer is `yes`, `no` or `not known`.
The answer is `not known` when anything is in doubt, for example:

*   A control does not open, or a try ends with an error.
*   The list of login methods is empty.
*   The server has another host key.
*   A `Match` block of the SSH server sets a login method, because another user can then get another list.

Each phase must give exactly these answers, or the case fails:

| Phase | What the case does first | Inside check | SSH offers a password | `outside` | `allowed` |
| --- | --- | --- | --- | --- | --- |
| `before` | Nothing | `finding` | yes | yes | yes |
| `after` | Plans, approves and applies both fixes | `clean` | no | no | yes |
| `after_restart` | Restarts the machine | `clean` | no | no | yes |
| `undone` | Reverses both fixes | `finding` | yes | yes | yes |
| `files_only` | Turns password login off in the files, without a reload | `clean`, for SSH alone | yes | not asked | not asked |
| `clean`, on the clean machine | Nothing | not read | no | no | no |

In `files_only`, the files are right and the running server still takes a password.
The inside check cannot see that.
In `before`, the case also asks from `outside` without a route, and the answer must be `not known`.

After each SSH question, the case counts lines of the SSH log.
There must be one `Invalid user` line for `seawall-question`, and no `Failed none` or `Failed password` line.
The planted log level hides these lines, so the case sets `LogLevel VERBOSE` on the planted machines while it runs.

A newer SSH server shuts out an address that asks for unknown users again and again.
So the case waits 60 seconds after each question before it connects to the same machine again.

At its end, also after a failure, the case puts each planted machine back.
It reverses the fixes that are left and removes its files.
It loads the planted kernel modules again, starts rsyslog and sets the modes below `/var/log` that a boot changed.
Then it compares every check state and every planted fact with the ones from before, and names each difference.
It leaves out what a restart changes by itself:

*   The facts `active_units` and `glob_meta journal_files`.
*   The lines of `glob_meta journal_dirs` for folders in `/run/log/journal`, because journald makes a new one there.
*   The lines of `listening_ports` for a port that no plant names, because some services choose a new port at each start.
*   Whether `seawall-firewall.service` is `active` or `inactive`.
    An earlier case can leave it `active`, and after the restart of this case it is `inactive`.

Before it reads or changes anything on a planted machine, the case makes the folder `/var/lib/seawall-range/validation.running` there.
It removes the folder last, when the machine is as before.
The folder stays when the program is killed or a machine cannot be put back.
While the folder is there, another run of the case fails before it changes anything.
When no other run is going, start a new range.

The log holds only fixed words, counts and names of machines, such as:

```text
range-test: validation: debian-planted after: ssh no (not-offered, offers publickey), outside no (silent), allowed yes (opened)
```

## The domain suite

The suite starts the containers of [range/domain/](../../range/domain/README.md), runs its cases and stops the containers.
Run it from the repository root, on Linux or macOS:

```sh
cargo run --release --locked -p range-test -- --suite domain --run <run folder> [--stage <lookup|discovery>]... [--case <name>]
```

It needs Docker with Compose v2, `cargo`, `openssl` and `python3`.
`range/domain/up.sh` builds the helper with `cargo` before it builds the images.
The run folder is outside the repository, and the suite creates it when it is missing.

*   `--stage <name>` chooses a stage.
    Without it, every stage runs.
    The stages are `lookup` and `discovery`.
    `discovery` also starts the containers of `lookup`.
*   `--case <name>` runs one case, after the cases that it needs.

The cases run in this order:

| Case | What passes |
| --- | --- |
| `lookup-resolve` | The lookup service gives the addresses of `www.range.test`, both families, from the root of the range down |
| `lookup-refused-key` | A request with an unknown key gets `bad_request` |
| `lookup-scope-check` | The gateway accepts the scope file of the range |
| `lookup-planted` | One packet to 192.0.2.1 and one to 2001:db8:ffff::1 leave `tool`, and `sink` logs both |
| `lookup-record` | The exported record has at least one line, and `scripts/verify_chain.py` accepts it. The case needs `lookup-scope-check` |
| `lookup-capture` | The capture of `tool` shows no packet to an address outside the range, apart from the two planted ones. A packet with an IP protocol that the check does not know, such as AH, fails the case. `tcpdump` reports 0 dropped packets. The case needs `lookup-resolve` and `lookup-planted` |
| `discovery-zones` | Each address of both name servers gives the proof record of all five test domains. The lookup service gives the planted records of `bare.test`, `multi.test` and `lookups.test` |
| `discovery-stubs` | Each stub fails with the switch `fail` and answers again with `ok`. Cert Spotter gives pages of 125 entries with `paged`. RDAP gives the network of `shop.range.test` |
| `discovery-run` | The gateway makes a token for `range.test`, `clean.test` and `bare.test`, and both name servers serve it. `seawall discover --wait` then gives the expected state of each of the nine checks: findings on `range.test`, all clean on `clean.test`, and missing records on `bare.test`. `seawall domain hosts` lists the six hosts of `range.test`, also `ssh`, which only a certificate names, and `cname-dangling` has a finding for `old`. A second run on `range.test` with the switch `fail` for crt.sh gives the reason `http_503` and changes no host. `web-planted` then logs a request on each of its two addresses. Its whole log has no request from outside its own container. `scripts/verify_chain.py` accepts the exported record |

`discovery-zones` and `discovery-stubs` check what the range serves.
The cases of `discovery` run without a capture check, because `lookup-capture` stops the capture of `tool` before them.
The requests to `web-planted` start inside its own container, so `tool` never sends it a packet.

A case that passes prints `ok <case>`.
The first failure prints `FAIL <case>: <what differed>`, and the suite stops the containers.
The last line is `seawall-range-test: PASS domain` or `seawall-range-test: FAIL domain <case>`.
The case is `up` or `down` when a script of the range failed, and `interrupted` after a signal.

| Exit | Meaning |
| --- | --- |
| 0 | Every case passed |
| 1 | A case or a script failed, or a signal came |
| 2 | A usage error. The program prints one line on standard error, then the usage lines |

`up.sh` has 30 minutes, and 5 more for its cleanup.
`down.sh` has 5 minutes, and each call of `docker compose` 120 seconds.
When a cleanup runs over its limit, `run/` stays, and the output names the `down.sh` command to run.

`seawall-range-test --lookup-request <socket>` sends the line of its standard input to the lookup service and prints the answer.
The suite calls it in the container `tool`.
Without an answer within 95 seconds, it exits 1.

## The copies suite

The suite makes the witness, runs its cases and removes the witness.
The witness is a network namespace that records each packet that comes in.
[range/README.md](../../range/README.md), "The witness", describes its network, what it lets pass and how to run the suite.
The suite runs on Linux only and needs root:

```sh
sudo target/debug/seawall-range-test --suite copies --kvm <yes|no>
```

`--kvm` says whether the unit of `empty-unit` gets `/dev/kvm`.

The cases run in this order:

| Case | What passes |
| --- | --- |
| `witness-control` | The suite sends nothing, and it refuses the recording because the packets are missing |
| `witness-sees` | The suite sends one packet to each address, and it accepts the recording |
| `witness-reports` | The host also opens a TCP connection to port 22 of the server. The witness refuses the connection, and the suite refuses the recording because of that packet |
| `empty-unit` | A systemd unit with no work ends with exit 0. It can open `/dev/kvm` exactly when `--kvm yes` is given. The witness sees only the packets of the suite |

The copy machine is not built yet, so `empty-unit` stands in for its units.

A case that passes prints `ok <case>`.
The first failure prints `FAIL <case>: <what differed>`, and the suite removes the witness.
The last line is `seawall-range-test: PASS copies` or `seawall-range-test: FAIL copies <case>`.
The case is `setup` when the start of the witness failed, `down` when the cleanup failed, and `interrupted` after a signal.

| Exit | Meaning |
| --- | --- |
| 0 | Every case passed |
| 1 | A case, the setup or the cleanup failed, or a signal came |
| 2 | A usage error, or a run without root. The program prints one line on standard error, then the usage lines |
| 64 | The host does not run Linux |

Each call of `ip` and `systemctl` has 30 seconds.
Each wait for `tcpdump` or for the packets has 10 seconds.
The unit ends after 60 seconds, and the suite stops waiting for it after 90.

## Run on a new range

A plant turns rsyslog off at boot and leaves it running, and `firewall-persist` reboots the planted machines.
After it, rsyslog is stopped, so `logging-forward-to-syslog` is `clean` on each planted machine.
`full-check` then fails on the same range, so run it on a new one.

Start a new range after `validation` too.
It starts rsyslog again, but some things stay different after its restart.
journald and rsyslog then run with planted settings that they had not read before.
The journal also says that `seawall-firewall.service` failed once.

## A new check

[CONTRIBUTING.md](../../CONTRIBUTING.md), "Add a check", gives every step.
In this crate, a new check changes these lists:

*   `CHECKS` in [src/inspect.rs](src/inspect.rs), for every check, sorted by id.
    `full-check` compares it with the checks of each machine's lines.
    It leaves out the checks that the library does not have for the release of the machine.
    `clean-target` takes its checks from the profile `baseline` of the built-in library instead, with the checks that they require.
    A unit test holds the ids of each expected file to it in the same way.
    The unit test `a_full_check` has two line counts in its message, so change both numbers.
*   `NOT_PLANTED` in the same file, for a check with `not_on_range` in `range/plants.toml` that no variant plants.
    `full-check` and `helper-fails` expect it to be `clean` on a planted machine.
    A unit test holds the list to `plants.toml`.
*   `VARIANT_ONLY` in the same file, for a check that only a variant plants.
    `full-check` and `helper-fails` expect it to be `clean` on a planted machine too.
    The same unit test holds the list.
*   `NEVER_CLEAN` in the same file, for a check with `not_on_range` that is a finding on every range machine, a clean one too.
    `full-check` and `helper-fails` expect it to be `finding` everywhere.
    Such a check is in `strict` only, so that `clean-target` passes.
*   `REVERSIBLE` in [src/fixes.rs](src/fixes.rs), for a reversible check that the range plants and whose step the helper performs.
    A unit test holds the list to `plants.toml` and the built-in library.
    The cases `fix-closes`, `reverse`, `decline` and `health-fails` run every check of this list on every planted machine, and `guard-reverse` runs its step.
    A new entry needs a block in `guard_blocks` of the same file.
    Keep a check out of the list when it has `not_on_range`, or when the helper does not perform its step yet.
    A reversible check that leaves out a distribution needs a change to these five cases.

`full-check` expects a finding of every planted check outside `VARIANT_ONLY` on each planted machine.
`helper-fails` expects the same on `debian-planted`, except for `package-below-fixed`.
Both read from the library which distributions a check leaves out, and so does the unit test of the expected files.
A check that leaves one out needs an entry in the test helper `has_check` in [src/inspect.rs](src/inspect.rs).
When it is in the profile `baseline`, it also needs a change to `clean-target`, which expects every check of that profile.

## The case refused-forced

The case sends every refused case of the helper's tests, the list of `crates/helper/tests/common/mod.rs`, through the forced commands of the range machines.
It sends each case as `seawall-read` and as `seawall-write`, to each planted machine of the chosen distributions.
The helper and the forced command are the same on every machine.
So each clean and default machine gets only the first case for each account, which shows that both are in place there.
With `SEAWALL_CHECK_ALL=true`, every machine gets every case.
The daily run and the run before a release set the variable.

### Which cases it sends

The forced command, `set -f; exec /usr/local/sbin/seawall-helper ask $SSH_ORIGINAL_COMMAND`, splits the command on blanks.
A case with no words, with an empty word, or with whitespace inside a word reaches the helper as other words.
The case sends only the other cases, each as its words joined by one space.
It prints for each machine how many cases it sends and how many it does not send, and fails when it sends none.

### What passes

The helper refuses each call before it connects to a socket.
The call passes on exit 64, no standard output, and a standard error of exactly `seawall-helper: <reason>`, the reason of the case.
For words that start with `load-tables` or `load-ruleset`, the reason is `unknown mode`, because only root runs these two modes.

### The pending state

Before the first case, the case reads `inspect pending` as `seawall-read` on each machine.
On each clean machine, it must be `none`.
After the last case, the case reads it again on each machine and requires the same answer.

### The connections

The SSH client accepts only the `host_key` of the target in `scope.toml`.
It signs in with `read_key` or `write_key`, with no agent and no other key.
It opens one session for each machine and account, and one channel for each call.
A connection has 10 seconds, and a call has 120 seconds.

sshd takes no connection for a moment while it reloads, and a fix, its reverse or a guard timer reloads it.
When the machine refuses, resets or closes the connection before it shows its host key, the client connects again after 250 milliseconds.
No attempt starts later than 20 seconds after the first one began.
When the last one fails, the case fails with its error and the number of attempts.
A connection that needed more than one attempt prints a line.
So the log shows a machine that was slow to come back:

```text
range-test: debian-planted as seawall-read: connected after 3 attempts
```

After any other failure, the client does not connect again.
It never sends a call twice.

A different host key, a timeout, a lost session or a call with no exit status fails the case.
The message names the machine, the account and the words.

## The case signed-plans

The case sends plans of the step `account_lock guest` as `seawall-write`, through the forced command.
It sends them to the planted machine of the first chosen distribution, `debian-planted` in a run of the whole range.
Each plan has a plan id and a nonce of its own, and no guard delay.
The case builds each plan block as the gateway does, with `PlanBlock::to_bytes` of `crates/protocol`.
A block names the target, the SHA-256 fingerprint of the target's `host_key` in `scope.toml`, the plan id, the finding, the step with its words, and the checksum of its recipe.
Its `not-after` time is one hour ahead of the range host's clock.
The case signs it with `approver_ed25519` in the namespace `seawall-plan`, with `sha512`.
It sends the block and the signature on the standard input of `apply`, in the executor's form.
That form is the eleven lines of the block, then the armored signature, which ends in one line feed.
After the input, the case sends the end of input.

The step's object is `/etc/shadow`.
Before the first plan, the case reads the object's SHA-256, mode, owner and inode through the admin channel.
It never writes the file's content into a message.

The plans, in order:

| Plan | What passes |
| --- | --- |
| No standard input | Refused with `signature_missing` |
| A signed block for `guest`, sent as `apply account_lock user <plan id>` | Refused with `plan_mismatch` |
| A signed block whose `not-after` time is one day in the past | Refused with `plan_expired` |
| A block signed by an Ed25519 key from a fixed seed, which no approvers file enrolls | Refused with `key_unknown` |
| A signed block with the host key of the clean machine of the same distribution, `debian-clean` in a run of the whole range | Refused with `host_key_mismatch` |
| A signed block | Exit 0 with no standard output and no standard error. `inspect account_state guest` as `seawall-read` reads `locked`. Then `reverse <plan id>` exits 0 with no output |
| The same signed block again, after its reverse | Refused with `plan_replayed` |
| A second signed block, sent as `apply cancel account_lock guest <plan id>` | Exit 0 with no output, and the object unchanged. `inspect nonce <nonce>` as `seawall-read` reads `used` |
| The second signed block, sent as `apply` | Refused with `plan_replayed`. The nonce still reads `used` |

A refusal passes on exit 64, no standard output, and a standard error of exactly `seawall-helper: refused: <reason>`.
After each refusal, the object's SHA-256, mode, owner and inode equal what the case read before the first plan.
After the reverse, its SHA-256, mode and owner equal them too.
The reverse can give the file a new inode.

After `plan_replayed` and after the `cancel`, all four equal their values after the reverse.
When the SHA-256 differs, the message names the fields of the `guest` line that differ, or says that another line differs.

The case reads `inspect pending` before and after, as `refused-forced` does, and requires the same answer.
When the read of `account_state` fails, the case still sends the reverse, so that `guest` is not left locked.
The case runs after the fix cases, which leave `guest` unlocked.

### The call lines

With `--out`, the case writes one JSON object per helper call to `signed-plans.jsonl`, in the order sent.
It writes each line as soon as it has the fields of the call, before it checks the call.
So a failed run keeps the lines up to the failure.
The case empties the file before its first check, so a run that fails early leaves no lines of an earlier run.

A call that returns no result, such as a timeout, writes no line.
`seawall-record-trace --signed-plans` converts a file with every call of the case into a trace of `specs/SignedPlans.tla` ([specs/README.md](../../specs/README.md), "The signed-plans trace").
When a call is missing, as after most failed runs, it stops with exit 1 and writes no trace.

| Field | Value |
| --- | --- |
| `plan` | The plan id of the call |
| `role` | The reason of a refused plan (`signature_missing`, `plan_mismatch`, `plan_expired`, `key_unknown` or `host_key_mismatch`), `signed` for the signed plan and its reverse, or `replayed` for the signed plan sent again. For the second signed plan, `cancel` for its `apply cancel` and `cancelled` for its `apply` |
| `call` | `apply`, `cancel` for `apply cancel`, or `reverse` |
| `exit` | The exit status, or null when the call gave none |
| `stdout_empty` | Whether the standard output was empty. The line never holds the output itself |
| `stderr` | The standard error, without its last line feed |
| `changed` | Whether the object differs from its state before the call: true, false, or null when the case did not read it |

How the case gets `changed`:

*   A refusal and the `cancel`: the object after the call against the object before the first plan.
    For `replayed`, `cancel` and `cancelled`, it is the object after the reverse.
    Equal gives false.
    The comparison takes the SHA-256, mode, owner and inode, as the check of the refusal does.
*   The signed apply: `inspect account_state guest` after it.
    `locked` gives true, any other state false.
    When the apply fails, the case skips the read.
    Then, and when the read fails, the line holds null.
*   The reverse: the object after it against the object before the first plan.
    Equal gives true, because the object left the locked state.

The lines hold no content of `/etc/shadow`.

## The admin channel

`range/up.sh` gives each machine a `virtio-serial` port `org.qemu.guest_agent.0` on the Unix socket `<run folder>/<machine>.qga`, and `range/provision.sh` installs `qemu-guest-agent`.
The agent runs as root.
The case reads the object with `guest-exec` of `sha256sum` and `stat`, and reads the file into memory with `guest-file-open`, `guest-file-read` and `guest-file-close`.
Before that, it writes a probe file with `guest-file-write`, reads it back and removes it, which checks the channel.

The agent answers one JSON object per line.
The client first sends `guest-sync` with a random id.
It drops every line until the answer with that id, so bytes that an earlier client left behind do no harm.

It tries to connect and sync for up to 60 seconds, for an agent that is still starting.
A connect has 5 seconds, a command 30 seconds, and a program of `guest-exec` 60 seconds.
The client reads at most 4 MiB for one command.
A timeout, too many bytes, or an `error` answer of the agent fails the case.
The message names the machine and the command.

### The apt jobs after a failure

A default machine keeps its apt timers, so an upgrade can restart a service during a case.
After a failed case, also with `--bless-expected`, the program runs `systemctl is-active` through the agent for `apt-daily-upgrade.service` and `unattended-upgrades.service`.
It prints one line for each default machine of the chosen distributions, with the state that `systemctl` gives:

```text
range-test: debian-default: apt-daily-upgrade.service is activating, unattended-upgrades.service is active
```

An empty answer prints as `unknown`.
The read has 15 seconds for each machine.
When it fails, the line gives the reason.
The failed case and the exit code stay the same.

## The case hardware-keys-only

The case runs on the machine of `signed-plans`, with the same step and the same plan blocks.
It shows that a target with the line `hardware-keys-only` refuses the range's key file and takes a hardware key.
The hardware key is emulated: a fixed seed signs in the form of a touched `sk-ssh-ed25519@openssh.com` key.
So the case also shows that the key type does not prove a device.

The case reads the machine's approvers file through the admin channel first.
When the file already starts with `hardware-keys-only`, the case fails, because an earlier run did not put the first file back.
Then it takes these steps:

| Approvers file | `inspect approver_keys` | Plan | What passes |
| --- | --- | --- | --- |
| The line and the emulated hardware key | The line, then the key | Signed by `approver_ed25519` | Refused with `key_unknown` |
| The same, and the first file with the range's key | `invalid file_key` | The same signed plan | Refused with `approvers_file_invalid` |
| The line and the emulated hardware key | The line, then the key | Signed by the emulated hardware key | Exit 0, and `guest` is `locked`. Then `reverse` exits 0 |

After each refusal and after the reverse, the case compares `/etc/shadow` as `signed-plans` does.
At its end, also after a failure, it puts the first file back and requires the first value of `approver_keys`.
When that fails too, the message has both errors.
The case writes no line to `signed-plans.jsonl`.

## The case copy-shelf

The case runs `seawall-copy-fetch` ([crates/copy-fetch](../copy-fetch/README.md)) on the range host, against the real archives of Debian and Ubuntu.
It shows that the tests of that crate use the real form of the archives and of a machine's package list.
It needs the internet, also for DNS queries to any server.

It reads `package_versions` of each `default` machine of the chosen distributions and writes a request from it.
The request has every package.
It also has the made-up package `seawall-range-in-house`, which no archive knows.

The case runs only with `--case copy-shelf`, because a slow archive must not stop a change of another part.
The two jobs `shelf` of [copies.yml](../../.github/workflows/copies.yml) run it, in the daily run and before a release.
Each job starts the default machines of two distributions.
To run it by hand on a range that is up, use this command on the range host:

```sh
cargo run --locked --release -p range-test -- --run <run folder> --case copy-shelf
```

To run it on GitHub, start the workflow on your branch.
It runs the copies suite too:

```sh
gh workflow run copies.yml --ref <branch>
```

The case passes when all of this holds:

*   The report has one line for each package of the request.
*   Each package that the report puts on the shelf is there, with its size and its SHA-256.
*   At least half of the packages are there in their exact version.
*   The made-up package is a gap, and its name is in no address that the program asked for.

The machines run at the same time, and the whole case has 60 minutes, as one run of the service has.
The archive of Ubuntu is the slow one: it gave a GitHub runner about 0.5 MB each second.
After that, it fails with `the archives were too slow`, the number of states, the bytes and the seconds.
A wrong result has another message.
For each machine, the case prints the exact packages, the later ones and the gaps.

## The case setup

The case compares `seawall-setup` ([crates/setup](../setup/README.md)) with the commands that it prints.
It runs on the planted machines, all at the same time.

First it saves the install of the machine and removes it with the commands of `seawall uninstall`.
Until its end, it also closes `/etc/shadow` to other accounts.
A planted machine has that file open, and an open file needs no part 2 to be read.

Two programs of the images can change `/etc` on their own while the case runs:

*   fwupd, on Ubuntu 24.04.
    The image ships `/etc/fwupd/fwupd.conf` with mode 0644, and each start of fwupd sets it to 0640.
    A timer can start fwupd at any time.
    So the case gives the file the mode of the image and restarts fwupd before it reads the first state.
    After the case, the file has mode 0640.
*   snapd, on Ubuntu.
    A refresh of a snap writes unit files below `/etc/systemd/system`.
    When snapd runs, the case stops it, and starts it again at the end of the case.

The stop of snapd, its start and each restart of fwupd can each take at most 50 seconds.
When one of them fails or takes longer, the case fails and names the machine and the step.
When snapd does not start again, the case still puts the saved install back and checks it.

Directly after the first state, the case restarts fwupd once more and prints a line that says so.
Every later comparison with the first state then covers a start of fwupd in the middle of the case.

Then the case goes through the nine end states: nothing, and part 1 with each choice of the other three.
It reaches each one in two ways:

*   As a person at a pseudo-terminal who answers `yes` or `no` and types `install`.
*   As a person who runs the printed commands of the same parts and answers `no`.

The case passes when all of this holds:

*   Both ways leave the same paths, types, owners, groups, modes and contents in `/etc`, `/usr/local` and `/run/seawall-target`, the same account lines and the same states of the sockets.
    The backups and the lock of the account files do not count, and neither does the day of the last password change.
*   After "no" to part 1, the machine is as before.
*   The fact `parts` names the parts that are there.
    A read through a missing part fails and prints nothing.
*   After the printed UNDO, the machine is as before.
*   The comparison finds one changed file mode.
    After the last UNDO, the case changes one mode bit of `/etc/hosts`, reads the state and puts the mode back.
    The comparison must then name `/etc/hosts` and nothing else.

At its end, also after a failure, the case puts the saved install back and makes one call as `seawall-read`.
The log has the seconds that each machine took.

## The case feed-service

The case installs the packaged download of the security data on the clean machines, all at the same time.
It uses the files of [packaging/](../../packaging/), `seawall-fetch` and a static `seawall-gatewayd`.
It makes a new key and an empty scope file, and removes both at its end.
On each machine, it checks these things in order:

1.  The gateway starts before the first download, and systemd makes the folder of its own copy of the data.
2.  `seawall-fetch.service` downloads an excerpt of the Debian feed from an HTTPS server on the machine.
    `seawall-gw` reads the data, and `nobody` does not.
3.  After a restart, the gateway has `data_import` lines and its own copy.
4.  A probe in the place of `seawall-fetch` has every limit of the unit.
    It prints one row for each thing that it tries, and `ROWS` in [src/feed_service.rs](src/feed_service.rs) has the right answers.
5.  `systemctl show` gives the values of the unit file, and the journal has no line of systemd about a key that it ignores.
    An unknown key in the drop-in of the probe shows that such a line appears.
6.  Without the server, the next run fails, the unit is `failed` and the data stays.
7.  The enabled timer has its next run within 25 hours.
8.  The commands of [docs/install.md](../../docs/install.md#on-a-machine-without-internet-access) for a machine without internet access give data that `seawall-gw` can read.
    The case takes them from the guide itself.
9.  The service runs with the real feeds.
    The case prints the result, the journal and the data.
    A failure here does not fail the case, because a public server can cause it.

The case has 6 minutes on each machine.
Step 9 gets the time that is left, and does not start when that is less than 90 seconds.
Beside `setup`, the machine can be slower, so step 9 then always starts and gets at least 90 seconds.
At its end, also after a failure, the case removes everything that it installed.
The log has the seconds that each machine took.

## Files

*   [src/main.rs](src/main.rs): the program: the arguments, the case order, `refused-forced`, `signed-plans`, `hardware-keys-only` and `verify-chain`, and the SSH sessions and their calls.
    The SSH sessions and the cases are Linux only, and the other parts run on every host.
*   [src/connect.rs](src/connect.rs): the SSH connection: the pinned host key, the sign-in and the attempts after a failed connection.
    The program uses it on Linux only, and its unit tests run on every host.
    `session_config` turns on TCP_NODELAY for every session, as it does in the gateway.
*   [src/domain/mod.rs](src/domain/mod.rs): the domain suite: its arguments, the run of the scripts and the cases, the time limits and the signals.
    [src/domain/tests.rs](src/domain/tests.rs) runs it with stub scripts.
*   [src/domain/lookup.rs](src/domain/lookup.rs): the cases of the stage `lookup`.
*   [src/domain/discovery.rs](src/domain/discovery.rs): the cases of the stage `discovery`.
*   [src/domain/capture.rs](src/domain/capture.rs): the reader of a capture, and the rule for where a packet of the domain suite can go.
    The copies suite uses the reader too.
*   [src/domain/request.rs](src/domain/request.rs): `--lookup-request`.
*   [src/domain/range_files.rs](src/domain/range_files.rs): unit tests of the files of `range/domain/`, such as the Rust version of `pins.env`, the build context of the image `builder` and the records of the zone files.
*   [src/copies.rs](src/copies.rs): the copies suite: its arguments, the witness, the recordings, the rule for what the witness can see, the cases and the cleanup.
*   [src/tools.rs](src/tools.rs): the machines file, the scratch folder, the builds, the gateway and executor processes, the calls of the command line and the scratch scope files.
*   [src/inspect.rs](src/inspect.rs): the check cases, with the checks of their JSON and of the text form as functions that the unit tests call.
    `full-check` also takes states from `range/plants.toml`, through the loader of `crates/checks`.
*   [src/expected.rs](src/expected.rs): the expected files, `default-expected`, the timed check of `fix-closes` and `--bless-expected`.
*   [src/fixes.rs](src/fixes.rs): the fix cases, with the checks of their JSON, the plan blocks of the direct steps and the check of a boot id.
*   [src/setup.rs](src/setup.rs): the case `setup`.
    [src/setup/](src/setup/) holds the scripts that run on a machine.
*   [src/feed_service.rs](src/feed_service.rs): `feed-service`, with the rows of the probe and the checks of what its scripts print.
    [src/feed_service/](src/feed_service/) holds the scripts, the server and the probe.
*   [src/way_in.rs](src/way_in.rs): `way-in`, `way-in-cut` and `way-in-old`, with the checks of what their scripts print.
    [src/way_in/](src/way_in/) holds the scripts that run on a machine.
*   [src/check_service.rs](src/check_service.rs): `check-service`, with the attack table and the checks of what its scripts print.
    [src/check_service/](src/check_service/) holds the scripts, the attack program and the program of the calls.
*   [src/shelf.rs](src/shelf.rs): `copy-shelf`, with its request and the check of the report.
*   [src/validation.rs](src/validation.rs): `validation`, with the table of the expected answers, the rules for an answer and the comparison with the state from before.
    [src/validation.py](src/validation.py) is its script for the port.
*   [src/question.rs](src/question.rs): the SSH client of `validation`, which can only ask for the list of login methods.
    The library `russh` cannot name a login method that does not exist, so this client is separate.
*   [src/agent.rs](src/agent.rs): the client of the admin channel.
    Its socket part is Linux only.
*   [src/qmp.rs](src/qmp.rs): the client of QEMU's own socket, which gives the state of a machine and of its processors.
*   [src/console.rs](src/console.rs): the last lines of a machine's console file.

`src/main.rs` reads the refused cases from `crates/helper/tests/common/mod.rs` and the folder `facts/` next to it, with `#[path]`.
The helper's tests `refused_input.rs` and `binary.rs` read the same files, so the three runs use one list.

Those files use only `protocol` and the standard library.
A dev-dependency of `crates/helper` that this crate lacks breaks the build here.
A unit test checks the number of cases of each mode and each fact.

`src/domain/tests.rs` writes its stub scripts with [crates/cli/tests/support/script.rs](../cli/tests/support/script.rs), also with `#[path]`.
That file uses only the standard library.
On Linux, one test writes and starts scripts in four threads at the same time.
It fails when a script start gives "Text file busy".
It starts 20 scripts, and 500 with `SEAWALL_CHECK_ALL=true`.

The unit tests of `src/connect.rs` use the test SSH server of the gateway, `crates/gateway/tests/support/ssh_server.rs`, also with `#[path]`.
They also use `clock.rs` from the same folder, which moves tokio's clock past a time limit.
These two files hold no code of the gateway.

The unit tests of every file run in `scripts/check.sh`.

The SSH client follows `connect_again` and `run_command` of [crates/gateway/src/read.rs](../gateway/src/read.rs), but does not link `gateway`.
The cases test the gateway from this program, through the binaries that `build` makes, so the test does not link the code it tests.

## Test

The build needs `helper/SHA256SUMS`.
In a new clone, write it first with `cargo run --locked -p xtask -- helper-build`.

```sh
cargo test -p range-test --locked
```

A unit test builds the eight call lines of a CI run with the case's line writer.
It compares them with the fixture `crates/record-trace/tests/fixtures/signed-plans.jsonl`, so the case and the converter read one format.
Another checks that `--out` creates a missing folder.
Others load the committed machines file, match each source edit to the committed file exactly once, and hold each committed expected file to the text that `--bless-expected` writes for its states.
