# Drive Seawall as an agent

This page is for an agent that runs Seawall for a person.
It covers the commands of `seawall`, the gateway socket, the limits of an agent and the checks of its own work.
It describes the code on `main`: setup, the scope check, the record, and the operations `check`, `status` and `report` with their commands.
Then it describes the fix operations of the gateway: `fix_plan`, `fix_approve`, `fix_decline`, `fix_reverse` and `fix_settle`.
Then it describes the operations `stop` and `resume`, and the recovery at start.
Then it describes the commands that send these operations: `seawall fix plan`, `seawall fix approve`, `seawall fix decline`, `seawall fix reverse`, `seawall fix settle`, `seawall stop` and `seawall resume`.
It describes `seawall fix manual`, which prints a fix as commands for a person.
It also describes the operation `retest`, the command `seawall retest` that its timer runs, and `seawall uninstall`.
It describes the command `seawall web`, which asks the gateway only whether a check still runs and what it knows about a plan.
For the security data of the distributions, it describes the operations `advisories_import` and `advisories_status`, and their commands `seawall advisories import` and `seawall advisories status`.
It also describes `seawall model statement`, which says what the programs of Seawall can send.
The operations on check files, `draft_add`, `check_approve` and `check_withdraw`, have no command yet.
For domain assessment, it describes the operation `discover`, its command `seawall discover`, and `seawall domain hosts`, which lists what the runs found.
The operations `domain_add`, `domain_prove` and `domain_daily` have no command yet.
The design is [docs/designs/seawall.md](designs/seawall.md), and the record format is [docs/evidence-schema.md](evidence-schema.md).

## What an agent can do

An agent acts for the operator, the person who installs and runs the tool.
Give the agent's user the operators group only:

*   The approver role is a person (design, "Vocabulary" and "Processes on the tool's machine").
*   Run the agent as a user of its own, never as a user who approves.
*   Never add the agent's user to the approvers group.
*   Never approve or decline a plan, never reverse a fix and never resume a stopped gateway.
    These are the commands `seawall fix approve`, `seawall fix decline`, `seawall fix reverse` and `seawall resume`, and the operations `fix_approve`, `fix_decline`, `fix_reverse` and `resume`.
    They are for a person in the approvers group.
    The gateway refuses each to an operator with `not_allowed`.
    The gateway checks the role, and the command line does not.
*   Never answer the question of `seawall fix approve`, also not with `d` or `m`, and never type for the person.
    The same holds for the question of `seawall fix decline`.
    The person reads the fix card and decides.
*   Never approve or withdraw a check file.
    These are the operations `check_approve` and `check_withdraw`, for a person in the approvers group.
    The gateway refuses each to an operator with `not_allowed`.
*   Leave the scope file to the person.
    It names the targets that the tool can reach.
*   Leave the anchor file to the person.
    It is only worth something off the machine, out of the agent's reach.
*   Never run `seawall uninstall`.
    It removes the tool from the machine, and it is for the person who installed it.
*   Never run `seawall-setup` on a server, and never type its answers.
    It gives accounts and services of Seawall their rights, and the person who administers the server accepts each one.
    An agent can make its file with `seawall target setup <name>`.
*   Never run `seawall probe key`.
    It makes a key as root, and it is for the person who installed the tool.

`seawall fix approve` signs only for a person at a terminal, with a locked key file or a hardware key.
These rules stop an accident, and an agent that runs as a user of its own.
They do not stop software that runs as the approver.
Such software can open a terminal, catch the passphrase or sign with other tools.
When an agent works in the approver's account, the person must use a hardware key, because it needs a finger.
A hardware key does not show what it signs, so a machine that is taken over can give it another plan.
On a machine that can be taken over, the person signs elsewhere, on a clean machine, with `seawall fix export` and `--signatures`.
The target cannot see how a key file was used.
A target with the line `hardware-keys-only` in its approvers file refuses keys of the file type.
The line cannot prove that a key lives in a device.
So the person with root on the target enrolls only a key that they know was made on one.
The SSH fix and the account fix are as strong as root on the target.

An agent in the operators group can run the commands `seawall scope check`, `seawall check`, `seawall report`, `seawall discover`, `seawall retest`, `seawall fix plan`, `seawall fix manual`, `seawall fix settle`, `seawall stop`, `seawall advisories import` and `seawall advisories status`.
They send the operations `scope_check`, `check`, `report`, `discover`, `retest`, `fix_plan`, `plan_show`, `fix_settle`, `stop`, `advisories_import` and `advisories_status`.
An agent can also send `domain_add`, `domain_prove` and `domain_daily` on the gateway socket.
No command of `seawall` sends these three operations yet.
A plan from `fix plan` waits for a person in the approvers group to run `seawall fix approve` or `seawall fix decline`.
An agent runs `fix settle` only after the person says that the cause is repaired.
The command never applies and never reverses a step.
An agent can stop the gateway, and only a person in the approvers group can resume it.
An agent can also send `draft_add` on the gateway socket, to store a draft check file for a person to approve.
An approved file does not run yet.
The gateway answers the operation `status` for one run of `check` or `retest` only, and refuses `evidence_export` with `not_available` for now.
The commands `init`, `probe key`, `target setup`, `status`, `domain hosts`, `evidence verify`, `evidence export` and `evidence anchor` read and write files, not the socket.
The files decide who can run them.
`seawall status --run <corr>` is the one exception: it asks the gateway about a run.
Any user can run `seawall model statement`, also one in neither group.
It uses no socket of Seawall and no record.

## The command line

The program is `seawall`.
Its code is in [crates/cli/](../crates/cli/README.md), with one file for each command group in [crates/cli/src/commands/](../crates/cli/src/commands/mod.rs).
It has twenty-nine commands:

| Command | What it does |
| --- | --- |
| `seawall init` | Creates the installation identifier and the two SSH key pairs |
| `seawall key create --id <key id>` | Creates an approver's signing key. For a person in the approvers group only |
| `seawall key show` | Prints the approver line of a signing key |
| `seawall probe key` | Creates the SSH key pair of the gateway for the probe. For the person who installed the tool only |
| `seawall target setup <name>` | Writes the file that the setup program reads on a target |
| `seawall scope check` | Asks the gateway to check each target, or one |
| `seawall check` | Asks the gateway to run its checks against each target, or one, and follows the run until it ends |
| `seawall status` | Prints the latest state of each check and target from the record, or the state of one run |
| `seawall report` | Asks the gateway for the state of each target, or one, from its latest complete run of `check` with its own profile: the findings by rank, and the counts by exposure and area |
| `seawall discover <domain>` | Asks the gateway to check the mail and DNS settings of a proved domain and to search for its hosts. With `--wait`, it prints each result |
| `seawall domain hosts <domain>` | Lists the hosts of a domain that `discover` found, from the record |
| `seawall evidence verify [<record>]` | Checks the chain of the record, or a copy of a record or a whole audit folder |
| `seawall evidence export <dir>` | Copies the record files to a new folder and checks the copy |
| `seawall evidence anchor <file>` | Writes the last fingerprint of the record to a file |
| `seawall fix plan <target> <check> [<argument>]` | Asks the gateway to plan the fix of one finding, and prints the fix card: what changes, why, with which rights, what can go wrong and how to undo it |
| `seawall fix approve <plan>...` | Shows the fix card of each pending plan and asks for the decision, then signs the plans and applies them. For a person in the approvers group only |
| `seawall fix decline <plan>` | Shows the fix card of a pending plan, asks for a reason and declines the plan, so that it can never run. Then it prints the commands for the change by hand. For a person in the approvers group only |
| `seawall fix export <plan>... --out <folder>` | Prints the fix card of each plan and writes its plan block to a file, to sign on another machine. For a person in the approvers group only |
| `seawall fix manual <plan>` | Prints the commands with which a person makes the change of a plan, and takes it back, without Seawall |
| `seawall fix reverse <plan>` | Reverses a plan. For a person in the approvers group only |
| `seawall fix settle <target>` | Settles the plans of a target whose end is `unknown`, after a person repaired the cause |
| `seawall stop` | Stops the gateway: no new plan, and no further step of a running one |
| `seawall resume` | Clears the stop. For a person in the approvers group only |
| `seawall retest` | Asks the gateway to run again the checks behind closed findings, open findings that only a person can fix and open findings with a declined plan. It also runs every check with `retest = "always"` on every target |
| `seawall advisories import` | Makes the gateway read new security data of the distributions, and prints the result and the age of the data of each release |
| `seawall advisories status` | Prints the time, the age and the source of the security data of each release |
| `seawall web` | Serves a page on 127.0.0.1 that shows the servers, their states and each problem, until a signal ends it |
| `seawall model statement` | Prints what the programs of Seawall can send, to which address and under which settings, and what Seawall does not control |
| `seawall uninstall` | Removes the tool's own files from this machine and prints the commands for each target. For the person who installed the tool only |

There is no other command.

### Output and exit codes

Every command accepts the global flag `--json`, before or after the command words.
Each command prints in one of two forms:

*   Text, without `--json`: the result in lines on standard output.
    An error goes to standard error as `seawall: <reason>: <detail>`.
    The last line of standard output is `fingerprint: <fp>`, or `fingerprint: unknown` when the command did not learn the fingerprint.
*   JSON, with `--json`: one JSON object on one line on standard output.
    It has `ok` (true or false), `error` (a reason or null), `detail` (text or null), the fields of the command and `fingerprint` (64 lower-case hexadecimal characters, or null when unknown).
    Each character outside printable ASCII is written as `\uXXXX`.

`seawall web` is the one exception: it runs until a signal ends it, so a run that started prints no fingerprint line.

A refusal reason of the gateway has the form `^[a-z][a-z0-9_]{0,63}$`.
A refusal with any other reason is `bad_response`.

| Exit | Meaning |
| --- | --- |
| 0 | The command did what it asked. For `scope check`, every target is `clean`, with no approver key line. For `retest`, the run completed and every result is `clean`. For `status`, every result is `clean`, and every target that a run named had a full check. A target that has left the scope file does not count for `status`. For `check` and `status --run`, the run's `exit` is 0. For `report`, the answer's `exit` is 0. For `discover`, the run started, and with `--wait` it also completed in its time with at least one check and every check is `clean`. For `domain hosts`, the record has a host of the domain. For `fix plan`, the gateway made a plan. For `key create`, the key pair is written, and for `key show`, the line is printed. For `probe key`, the key pair is written. For `fix approve`, every plan ended `applied`. For `fix decline`, the plan is declined, also when it was declined before. For `fix export`, every file is written. For `fix manual`, the commands are printed. For `fix reverse`, the plan state is `reversed`. For `fix settle`, no plan of the target is left `unknown` or `reverse_failed`. For `stop` and `resume`, the gateway accepted the request. For `advisories import` and `advisories status`, every release has data that is not stale. For `model statement`, the settings file is missing or valid, also when systemd gave no answer. For `uninstall`, every removal and command succeeded. `web` never ends with 0. |
| 1 | Any other result. `error` gives the reason. For `fix approve` and `fix reverse`, `state` gives the result when `error` is null. For `fix settle`, `plans` and `reverse_failed` give it. |
| 2 | A usage error, such as an unknown command or a missing argument |

A usage error comes from the argument parser.
It prints text on standard error, also with `--json`.
`seawall --help`, and `--help` after any command words, prints the usage and exits 0.
`seawall --version` prints `seawall <version> <release name>`, or `seawall <version> not a release build`, and exits 0.
Both print text without a fingerprint line, also with `--json`.

The reasons of the record, which every command that reads the record can give, `status` included:

*   `record_io`: a record file cannot be read.
*   `record_malformed`: a line is not in the record format.
*   `record_broken`: the chain breaks at a line.
    The detail names the file and the line.

`status`, `discover --wait`, `domain hosts`, the evidence commands and the fingerprint of `init` read the record folder themselves.
When the first check fails, they check once more after 100 ms, because the gateway can be in the middle of an append.
This second try holds for `evidence verify` on the record of the installation, and not for its check of a copy.

### seawall init

```text
seawall init [--etc <dir>] [--keys <dir>] [--record <dir>] [--gateway-user <name>] [--executor-user <name>]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--etc` | `/etc/seawall` | The configuration folder, which gets the file `installation` |
| `--keys` | `/var/lib/seawall/keys` | The key folder, which gets `gw/read`, `exec/write`, `read.pub` and `write.pub` |
| `--record` | `/var/lib/seawall/record` | The record folder, read for the fingerprint |
| `--gateway-user` | `seawall-gw` | The user of the gateway service, owner of the read key |
| `--executor-user` | `seawall-exec` | The user of the executor service, owner of the write key |

`init` looks up both users first.
Then it creates the two Ed25519 key pairs and, last, a random UUID version 4 in `<etc>/installation`.
A failed step removes what the run created.
It writes no record line.

The text output:

```text example
installation: <uuid>
read key: <public key line>
write key: <public key line>
fingerprint: <fp>
```

The JSON fields are `installation`, `read_key` and `write_key`.
The fingerprint is the last one of the record folder, or 64 zeros when the folder does not exist.

| Reason | Exit | When |
| --- | --- | --- |
| `unknown_user` | 1 | One of the two users does not exist. |
| `already_initialised` | 1 | `<etc>/installation`, `<keys>/gw`, `<keys>/exec`, `<keys>/read.pub` or `<keys>/write.pub` exists. Nothing changes. |
| `io_error` | 1 | A user lookup, a folder or a file failed. The run removes what it created. |

When the keys and the identifier are written but the record does not verify, `init` still exits 0.
`error` is null, `detail` holds `<reason>: <text>` with a reason of the record, and `fingerprint` is unknown.
The text form prints the detail on standard error as `seawall: <reason>: <text>`.

### seawall key create

```text
seawall key create --id <key id> [--key <file>]
```

This command is for a person in the approvers group, run as that person.
An agent never runs it.
It writes an Ed25519 key pair in OpenSSH form to `--key` and `<file>.pub`, or to `~/.config/seawall/approver_ed25519` and its `.pub` file when `--key` is not given.
The key file has mode 0600 and is encrypted with a passphrase.
The `.pub` file has mode 0644.
A missing folder is created with mode 0700.
The key id is the comment of the key.
It is 1 to 32 of `a-z`, `0-9` and `-`, and does not start with `-`.
Another key id is a usage error.

The command asks twice for the passphrase.
From a terminal, the prompt reads it without echo.
When standard input is not a terminal, the command reads one line of standard input for each prompt.
It writes no record line and talks to no gateway.

```text example
key: <key file>
public key: <key file>.pub
approver: <key id> <key type> <base64 public key> <user>
fingerprint: unknown
```

The JSON fields are `key`, `public_key_file`, `key_id`, `key_type`, `public_key`, `user` and `line`, the `approver` line.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The key pair is written. |
| `key_exists` | 1 | The key file or its `.pub` file exists. Nothing changes. |
| `passphrase_empty` | 1 | The passphrase is empty. Nothing is written. |
| `passphrase_mismatch` | 1 | The two passphrases differ. Nothing is written. |
| `passphrase_unreadable` | 1 | Reading the passphrase failed, or standard input ended. Nothing is written. |
| `key_write_failed` | 1 | Writing a file or the folder failed. A key file without its `.pub` file is removed. |
| `key_invalid` | 1 | `--key` is not given and `HOME` is not set. |

### seawall key show

```text
seawall key show [--key <file>]
```

The command reads `<file>.pub`, or `~/.config/seawall/approver_ed25519.pub`, and prints the approver line `<key id> <key type> <base64 public key> <user>`.
`<user>` is the user that runs the command.
The key type is `ssh-ed25519` or `sk-ssh-ed25519@openssh.com`, and the comment of the `.pub` line must be a key id.
The output is the output of `key create` without the `key` line and field.
The line is a valid line of a target's approvers file.
The tool's file `/etc/seawall/approvers` takes the same fields in the order `<key id> <user> <key type> <base64 public key>`, as [install.md](install.md) shows.
`key_invalid` means that the file cannot be read, is not an OpenSSH public key of those types, or has no key id as its comment.

### seawall probe key

```text
seawall probe key [--etc <dir>] [--keys <dir>] [--gateway-user <name>]
```

An agent never runs this command.
The person who installed the tool runs it as root, with `sudo seawall probe key`, after `seawall init` has ended without an error.
It creates the SSH key pair for the gateway's connection to the probe of domain assessment.
The probe is not built yet, and no program uses the key.
[docs/install.md](install.md), "4. Create the installation and the keys", gives the step and the repair after an interrupted run.

| Option | Default | Meaning |
| --- | --- | --- |
| `--etc` | `/etc/seawall` | The configuration folder of `init`. Its file `installation` marks a finished `init` |
| `--keys` | `/var/lib/seawall/keys` | The key folder of `init`, which gets `gw/probe` and `probe.pub` |
| `--gateway-user` | `seawall-gw` | The user of the gateway service, owner of the probe key. It must own `<keys>/gw`, so give the same name as to `init` |

The private key `gw/probe` has mode 0600 and belongs to the gateway user.
It is an Ed25519 key in OpenSSH form with no passphrase, because a service uses it.
The public key `probe.pub` has mode 0644.
The command writes no record line and talks to no gateway.

```text example
probe_key: <keys>/gw/probe
public_key: <keys>/probe.pub
fingerprint: unknown
```

The JSON fields are `probe_key` and `public_key`, the two paths.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The key pair is written. |
| `not_initialised` | 1 | `<etc>/installation` is missing, because `init` did not run, has not finished, or got another `--etc`. The reason is the same when `<keys>/gw` is missing or is not a folder. Nothing is written. |
| `already_exists` | 1 | `<keys>/gw/probe` or `<keys>/probe.pub` exists. Nothing changes. |
| `unknown_user` | 1 | The gateway user does not exist. Nothing is written. |
| `wrong_user` | 1 | The user of `--gateway-user` does not own `<keys>/gw`, so the gateway cannot read a key of that user. Nothing is written. |
| `io_error` | 1 | A look at a file, the user lookup or a write failed, for example because the command does not run as root. The run removes what it created. |

### seawall target setup

```text
seawall target setup <name> [--scope <file>] [--keys <dir>] [--out <dir>]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--scope` | `/etc/seawall/scope.toml` | The scope file, which must name the target |
| `--keys` | `/var/lib/seawall/keys` | The key folder, for `read.pub` |
| `--out` | The current folder | The folder of the new file |

The command writes `<name>.setup` with mode 0644.
The file holds the name of the target and the public read key, and no secret.
A person takes it to the server and runs `seawall-setup` there, as "The setup program" in [helper/install.md](../helper/install.md) says.
The command asks no gateway and writes no record line.
Any user can run it.

The text output:

```text example
setup_file: <path>
read_key: SHA256:<base64>
```

The JSON fields are `target`, `file` and `read_key_fingerprint`.
The person compares the fingerprint with the one that `seawall-setup` shows.

| Reason | Exit | When |
| --- | --- | --- |
| `scope_invalid` | 1 | The scope file cannot be read or breaks a rule. |
| `unknown_target` | 1 | The scope file does not name the target. |
| `key_invalid` | 1 | `read.pub` is not one Ed25519 key line. |
| `already_exists` | 1 | The file is there. The command never replaces it. After an interrupted run, remove it first. |
| `io_error` | 1 | A file cannot be read or written. |

### seawall scope check

```text
seawall scope check [<name>] [--socket <path>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `<name>` | Every target | The name of one target of the scope file |
| `--socket` | `/run/seawall/gateway.sock` | The gateway's socket |

The command sends one `scope_check` request to the gateway and reads one response line.
The write has a timeout of 60 seconds and the read one of 1260 seconds: 20 targets at two calls of 30 seconds each, plus a minute.
A response line over 1 MiB, line feed included, is `bad_response`.

The text output has one line for each target, `<name> <state>` or `<name> <state> <reason>`, then the fingerprint of the response.
The states and reasons are in "The scope_check operation".
After the line of a target, one line follows for each approver key finding of that target:

*   `<name> key_missing <key id>`: the target does not enroll this approver of the tool's machine.
    "Approver keys" below says what a target with the line `hardware-keys-only` leaves out.
*   `<name> key_revoked <fingerprint>`: the target still enrolls this revoked key.
*   `<name> target_approvers_invalid <reason>`: the target's approvers file is invalid, with the reason that `inspect approver_keys` gives, such as `bad_owner`.
*   `<name> approver_keys_unread <error>`: the gateway did not read the target's keys, or their value has the wrong form.
    After `approvers_file_invalid`, the line ends with the detail, which names the invalid file of the tool's machine and the cause.

A target that the gate stops has no such line.
With `--json`, the output is the gateway's response, with any missing `error`, `detail` and `fingerprint` set to null.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | Every target is `clean`, or the scope file has no target. |
| None | 1 | At least one target is `refused` or `check_failed`, or has an approver key line. |
| A refusal reason of the gateway | 1 | The gateway refused the request. Standard error has `seawall: scope check refused: <reason>`. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form. |

After a timeout, the gateway can still be checking.
`seawall evidence verify` shows the record, and the record shows what the gateway did.

### seawall check

```text
seawall check [--target <name>] [--profile <name>] [--socket <path>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--target <name>` | Every target | The name of one target of the scope file |
| `--profile <name>` | Each target's profile in the scope file | The profile of every target of the run: `baseline` or `strict` |
| `--socket` | `/run/seawall/gateway.sock` | The gateway's socket |

The command sends one `check` request to the gateway, such as `{"op":"check"}` or `{"op":"check","target":"<name>","profile":"<name>"}`.
The gateway answers at once with the run's `corr`, and the command prints `run: <corr>`.
Then it sends `{"op":"status","corr":"<corr>"}` at once and every 2 seconds, and prints the line of each target when the target is done.
When the run has ended, it asks `status` for the results of each target that has some.
They come in pages, and the command prints the lines of each page.
Each request has its own connection.
The `check` request has a read timeout of 60 seconds, and each `status` request has one of 600 seconds.
A response line is at most 1 MiB, or 25 MiB for a page of results.
These limits do not depend on the number of checks.

The command follows a run for at most one hour per target plus 2 minutes, the longest that the run can take.
It reads the pages for at most one hour plus 10 minutes per target.
After either time, it ends with `run_timeout`.

The text output has these lines, in this order:

*   `run: <corr>`.
*   One line for each target, in the form of `seawall status --run`: `<target> <profile> clean=<n> finding=<n> check_failed=<n> not_checked=<n>`.
    When most checks do not cover the release of the target, `no_checks_for_distribution` follows the counts.
    When checks of the library have no rule for the release of the target, one more line follows: `<target> <n> checks of the library have no rule for this release`.
    For one check, it is `<target> 1 check of the library has no rule for this release`.
    The number counts the whole library, whatever the profile is, and changes no exit code.
    When the scan of clean checks left out folders, one more line follows: `<target> <n> of the clean checks left out folders`.
    A target that the gate stopped has `<target> <profile> <state> <reason>` instead.
    A target that has no line when the run ends has `<target> <profile> not_run`.
    When an interrupted run left out some lines of a target, `partial` comes before its counts: `<target> <profile> partial clean=<n> ...`.
*   One line for each entry of the results, target after target: `<target> <check> <state>` or `<target> <check> <state> <reason>`.
    When the scan of a clean check left out folders, the line names them: `<target> <check> clean, without /srv/data`.
    It names at most three folders and gives the number of the others, such as `without /a, /b, /c and 4 more`.
    After `cannot_tell`, the line ends with the file and the line on the target.
    For a home folder that is not mounted, there is no file and no line.
    A gate entry has no check id, and neither has the target line of "The check operation".
    Their line has `-` in its place.
    The states and reasons are in "The check operation".
    When a declined finding is gone and Seawall did not change it, one more line follows the line of the check.
    It starts with two spaces and is `Clean since the check at <time>. Seawall did not make this change.`
    For a finding with an argument, it is `<argument>: clean since the check at <time>. Seawall did not make this change.`
    After 20 such lines, `And <n> more that Seawall did not change.` gives the number of the others.
*   The fingerprint of the last response.

With `--json`, the command prints one object when the run has ended.
It has `ok`, `error`, `detail`, and the `corr`, `state`, `exit` and `targets` of the last `status`.
Its `lines` holds the entries of the results of every target, and `fingerprint` comes last.
So the command holds the results of all targets in memory with `--json`.
Without `--json`, it holds one page.
It checks `target`, `check`, `state` and `reason` of each entry, and `not_changed_by_seawall` and `not_changed_by_seawall_more` when the entry has them.
It passes `items` and `results` through unchecked.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The run is `complete` and its `exit` is 0: every check line is `clean`, or the scope file has no target. |
| None | 1 | The run's `exit` is 1: a line is `finding`, `check_failed`, `not_checked` or `refused`, or the run is `stopped` or `interrupted`. Standard error has `seawall: the run <corr> is <state>` for a run that did not complete. |
| A refusal reason of the gateway | 1 | The gateway refused the request. Standard error has `seawall: check refused: <reason>`. For `run_in_progress`, it also names the run that is going and how to follow it. A refusal with no fingerprint, such as `record_failed`, prints `fingerprint: unknown`, and null with `--json`. |
| `gateway_unreachable` | 1 | A connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | A response is not of the gateway's form. The pages of a target must give each of its lines once, as many as its `counts` say, and at most 10,000. |
| `run_timeout` | 1 | The run was still `running` after one hour per target plus 2 minutes. Or the pages took longer than one hour plus 10 minutes per target. |

The run goes on in the gateway when the command ends early, such as after a lost connection or an interrupt.
Then `seawall status --run <corr>` follows it again.
An error after the run started names the run on standard error and in `corr` with `--json`.
Only the text of `gateway_unreachable` and `run_timeout` says that the run can still be going.
When the run has ended and a request for its results fails, the text says that the run has ended.
`seawall status --run <corr>` then shows it.
The text output can already have the lines of earlier pages, and the last line is then `fingerprint: unknown`.
With `--json`, the output is the error object only.

### seawall status

```text
seawall status [--record <dir>] [--scope <file>]
seawall status --run <corr> [--results --target <name>] [--socket <path>]
```

Without `--run`, `--record` is the record folder, by default `/var/lib/seawall/record`.
The command reads the record itself and does not use the socket.
It does not show the results of `seawall discover` yet.
It checks the chain and reads the lines in one pass, so the fingerprint covers exactly the lines it read.
When the first read fails, it reads once more after 100 ms.

It keeps the record lines of the `check` and `retest` operations that hold the result of one check on one target.
Such a line has kind `check`, component `gateway`, action `check` or `retest`, a string `target` and a string `outputs.check`.
The target line counts too, as the pair of the target and `-`.
A later check line of that target replaces it, except the line of a check that reads nothing but the release, such as `boot-os-supported`.
So the command never exits 0 for a server on which only that check ran.
The command takes the checks from its own built-in library.
So update `seawall` and the gateway together.
An older `seawall status` can leave out the target line and exit 0.
The latest such line, in record order, gives the state of each pair of target and check.
So a weakness that `retest` finds again shows as `finding`.
Gate lines, `scope_check` lines, the check lines of `fix_plan` and refusals do not count.
`seawall check` and `seawall scope check` show those.

A target had a full check when a complete run of `check` gave it check lines and no target line.
A stopped or interrupted run is no full check.
A run of `retest` is none either, because it runs only some of the checks.
Each target without a full check gets the line `<target> - not_checked no_complete_run`, and the command exits 1.
This holds for each target that the `started` line of a `check` or `retest` run names.
The target can have no other line, for example because it failed its gate.
Run `seawall check` to replace the line.
A target that already shows its target line, such as `no_checks_for_distribution`, gets no second one.
A gate line after a full check does not bring `no_complete_run` back.
A later complete run that gives the target line ends the full check.

The text output has one line for each pair, sorted by target name and then check id.
Each line is `<target> <check> <state>` or `<target> <check> <state> <reason>`, with `outputs.reason` as the reason.
After `cannot_tell`, the line ends with the file and the line on the target.
For a home folder that is not mounted, there is no file and no line.
When checks of the library have no rule for the release of a target, `<target> <n> checks of the library have no rule for this release` stands before the lines of the target.
For one check, it is `<target> 1 check of the library has no rule for this release`.
The number comes from the newest `check` or `retest` line that gives the release.
A clean check whose scan left out folders names them, as in the output of `seawall check`.
A target that the scope file does not hold gets no such line.
The last line is the last fingerprint of the record, or 64 zeros for an empty record.

The command reads the names of the targets in the scope file, by default `/etc/seawall/scope.toml`.
`--scope` names another file.
When `--record` names another folder and `--scope` is missing, the command reads no scope file.
A target that the scope file does not hold gets the line `<target> - not_checked not_in_scope`.
This line replaces the target line or `no_complete_run` of that target.
The other lines of the target stay in the output, and none of them counts for the exit code.
When the command reads no scope file or cannot read it, every target counts.
When it cannot read the file, also a missing one, the line `scope file unreadable: <detail>` stands before the fingerprint.

A target that no run named is not shown.
Exit 0 says nothing about such a target, also with an empty record.
Unlike `seawall report`, the command does not compare the profile or the host of a run with the scope file.
`seawall report` lists every target of the scope file.

With `--json`:

```json
{"ok":true,"error":null,"detail":null,"checks":[{"target":"<name>","check":"<id or null>","state":"<state>","reason":"<reason or null>","seq":<seq or null>,"time":"<time or null>"}],"scope_error":"<detail or null>","fingerprint":"<fp>"}
```

`seq` and `time` name the record line of the state.
Both are null for `no_complete_run` and `not_in_scope`, because no record line stands behind them.
`check` is null for the target line, for `no_complete_run` and for `not_in_scope`, which the text output shows with `-`.
`scope_error` is the reason why the command cannot read the scope file, or null.
When a target has a number of checks with no rule for its release, the object also has `checks_without_rule`, such as `{"web-1":256}`.
When the scan of a clean check left out folders, its entry also has `left_out`, such as `{"folders":["/srv/data"],"more":0}`.
`folders` has at most three paths, and `more` is the number of the others.
The `state` stays `clean`, so tell a person about these folders too.
A record that does not verify gives this form, with no `checks`:

```json
{"ok":false,"error":"record_broken","detail":"<text>","fingerprint":null}
```

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | Every pair is `clean` and every target that a run named had a full check, or there is no pair because no `check` or `retest` has run. A target that the scope file does not hold does not count. |
| None | 1 | At least one pair of a target that counts is `finding`, `check_failed` or `not_checked`. A target without a full check is `not_checked`. |
| A reason of the record | 1 | The record does not verify. The command prints no state. |

With `--run <corr>`, the command sends one `status` request to the gateway's socket, by default `/run/seawall/gateway.sock`, and does not read the record.
`--run` with `--record` or `--scope` is a usage error.
`<corr>` is the run's `corr`, as `seawall check` prints it.
It can also be the `corr` of a re-test, whose targets show `-` as the profile.
The text output is `run <corr> <state>`, then one line for each target in the form of `seawall check`, and the fingerprint.
With `--results --target <name>`, the target lines are followed by the lines of that target's results.
The command then sends one request for each page.
The target lines, the exit code and the fingerprint come from the first page.
When the run still goes, the output ends at the number of lines that the first page counted.
With `--json`, the output is the gateway's answer, with any missing `error`, `detail` and `fingerprint` set to null.
With `--results`, it is the first page with the `lines` of every page, and without `from` and `next`.
The command exits with the run's `exit`, 0 or 1.
A refusal, such as `unknown_run` for a `corr` that names no run, gives `seawall: status refused: <reason>` and exit 1.
`gateway_unreachable` and `bad_response` are as for `seawall check`.

### seawall report

```text
seawall report [--target <name>] [--socket <path>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--target <name>` | Every target | The name of one target of the scope file |
| `--socket` | `/run/seawall/gateway.sock` | The gateway's socket |

The command sends one `report` request to the gateway, such as `{"op":"report"}` or `{"op":"report","target":"<name>"}`.
The gateway answers with the current state of each target: the lines of the latest complete run of `check` that lists the target with its own profile.
The command starts no check.
The request has a read timeout of 60 seconds and a response line of at most 16 MiB.

The target's own profile is its `profile` key in the scope file, or `baseline` without the key.
A run with another profile, such as a one-off `seawall check --profile baseline` of a `strict` target, does not count.
After you change the `profile` key, the target shows `no_complete_run` until a run with the new profile completes, unless the record already has one.

A finding that was fixed after that run still shows until the next `seawall check`.
A weakness that `retest` found again after that run does not show until then, and the exit code can be 0.
`seawall status` without `--run` shows it, because it also counts the lines of `retest`.
A run counts only while the target keeps the `host`, `port` and `host_key` that it had in the run.
After you change one of them in the scope file, run `seawall check` again.

The text output has these lines for each target, in this order:

*   `<target> <profile> clean=<n> finding=<n> check_failed=<n> not_checked=<n> time=<time>`.
    `<time>` is the end of the run.
    A target that the gate stopped, or that has a target line, has `<target> <profile> <state> <reason> time=<time>` instead.
    With a target line, the lines of `boot-os-supported` can follow.
    When no complete run counts for the target, the profile and the time are `-`.
*   `<target> <n> checks of the library have no rule for this release`, only when there are such checks.
    For one check, it is `<target> 1 check of the library has no rule for this release`.
*   One line for each finding, by rank and then check id: `<target> <check> rank=<n> items=<n>`.
    "The report operation" gives the ranks.
*   One line for each clean check whose scan left out folders: `<target> <check> clean, without /srv/data`.
*   One line for each exposure, by rank: `<target> exposure <exposure> clean=<n> finding=<n> check_failed=<n> not_checked=<n>`.
*   One line for each area, by name: `<target> area <area> clean=<n> finding=<n> check_failed=<n> not_checked=<n>`.

The last line is the last fingerprint of the record.
With `--json`, the output is the gateway's answer, with any missing `error`, `detail` and `fingerprint` set to null.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The answer's `exit` is 0: every check line of every target counts as accepted, or the scope file has no target. |
| None | 1 | The answer's `exit` is 1: a line does not count as accepted, or a target has `no_checks`. |
| A refusal reason of the gateway | 1 | The gateway refused the request. Standard error has `seawall: report refused: <reason>`. |
| `gateway_unreachable` | 1 | A connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The answer is not of the gateway's form. |

### seawall discover

```text
seawall discover <domain> [--wait [--record <dir>]] [--socket <path>]
```

An agent can run this command.
It sends `{"op":"discover","domain":"<name>"}`, which starts a run that checks the proof of one domain, then its mail and DNS settings, and then searches for its hosts.
"The discover operation" says what the run does and which refusals exist.
The run sends no packet to a host of the domain, apart from DNS queries to its DNS servers.
Each DNS server on the way sees the name that is asked.
The SPF records of a domain often name a third party, and its servers see a query too.
crt.sh gets the name of the domain, and Cert Spotter too when the operator turned it on.
The address registries and the DNS servers for reverse names get each new public address of a host.

The domain must be in a `[[domain]]` table of the scope file, with its proof record in its DNS zone.
The operation `domain_add` gives that record.

The request has a read timeout of 120 seconds.
When that time passes, the run can still have started.
The record then has its id, as the `corr` of the `intent` line with action `run`.

Without `--wait`, the command prints `run: <id>` and the fingerprint of the `intent` line.
With `--wait`, it follows the run in the record folder, by default `/var/lib/seawall/record`:

```text
run: <id>
<domain> caa-missing finding
<domain> dkim-weak not_checked no_selector
<domain> dmarc-missing clean
...
<domain>/<host> cname-dangling finding
crt.sh: ok, 12 names
certspotter: off
hosts: 7 found, 1 new, 0 changed, 0 gone, 0 unanswered
outcome: completed
fingerprint: <fp>
```

*   It checks the last file of the record before it sends the request.
    When that file cannot be read, no run starts.
*   It reads the new lines of the record every 2 seconds.
    The run writes the lines of the nine checks about the domain together, and the lines of the hosts at its end.
*   `cname-dangling` has a line for each host that is an alias.
    The host `*.<domain>` stands for wildcard DNS: the alias that every name without a record of its own gets.
*   The line of a certificate source has its state, `ok`, `failed` or `off`.
    After `failed` comes the reason, such as `timeout` or `http_503`.
    After `ok` comes `names`, `pages` or `bytes` when that limit cut the answer.
    A failed source does not change the exit code.
*   `unanswered` counts the names with a DNS answer that failed.
    For a failed answer, a host among them keeps the values of its last line.
*   `truncated: time` comes before `outcome:` when the time ended too early.
    An answer or a line about a host is then missing.
    The exit code is then 1.
*   A run that ended before its search was complete prints no line about sources and hosts.
*   The last line is the fingerprint of the run's `outcome` line.
*   It gives up after `wait_seconds`, and the run goes on.
    An interrupted command also leaves the run going.

[checks-library/README.md](../checks-library/README.md#outside-check-files) says what each check finds.
The `check` line in the record also has the evidence, such as the text of the SPF record.
The files in `checks-library/outside/` say what a person can change.
After a change, run `seawall discover <domain>` again, because the daily run does not read these records yet.
Seawall changes nothing in the DNS zone.

With `--json`, the command prints one object at the end:

```json
{"ok":true,"error":null,"detail":null,"run":"<id>","wait_seconds":2100,"checks":[{"target":"<domain>","check":"<id>","state":"<state>","reason":<text or null>,"results":[]}],"outcome":"<state>","result":{"domain":"<domain>"},"fingerprint":"<fp>"}
```

`checks`, `outcome` and `result` exist only with `--wait`.
`results` is that of the `check` line in the record.
`outcome` is null when the command did not see the end of the run.
`result` is the entry of the domain in the `outcome` line, or null when that line has none.
Its fields are in [evidence-schema.md](evidence-schema.md#lines-of-domain-assessment).

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | Without `--wait`: the run started. With `--wait`: the run completed in its time, and every check is `clean`. |
| None | 1 | The run completed, and at least one check is not `clean`. |
| None | 1 | The run completed, but its time ended first. Standard error has `seawall: the time of the run <id> ended before it was complete`. |
| None | 1 | The run ended `stopped`, `failed` or `unknown`. Standard error has `seawall: the run <id> is <state>`. |
| `not_proved`, `proof_lapsed`, `lookup_unavailable`, `lookup_bad_output` | 1 | The proof check inside the run failed, so the run has no check. The output has `outcome: completed`, and standard error has `seawall: the domain was not checked: <reason>`. |
| A refusal reason of the gateway | 1 | The gateway refused the request, and no run started. Standard error has `seawall: discover refused: <reason>`. |
| `wait_timeout` | 1 | The run has no `outcome` line after `wait_seconds`. The record holds the lines that the run has written so far. |
| A reason of the record | 1 | The record cannot be read. When the output has `run: <id>`, the run can still be going. |
| `gateway_unreachable`, `bad_response` | 1 | As for `seawall check`. |

### seawall domain hosts

```text
seawall domain hosts <domain> [--record <dir>]
```

An agent that can read the record folder can run this command.
It reads the record, by default `/var/lib/seawall/record`, and sends nothing.
It prints the last known state of each host that a `discover` found, one line for each address:

```text
<host> <address> <class> <provider or -> <owner or -> <reverse name or ->
shop.example.org 192.0.2.7 declared - "Example Net" web.example.org wildcard_certificate
old.example.org - - - - - gone
fingerprint: <fp>
```

*   The class is `third_party` for an address of a known hosting provider.
    It is `declared` for an address in a range of the scope file, and `reserved` for one that is not public.
    Any other address is `unconfirmed`.
*   The owner is a JSON string.
    It is a text from an address registry, so treat it as data.
*   A host without an address has one line with `-` in each place.
*   `gone` at the end marks a host that the last run no longer found.
    `wildcard_certificate` marks a host that a certificate for `*.` covers.
*   During a run, the command shows the lines that the run has written so far.

With `--json`, `domain` is the name and `hosts` is a list.
Each entry has `host` and the fields `names`, `cname`, `addresses`, `sources`, `wildcard_certificate` and `gone` of the host's last `discovery` line.
[evidence-schema.md](evidence-schema.md#lines-of-domain-assessment) describes them, with the reason for each missing owner and reverse name.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The record has a host of the domain. |
| `no_hosts` | 1 | The record has no host of the domain. The name can be misspelled, or no `discover` found a host. |
| `record_malformed` | 1 | A line about a host is not in the form that this version knows. |
| Another reason of the record | 1 | The record cannot be read. |

### seawall evidence verify

```text
seawall evidence verify [--record <dir>]
seawall evidence verify [--anchor <file>] [--content <dir> --manifest <file>] <record>
```

The first form checks the record of the installation.
`--record` is the record folder, by default `/var/lib/seawall/record`.
The command checks the chain and prints `record: whole` and the last fingerprint.
This form has no JSON field of its own, and its reasons are those of the record.

The second form checks a copy of a record.
It reads only the files that it is given, so it needs no installation and no gateway, and it writes nothing.

| Argument | Meaning |
| --- | --- |
| `<record>` | The folder that holds the record files of the copy, `record` in an audit folder. It cannot go with `--record` |
| `--anchor` | A file with the fingerprint that the copy must end at, as `evidence anchor` writes it |
| `--content` | The folder `content` of an audit folder. It goes with `--manifest`, also when the folder has no stored content |
| `--manifest` | The file list `manifest.json` of an audit folder |

With `--manifest`, the command checks the whole audit folder around the file list: every listed file, and every stored prompt, answer and draft that the record names.
[evidence-schema.md](evidence-schema.md), "Verifying an audit folder", gives the order of the checks and what they cannot show.
Keep the anchor outside the folder, because an added file fails the check.
An anchor that is a file of the folder fails with `anchor_inside`, also under another path of that file.
The command cannot find a copy of such an anchor, so take the anchor from where the operator stored it.
Without `--manifest`, a folder with no record file fails with `record_missing`.
So does a folder with an entry named `manifest.json` or `record`, such as the audit folder itself.

When every check passes, the text output is:

```text
chain: ok <fp>
anchor: ok|not given
manifest: ok <n> files|not given
content: ok <n> files|not included|not given
fingerprint: <fp>
```

`not included` means that the file list says that the stored content is left out.
The JSON fields `chain`, `anchor`, `manifest` and `content` have the same words, without the fingerprint and the counts.
The JSON fields `manifest_files` and `content_files` have the counts, each a number or null.

When a check fails, standard output has `<check>: <reason>` and the fingerprint line.
The JSON has `check` beside `error` and `detail`, and none of the fields above.
The fingerprint is known when the chain check passed.

| Check | Reasons, each with exit 1 |
| --- | --- |
| `chain` | `record_io`, `record_missing`, `record_malformed`, `record_broken`, `link_refused`, `special_refused` |
| `anchor` | `anchor_inside`, `anchor_invalid`, `anchor_mismatch` |
| `manifest` | `manifest_unreadable`, `manifest_too_large`, `manifest_invalid`, `path_refused`, `folder_mismatch`, `link_refused`, `special_refused`, `file_unlisted`, `file_missing`, `file_unreadable`, `fingerprint_mismatch`, `installation_mismatch`, `size_mismatch`, `digest_mismatch`, `entry_mismatch` |
| `content` | `content_field_invalid`, `content_name_mismatch`, `content_missing`, `content_unnamed` |

[evidence-schema.md](evidence-schema.md) says when each reason comes.

### seawall evidence export

```text
seawall evidence export <dir> [--record <dir>]
```

The command creates `<dir>` with mode 0700, copies the record files byte for byte and checks the copy.
It prints `exported <n> files to <dir>` and the fingerprint of the copy.
The JSON fields are `dir` and `files`.

| Reason | Exit | When |
| --- | --- | --- |
| `export_exists` | 1 | `<dir>` exists already. |
| `io_error` | 1 | `<dir>` cannot be created. |
| A reason of the record | 1 | The record cannot be read or copied, or the copy does not verify. The command removes the copy. |

### seawall evidence anchor

```text
seawall evidence anchor <file> [--record <dir>]
```

The command checks the chain and writes the last fingerprint and a line feed to `<file>.tmp`.
Then it renames that file over `<file>`, so an old anchor is replaced whole or not at all.
It prints `anchor: <file>` and the fingerprint.
The JSON field is `anchor`.

| Reason | Exit | When |
| --- | --- | --- |
| A reason of the record | 1 | The record does not verify. The command writes nothing. |
| `io_error` | 1 | The anchor cannot be written. The fingerprint is known and printed. |

### seawall fix plan

```text
seawall fix plan <target> <check> [<argument>] [--socket <path>]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `<target>` | Required | The name of the target of the finding |
| `<check>` | Required | The check id of the finding, such as `ssh-password-login` |
| `<argument>` | None | The key of the item of the finding, such as an account name, a port, a keyword of the SSH server, a service or a socket. Leave it out when the key is the name of a fact. |
| `--socket` | `/run/seawall/gateway.sock` | The gateway's socket |

A finding is one target, one check id and one argument.
The command takes them as three words.
To find the argument of a finding, run `seawall check --json`.
Each entry of `lines` with state `finding` has `items`, one for each account, port, package or matching line of the finding.
The `key` of an item is the argument to give, such as `guest` or `maxauthtries`.
For `ssh-match-overrides`, the key is the keyword that a `Match` block sets again, such as `permitrootlogin`.
When the key is the name of the fact, as `ssh_password_login` of `ssh-password-login`, leave the argument out.
The key of a line of `listening_ports` is the protocol and the port, for example `tcp/8081`.
The key of a line of `scan` is the path of the file.
The text output of `seawall check` does not print the items.

The command sends `{"op":"fix_plan","target":"<target>","check":"<check>","argument":"<argument>"}`, with `argument` null when it is left out, and reads one response line.
The gateway refuses an unknown check id with `unknown_check`, and the command line does not check its form.
The write has a timeout of 60 seconds.
The read has a timeout of 720 seconds.
A check has at most 12 reads together with the checks that it requires.
With the gate and `os_release`, that is at most 14 calls.
A call has 30 seconds, and the one of `scan` 270.
So all calls end within 660 seconds, and the timeout leaves room.
A response line over 25 MiB, line feed included, is `bad_response`.

When the gateway makes a plan, the command prints the check lines of `lines` and then the fix card.
The check lines have the text form of `seawall check`.
This is the fix card of `ssh-password-login`:

```text example
<target> <check> <state> [<reason>] (not signed)
Plan          p0123456789abcdef
Server        web-1
Host key      SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Fix           turn off SSH login with a password
              Nobody can log in to the SSH server with a password any more.
              A login with a key works as before.
Why           Anyone who reaches the SSH server can try passwords.
Finding       ssh-password-login
Last seen     2026-12-18T08:14:00Z (not signed)
Step          ssh_disable_password_login
Changes       1. Keeps a copy of /etc/ssh/sshd_config.d/00-seawall.conf for
                 the undo when the file exists.
              2. Starts a timer that undoes plan p0123456789abcdef after 300
                 seconds.
              3. Writes the file /etc/ssh/sshd_config.d/00-seawall.conf.
                   PasswordAuthentication no
                   KbdInteractiveAuthentication no
                   ChallengeResponseAuthentication no
              4. Tests the configuration of the SSH server.
              5. Checks that the SSH server refuses a login with a password.
              6. Makes the SSH server read its configuration again, and open
                 sessions stay open.
              After the confirmation: (not signed)
              7. Stops the undo timer of plan p0123456789abcdef.
              8. Stops the undo service of plan p0123456789abcdef.
Rights        This fix is as strong as root, because who writes the
              configuration of the SSH server can let anyone log in as root.
              On the server, a service with the user id of root holds this fix
              to these folders and capabilities, beside its saved state and
              its undo timer, but the fix stays as strong as root.
Folders       /etc/ssh/sshd_config.d
Capabilities  CAP_BLOCK_SUSPEND
Can go wrong  A person or program that logs in over SSH with a password and
              has no key can no longer log in.
Before        Make sure that you can log in to this server with a key.
After         ssh_reconnect: a new SSH connection as seawall-read with the
              pinned host key reads the helper checksum. It does not test
              other accounts, other services or other clients. (not signed)
              When a check fails, Seawall undoes the change by itself.
              (not signed)
              When every check passes, Seawall confirms the change, and that
              stops the undo timer. (not signed)
Undo          With "seawall fix reverse p0123456789abcdef", an approver puts
              the earlier /etc/ssh/sshd_config.d/00-seawall.conf back, or
              removes the file when there was none.
              This works only while the gateway holds the plan, and a restart
              of the gateway loses an applied plan.
              After a restart, root on the server takes the change back with
              "/usr/local/sbin/seawall-helper reverse p0123456789abcdef".
Valid until   2026-12-23T04:26:40Z
Plan SHA-256  2b1ecdbd5a03ed84ee98e32b6dad327c7bfc2fbb5e003f01d540c60cdf501d75
Lost key      When a key is lost, remove it from the approvers file of every
              target first. Until the end of the plan, an attacker who holds
              the executor can still use this signed plan after the key is
              revoked. (not signed)
Approve       With "seawall fix approve p0123456789abcdef", an approver reads
              this again and decides. (not signed)
fingerprint: <fp>
```

The fix card has these rows:

| Row | What it says |
| --- | --- |
| `Declined before` | Who declined an earlier plan for the same finding on the same machine, when, and the reason. It is the first row, and only a finding that was declined before has it |
| `Plan`, `Server`, `Host key`, `Finding`, `Step`, `Valid until` | The values of the plan block |
| `Plan SHA-256` | The SHA-256 of the plan block |
| `Fix` | What the fix does and what is different after it |
| `Why` | Why a person wants the fix |
| `Last seen` | When the gateway found the weakness and made the plan. It is `unknown` when the answer has no `found_at` |
| `Changes` | Each action of the fix, in the order of the helper, with the text of each file and of the firewall rules. The row leaves out the checks that the helper makes first, because they change nothing. For the same reason, it leaves out the look at the firewall table at the confirmation. It also leaves out what the helper keeps for its own work, such as its locks and the used nonce. Some of these files and folders stay after an undo. With an undo timer, a second part says what the helper does after the gateway confirms the fix |
| `Rights` | What somebody who controls the fix can do. For the account fix, that the helper runs as root with no other limit today. For the SSH fix, that a service holds it to the folders and capabilities of the card. It also says that this fix stays as strong as root. For the firewall fix, that a service with an account of its own holds it to them |
| `Folders`, `Capabilities` | The folders in which the fix writes, and the capabilities that it has. A fix with no capability has no row `Capabilities`. The one of the SSH fix lets it do nothing: it keeps other services from looking into this one |
| `Can go wrong` | The worst effect of the step in the row `Step`. When the step names a setting, it is the worst effect of that exact setting |
| `Before` | What the person makes sure of before the approval |
| `After` | The health checks of the plan, and what happens when they pass and when one fails |
| `Undo` | Who takes the change back later, with which command, and what comes back. Then until when that command works, and the command for root on the server after a restart of the gateway. The firewall fix also names the folder that stays after an undo |
| `Lost key` | What to do when the key of an approver is lost |
| `Approve` | The command with which an approver approves the plan |

The signature of an approver covers each line, except a line that ends with the mark `(not signed)`.
A line without the mark comes from the plan block, or from the recipe whose checksum the block holds.
A line with the mark comes from the gateway or the key file, or is a fixed text of the command.
When a sentence takes several lines, the mark is at its end.

The row `After` has one sentence for each health check of the plan, in order:

| Health check | What it tests | What it does not test |
| --- | --- | --- |
| `ssh_reconnect` | A new SSH connection as `seawall-read` with the pinned host key reads the helper checksum. It must be the checksum of the helper that ships with Seawall. | Other accounts, other services or other clients |
| `tcp_connect <port>` | A TCP connection from the tool's machine to the port opens. | That the service answers, or a client at another address |
| `ports_unchanged` | Each port that listened before the step still listens, and each TCP port that accepted a connection from the tool's machine still does. The ports that the step closes are left out. | That a service answers |
| `units_unchanged` | No service that ran before the step failed, restarted by itself, is still starting or is gone. The services that the step stops are left out. | That a service works |
| `fact_value <fact> <words>` | The target is read again, and the value is the one that the step sets. When the step sets none, the value from before the step passes, and so does `active` with the same unit file state. | What uses the value |

No fix that Seawall applies today has one of the last three.

A plan with a guard delay has an undo timer, because its step can cut the tool's access (design, CUJ 3).
The row `Changes` names the timer and its delay.
The plan of `account_lock` has no guard delay, and the row `After` says that it has no undo timer.

With `--json`, the output is the gateway's response, with `target` added and any missing `error`, `detail` and `fingerprint` set to null.
The card text is not in the JSON.
Read the fields of `plan`, which "The fix_plan operation" describes.

The command checks the form of the response.
Any other form is `bad_response`.
An accepted response has:

*   a `fingerprint`
*   `lines` in the form of `check`
*   `plan`, with a string `plan_id`, `check`, `step` and `expires`, a string or null `argument`, and `params`, an array of strings
*   in `plan`, a bool `reachability_affecting` and `guard_delay`, an integer or null
*   in `plan`, `health`, an array of objects with a string `health` and a string or null `argument`

A finding of a human-only check, such as `package-below-fixed`, gets no plan.
The gateway answers `not_reversible` with the advice in `detail`, and the command prints:

```text example
<target> <check> finding
advice: <detail>
a person must fix this: seawall applies no fix for a human-only check
fingerprint: <fp>
```

The advice is the key and the fields of the finding item, then the advice of the check.
For a package, that is the package and its installed version, then a text that names the fixed version of each distribution.
An example is `advice: libde265-0 1.0.11-1: The installed version is below the version that fixes known vulnerabilities. Upgrade it to 1.0.11-1+deb12u4 or later on Debian 12, ...`.
The key of a setting is two words, the file id and the key in the file, such as `journald Compress`.
In the command, write it in single quotes, such as `'rsyslog $FileCreateMode'`.
The shell then passes one argument and does not read the `$`.
Two services on one port have the same key.
The advice then names both items, with `; ` between them.
It names at most 20 items, then `and <n> more`.
A gateway that sends no `detail` gets no `advice:` line.
With `--json`, the output is the response with `target` added.

A finding whose fix the helper does not perform yet gets no plan either.
Today these are the 25 checks with the step type `sshd_set` in [checks-library/ssh.toml](../checks-library/ssh.toml) and the 25 checks with `service_disable` in [checks-library/services.toml](../checks-library/services.toml).
In [checks-library/ssh.toml](../checks-library/ssh.toml), `ssh-config-perms`, `ssh-dropin-perms`, `ssh-host-private-keys` and `ssh-host-public-keys` are among them too.
In [checks-library/pam.toml](../checks-library/pam.toml), they are the checks with the step type `config_set`.
In [checks-library/firewall.toml](../checks-library/firewall.toml), they are `firewall-default-drop` and `firewall-loopback-only-local`.
In [checks-library/accounts.toml](../checks-library/accounts.toml), they are the eight reversible checks other than `default-account-unlocked`, such as `accounts-empty-password`.
In [checks-library/files.toml](../checks-library/files.toml), they are all checks except `files-hosts-equiv`, which is human-only.
In [checks-library/logging.toml](../checks-library/logging.toml), they are the checks with a `fix` key.
In [checks-library/time.toml](../checks-library/time.toml), they are `time-daemon-active` and `time-one-daemon`.
In [checks-library/cron.toml](../checks-library/cron.toml), they are all checks except `at-allow-exists` and `cron-allow-exists`, which are human-only.
In [checks-library/sudo.toml](../checks-library/sudo.toml), they are `sudo-logfile`, `sudo-timestamp-timeout`, `sudo-use-pty`, `sudoers-dropin-perms` and `sudoers-perms`.
In [checks-library/sysctl.toml](../checks-library/sysctl.toml), they are all checks except `sysctl-kexec-off`, which is human-only.
Every check in [checks-library/kmod.toml](../checks-library/kmod.toml) is among them too.
In [checks-library/boot.toml](../checks-library/boot.toml), they are `boot-core-dumps-limited`, `boot-coredump-storage-off`, `boot-grub-cfg-perms` and `boot-max-logins`.
In [checks-library/audit.toml](../checks-library/audit.toml), they are the 25 checks with a `fix` key.
The gateway answers `fix_not_yet_available` with the advice in `detail`, and the command prints:

```text example
<target> <check> finding
advice: <detail>
a person must fix this: seawall does not apply this fix yet
fingerprint: <fp>
```

The advice says what to change and what can stop working.
After the change, run `seawall retest`, or wait for its daily timer.
It runs the check again and writes a `clean` line when the finding is gone.
`seawall check` does that too.

Before the command prints the fix card, it makes the checks of "seawall fix approve" on the plan block.
The block must also name the target of the command line.
When a check fails, the command prints the check lines and no fix card, and `detail` holds the plan id.
When the plan id does not have its form, `detail` says so and does not print the value.
The plan stays in the gateway, so the target takes no other fix until the plan expires or the gateway restarts.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The gateway made a plan. |
| `not_a_finding` | 1 | The target has no finding for that check and argument, or the check does not run on the target's distribution. Or the gate stopped it, also with `helper_too_old` for a target on the helper of the previous release. The command prints the check lines, and standard error has `seawall: fix plan refused: not_a_finding`. |
| `not_reversible` | 1 | The finding is of a human-only check, so a person must fix it. The command prints the advice as shown above, and standard error has `seawall: fix plan refused: not_reversible`. |
| `fix_not_yet_available` | 1 | The helper does not perform the fix of this check yet, so a person must make the change. The command prints the advice as shown above, and standard error has `seawall: fix plan refused: fix_not_yet_available`. |
| Another refusal reason of the gateway | 1 | The gateway refused the request, such as `stopped`, `target_busy` or `unknown_check`. Standard error has `seawall: fix plan refused: <reason>`. When the check ran before the refusal, the command prints its lines. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form, or the plan block does not pass a check. |
| `recipe_mismatch` | 1 | The block holds the checksum of another recipe than the one of this command. Usually the command and the gateway are not of one release. Install both from one release, restart the gateway and make a new plan. |

After a timeout, the gateway can still be running the request.
The record shows the lines that it wrote: run `seawall evidence verify` and read the record files.

### seawall fix approve

```text
seawall fix approve <plan>... [--key <file>] [--signer ssh-keygen] [--socket <path>]
seawall fix approve <plan>... --signatures <folder> [--socket <path>]
```

This command is for a person in the approvers group.
An agent never runs it.
The gateway refuses it to an operator with `not_allowed`.

Without `--signatures`, a person reads each plan on the terminal and decides.
The command then works in this order:

1.  It checks that standard input is a terminal and that `/dev/tty` opens.
    Otherwise it ends with `terminal_required`, before any request.
2.  It asks the gateway for each plan and checks each answer.
3.  It reads the key file and checks its type and its lock.
4.  It shows the fix card of each plan and asks its question.
5.  It asks for the passphrase or the touch, and signs all the plans.
6.  It sends the plans, one after the other.

For step 2, it sends `{"op":"plan_show","plan_id":"<plan>"}` for each plan, in the order given.
It checks that the block's SHA-256 is `block_sha256`, that the block parses, and that it names the plan id and the target of the answer.
The answer of the gateway names the check a second time, and that name must be the one of the block.
The health checks come from the gateway, and they must be those of the step in the block.
The guard delay of the block must fit its step, and `found_at` must be missing, null or a UTC time.
`declined_before` must be missing, null or of the form in "The plan_show operation".
The `state` of the answer must have the form of a plan state.
Any other answer is `bad_response`, and a refusal stops the command with `seawall: fix approve refused: <reason>`, such as `unknown_plan`.
It also compares the checksum of the recipe in the block with that of its own recipe.
When they differ, it ends with `recipe_mismatch`.
The texts of the fix card come from the recipe of the command.
So after a difference, they do not describe the recipe in the block.
When the state is not `pending`, the command ends with `plan_not_pending` and shows no fix card.

The fix card has the rows that "seawall fix plan" describes, without the row `Approve`.
The row `Signed by` comes last, with the fingerprint of the key and the mark `(not signed)`.
The fix card and the question go to `/dev/tty`, and the answer comes from there.
So they are never in standard output or in the JSON.
A person then never answers a question about a fix card that went to a file.
The question is:

```text example
[a] approve   [d] decline   [m] show the commands   [Enter] do nothing
>
```

The person types one letter and presses Enter:

| Answer | What the command does |
| --- | --- |
| `a` | Goes on to the next plan. After the last one, it asks for the passphrase or the touch |
| `d` | Asks for a reason and declines the plan at the gateway, as `seawall fix decline` does. When the gateway confirms it, the command prints the commands of `seawall fix manual` on the terminal and ends with `declined` |
| `m` | Prints the commands of `seawall fix manual` on the terminal and asks again |
| Enter alone, or the end of the input | Ends with `not_approved` |
| Anything else | Asks again |

After `d` or Enter, nothing is signed and no approval is sent, also for the plans that got an `a` before.
Those plans still wait.
After Enter, the gateway does not know of the answer, and the record has no line about it.
After `d`, the plan can never run, and the record has its `decline` line.
Another approver can approve or decline the plan while the question waits.
The gateway then refuses the decline, and the command ends with the reason and the text of "seawall fix decline".
The command drops the keys that were pressed before a question, so a key pressed too early approves nothing.
The question has no time limit.

No option answers the question, and there is no `--yes`.
A program that runs as the approver can type the letter too, so the question is not a lock.
What holds a program back is the passphrase or the touch, the terminal and the group of the approvers.

With `--signatures`, the person decided on the machine that signed.
So the command asks nothing and prints each fix card on standard output, or on standard error with `--json`.

The command takes one signature for each block, an armored `SSHSIG` with the namespace `seawall-plan`:

*   By default, it signs with the key file `--key`, `~/.config/seawall/approver_ed25519` when not given.
    The key must be an `ssh-ed25519` key that is locked with a passphrase.
    A key without one is `key_not_locked`.
    The prompt reads the passphrase from the terminal without echo, once for all the plans.
*   With `--signer ssh-keygen`, it runs `/usr/bin/ssh-keygen -Y sign -n seawall-plan -f <key>` on each block, in a private temporary folder.
    Use it for a hardware key.
    `--key` must be an OpenSSH private key file: a hardware key, or a locked `ssh-ed25519` key.
    A `.pub` file or a key of another type is `key_invalid`.
    `ssh-keygen` asks for the passphrase or the touch itself, on the terminal.
    It gets no ssh-agent and no askpass program, because either one can sign with no person.
    When the environment variable `SSH_SK_PROVIDER` names a provider library, `ssh-keygen` uses that library for a hardware key.
    Such a library can answer without a touch.
*   With `--signatures <folder>`, it reads `<folder>/<plan id>.plan.sig` for each plan, at most 8192 bytes.
    The approver made it on another machine from the file of `seawall fix export`.
    This needs no terminal and no key file.

Last, it sends `{"op":"fix_approve","plan_id":"<plan>","signature":"<armored SSHSIG>"}` for each plan, one after the other, and reads one response line each time.
It stops at the first plan that does not end `applied`, and sends no request for the plans after it.
The write has a timeout of 60 seconds.
The read has a timeout of 670 seconds.
The reads before the step, the apply, the health checks and the confirm or reverse take at most 610 seconds.
With an apply that fails, the reads before the step, the apply and the settlement take at most 560 seconds.
So the gateway answers first.
The gateway waits at most 180 seconds for each executor request.
When the executor does not answer an apply in that time, the gateway settles the plan, and the state is `failed` or `unknown`.
Without an answer to a confirm or a reverse, the state is `unknown`.
The state can also be `reverse_failed` when a reverse got no connection in that time.
In each case, the command exits 1.
Except in state `failed`, the target stays busy.
"When the executor does not answer" says what to do.
A response line over 1 MiB is `bad_response`.

The text output:

```text example
plan: <plan id>
target: <target>
state: <plan state>
health <type> [<argument>] passed
health <type> [<argument>] failed <reason> [<item>]
what to do: <text>
fingerprint: <fp>
```

There is one `health` line for each health check that ran.
`<item>` is what `ports_unchanged`, `units_unchanged` or `fact_value` failed on, such as `tcp/5432` or `nginx.service`.
"The fix_approve operation" describes it.
When the state is `unknown`, a line `what to do: <text>` comes before the fingerprint.
When the state is not `applied`, standard error has `seawall: fix approve: plan <plan id> ended <state>`.
The plan states are in "The fix_approve operation".
With `--json` and one plan, the output is the gateway's response, with any missing `error`, `detail` and `fingerprint` set to null.

With several plans, the text output has the lines of each plan that the command sent, then `plan: <plan id> not sent` for each plan after a stop.
The JSON has four fields.
`ok` is true when every plan ended `applied`.
`plans` holds the response of each plan sent, and `not_sent` the plan ids after a stop.
`fingerprint` is the latest fingerprint.

An accepted response has a `fingerprint`, a `plan_id`, a `target` and a `state`.
Its `health` is an array of objects.
Each has a known health type as `health`, and a port, `unit <unit>` or null as `argument`.
It also has a bool `passed`, and a `reason` when `passed` is false.
An `item` can be absent or null.
Any other `item` is a string of 1 to 300 characters.
It can hold letters, digits, `@`, `.`, `_`, `:`, `/`, `\`, `-` and single spaces between words.
`state` and `reason` have the form of a refusal reason.
A response can also have `reason` and `cancel_error`, in the form of a refusal reason, and `wait_until`, a UTC time `YYYY-MM-DDTHH:MM:SSZ`.
Any other form is `bad_response`, and the error does not print the value.

When a record write fails after the intent, the gateway answers `record_failed` with `plan_id` and `state`.
The command prints `plan:` and `state:`, then `seawall: fix approve refused: record_failed` on standard error, and the record misses a line.
When the state is `unknown`, two more lines follow `state:`.
The first is `what to do first: repair the write of the record, because the settlement of the plan must write its line`.
The second is the line `what to do:`.

A plan that ends `unknown` keeps its target busy.
The line `what to do:` says how the person ends that.
It gives the text of this table, by the `reason` and the `cancel_error` of the response:

| `reason` | `cancel_error` | What to do | Then |
| --- | --- | --- | --- |
| None, or `plan_in_use` | Any | run seawall fix reverse `<plan id>` first | When that changes nothing, settle |
| `scope_file_invalid`, `not_in_scope` | Any | repair the scope file, or put the target back into it | Settle |
| `target_changed` | Any | the scope file gives the target another address or host key than at the apply: make sure that the entry names the machine that got the plan | Settle, or restart |
| `read_key_invalid` | Any | repair the read key on the tool's machine | Settle |
| `unreachable`, `deadline` | Any | repair the connection to the target | Settle |
| `auth_refused` | Any | the target refused the sign-in: repair the account of Seawall or its key line on the target | Settle |
| `host_key_mismatch` | Any | find out why the target has another host key before you change the pin | Settle |
| `helper_checksum_mismatch`, `helper_too_old` | Any | do the whole of "Replace an earlier helper" in helper/install.md on the target, with the steps of the way in | Settle |
| `helper_refused` | Any | repair the helper on the target. When the detail names an earlier version, do "Replace an earlier helper" in helper/install.md | Settle |
| `cannot_read`, `helper_failed`, `unexpected_value` | Any | repair the helper or its sockets on the target | Settle |
| `write_lock_held` | Any | wait until the run of the helper on the target ends, and look at that process when it does not end | Settle |
| `recovery_timeout` | Any | the target or the executor answers too slowly: repair the connection or the executor | Settle |
| Any other | Any | the gateway did not settle the plan: `<reason>`. "The scope_check operation" of docs/agents.md gives the cause: repair it | Settle |
| `block_not_used` | `key_revoked`, `signature_invalid` | the gateway sends no cancel for this key, and there is nothing to repair | Wait, then settle |
| `block_not_used` | `plan_malformed` | the gateway cannot read the signed block, which usually comes from an earlier version, and there is nothing to repair | Wait, then settle |
| `block_not_used` | `key_unknown` | the key is not in the approvers file of the tool's machine: put its line back if somebody removed it by mistake | Settle, or wait |
| `block_not_used` | `approvers_file_invalid` | repair the approvers files on the tool's machine | Settle, or wait |
| `block_not_used` | `write_key_invalid` | repair the write key of the executor | Settle, or wait |
| `block_not_used` | `scope_file_invalid`, `not_in_scope` | repair the scope file that the executor reads | Settle, or wait |
| `block_not_used` | `unreachable`, `host_key_mismatch` | repair the executor's connection to the target, or find out why the host key differs | Settle, or wait |
| `block_not_used` | `auth_refused` | the target refused the sign-in of the executor: repair the write account or its key line on the target | Settle, or wait |
| `block_not_used` | `helper_checksum_mismatch`, `helper_too_old` | do the whole of "Replace an earlier helper" in helper/install.md on the target, with the steps of the way in | Settle, or wait |
| `block_not_used` | `cannot_read`, `helper_failed` | repair the helper or the sockets of the write account on the target | Settle, or wait |
| `block_not_used` | `helper_refused` | the target refused the signed plan: outputs.cancel.detail of the record line says why. With plan_expired and a correct clock, only the wait helps. When it names an earlier version, do "Replace an earlier helper" in helper/install.md. For any other reason, repair the target's approvers file, clock or host key | Settle, or wait |
| `block_not_used` | `mode_failed`, `no_result` | the helper failed to mark the plan as used: look at the sockets of the write account, the helper and the disk on the target | Settle, or wait |
| `block_not_used` | `executor_unreachable`, `executor_no_response`, `busy` | start or repair the executor service | Settle, or wait |
| `block_not_used` | None | the executor said that it used the plan up, but the target does not show it: look at the executor | Settle, or wait |
| `block_not_used` | Any other | the cancel of the plan failed with `<cancel_error>`: repair the cause | Settle, or wait |

The last column of the table means:

*   "Settle": `run seawall fix settle <target>`.
*   "Wait": wait until the time of `wait_until`.
    A response without that field gives `5 minutes after the plan's not-after time`.
*   "Settle, or wait": run the command after the repair.
    `If this cannot be repaired, wait until <time> and then run the same command`.
*   "Settle, or restart": run the command when the entry names the right machine again.
    `If that machine has a new host key, wait until <time> and then restart the gateway: sudo systemctl restart seawall-gatewayd.service`.
    `fix settle` never asks a machine with another host key than the one in the signed plan.
    It cannot compare the key when the block is not in the form of this version.
    It then asks the machine that the scope file names, as a start of the gateway does.

The gateway does not settle the plan again by itself while it runs.
So each case needs `fix settle`, unless `fix reverse` ended the plan.
A restart of the gateway settles the plan too, by the same rules.
But it interrupts the fixes that run on other targets and drops every pending plan.
So use a restart only when `what to do:` asks for it.
Let the running fixes end first, and make the pending plans again after it.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The plan state is `applied`. |
| None | 1 | The plan state is `reversed`, `failed`, `reverse_failed` or `unknown`. `state` gives the result. |
| A refusal reason of the gateway | 1 | The gateway refused `plan_show` or `fix_approve`, such as `not_allowed`, `unknown_plan`, `stopped`, `plan_expired`, or a reason of the signature check in "The fix_approve operation", such as `key_revoked`. A failed record write is `record_failed`. Standard error has `seawall: fix approve refused: <reason>`. |
| `terminal_required` | 1 | Standard input is not a terminal or `/dev/tty` does not open, and `--signatures` is not given. Nothing was sent. Or the terminal failed while the command showed the plan or asked. Nothing was signed or sent after `plan_show`. |
| `not_approved` | 1 | The person pressed Enter alone, or the input ended. `detail` names the plan. Nothing was signed or sent after `plan_show`. |
| `plan_not_pending` | 1 | The gateway holds the plan in another state than `pending`, such as `applied`. `detail` names the state. The command shows no fix card, and nothing was signed or sent after `plan_show`. When the plan leaves the state `pending` after `plan_show`, the gateway refuses `fix_approve` with the same reason. |
| `declined` | 1 | The person answered `d`, and the gateway declined the plan. `detail` names it. Nothing was signed, also not for the other plans of the command. |
| `not_declined` | 1 | The person answered `d`, and the input ended at the question for the reason. The plan still waits, and nothing was signed or sent after `plan_show`. |
| Another reason after `d` | 1 | The gateway refused the decline, or its answer did not come. "seawall fix decline" gives the reasons and their texts. Nothing was signed. |
| `key_invalid` | 1 | The key file cannot be read, is not a private key in OpenSSH form, or has another type than `ssh-ed25519` or `sk-ssh-ed25519@openssh.com`. Or it is a hardware key without `--signer ssh-keygen`, the terminal does not open, or the passphrase does not open the key. Nothing was signed or sent after `plan_show`. |
| `key_not_locked` | 1 | The key file is an `ssh-ed25519` key without a passphrase. Standard error names `ssh-keygen -p -f <file>`, which sets one. Nothing was signed or sent after `plan_show`. |
| `signing_failed` | 1 | Signing failed, or `ssh-keygen` failed. Nothing was sent after `plan_show`. |
| `signature_unreadable` | 1 | A file of `--signatures` is missing, unreadable, not UTF-8 or over 8192 bytes. Nothing was sent after `plan_show`. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form, or a block does not match its `block_sha256`, its plan id or its target. Or the answer names another check than the finding of the block, or health checks that are not those of the step. Or the guard delay does not fit the step, or `found_at` or `declined_before` has another form. |
| `recipe_mismatch` | 1 | The block holds the checksum of another recipe than the one of this command. Usually the command and the gateway are not of one release. Nothing was signed or sent after `plan_show`. Install the command and the gateway of one release, restart the gateway and make a new plan. |

After a timeout, the plan can still be running.
The `outcome` line of the plan id in the record gives its end: run `seawall evidence verify` and read the record files.

### seawall fix decline

```text
seawall fix decline <plan> [--socket <path>]
```

This command is for a person in the approvers group.
An agent never runs it.
The gateway refuses it to an operator with `not_allowed`.
It ends a pending plan: the plan can never run, and its target is free for another plan.
It changes nothing on the target and needs no key, because it signs nothing.
The finding stays open until a check sees the new value.

The command works in this order:

1.  It checks that standard input is a terminal and that `/dev/tty` opens.
    Otherwise it ends with `terminal_required`, before any request.
2.  It sends `plan_show` and checks the block as `fix approve` does.
3.  It shows the fix card on the terminal and asks for the reason.
4.  It sends `{"op":"fix_decline","plan_id":"<plan>","reason":"<text or null>","commands_sha256":"<hex>"}`.
5.  When the gateway confirms the decline, it prints the commands for the change by hand on the terminal.
    They have the form that `fix manual` has for a declined plan.

The question is:

```text example
Why? This goes into the record, so write no secret. Enter declines with no
reason, Ctrl-C stops:
>
```

The record keeps the reason, and nobody can remove it later.
The reason has at most 600 characters on one line.
It has no control character, no invisible character and no blank except the ordinary space.
For another text, the command prints `Use at most 600 characters, on one line, with ordinary spaces and no control or invisible characters.` and asks again.
It does the same when more text follows the line, such as the second line of a pasted text.
It drops that text and sends nothing.
No option gives the reason, and none leaves the question out.
The end of the input declines nothing.

After the decline, the command prints this text and then the commands:

```text example
Declined. Seawall changed nothing on <target> with this plan, and this plan
can never run. The finding stays open until a check sees the new value.
```

The commands come only after the answer of the gateway.
While a plan can still run, a change by hand spoils the state that Seawall saves for its undo.
`commands_sha256` is the SHA-256 of the printed commands ([evidence-schema.md](evidence-schema.md), "Lines of a declined plan").
The text and the commands go to `/dev/tty`.
Standard output has `plan: <plan id>`, `target: <target>`, `state: declined` and the fingerprint.
The JSON has `plan_id`, `target` and `state`.

After the change by hand, run `seawall check --target <target>`, or wait for the daily `seawall retest`.
When the check no longer finds the weakness, its output says that Seawall did not make the change.

The write has a timeout of 60 seconds, and so has the read.
After a lost answer, run the command again.
When the gateway holds the plan as `declined`, the command sends no `fix_decline`.
It says that the plan is declined already, prints the commands and exits 0.
Its fingerprint is then unknown, because `plan_show` writes no record line.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The plan is declined, by this command or before it. |
| `terminal_required` | 1 | Standard input is not a terminal, `/dev/tty` does not open, or the terminal failed. The command declined nothing. |
| `not_declined` | 1 | The input ended at the question for the reason, and the plan still waits. Or the gateway is writing another decline of the plan: run the command again to see the result. |
| `plan_not_pending` | 1 | The plan is in another state, such as `applied`, or another approver approved or declined it while the question waited. |
| `plan_expired` | 1 | The plan has expired and can never be approved. |
| `unknown_plan` | 1 | The gateway holds no plan with that id that waits for an answer, for example after its restart. The plan can never be approved. An earlier run with a lost answer can have declined it: the record tells. |
| `not_allowed` | 1 | The user is not an approver. The plan can still be approved. |
| `unknown_operation` | 1 | The gateway is older and does not know the decline. The plan can still be approved. |
| `record_failed` | 1 | The gateway did not write its line, so the plan still waits. |
| `gateway_unreachable`, `bad_response` | 1 | For `plan_show`, as for `fix approve`, and nothing was sent after it. For `fix_decline`, the gateway did not confirm the decline: run the command again. |
| Another refusal reason of the gateway | 1 | The gateway refused `plan_show`, such as with `no_role`. The command declined nothing. |
| `recipe_mismatch` | 1 | As for `fix approve`. The command declined nothing. |

### seawall fix export

```text
seawall fix export <plan>... --out <folder> [--socket <path>]
```

This command is for a person in the approvers group, who signs on another machine.
An agent never runs it.
It sends `plan_show` for each plan and checks each block as `fix approve` does.
It prints each fix card on standard output, or on standard error with `--json`.
It asks nothing: the person reads the fix card here and signs elsewhere.
Then it writes each block to `<folder>/<plan id>.plan`, mode 0644, and prints `written: <file>` for each.
It creates a missing folder with mode 0700.
It writes no file when one of the files exists.
The JSON has `plans`, with `plan_id`, `target`, `file` and `block_sha256` for each plan.
The fingerprint is unknown, because `plan_show` writes no record line.

The approver copies the folder to their own machine, reads each block, and signs it:

```sh
ssh-keygen -Y sign -n seawall-plan -f ~/.config/seawall/approver_ed25519 <plan id>.plan
```

Then they copy the `.sig` files back and run `seawall fix approve <plan>... --signatures <folder>`.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | Every file is written. |
| A refusal reason of the gateway | 1 | The gateway refused `plan_show`, such as `unknown_plan`. Standard error has `seawall: fix export refused: <reason>`. |
| `plan_not_pending` | 1 | The gateway holds the plan in another state than `pending`, such as `applied`. The command shows no fix card and writes no file. |
| `export_failed` | 1 | A file exists, or writing a file or the folder failed. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form, or a block does not match its `block_sha256`, its plan id or its target. Or the answer names another check than the finding of the block, or health checks that are not those of the step. Or the guard delay does not fit the step, or `found_at` or `declined_before` has another form. |
| `recipe_mismatch` | 1 | The block holds the checksum of another recipe than the one of this command. Usually the command and the gateway are not of one release. No file was written. Install the command and the gateway of one release, restart the gateway and make a new plan. |

### seawall fix manual

```text
seawall fix manual <plan> [--socket <path>]
```

This command prints the change of a plan as commands that a person can read and run on the target.
It changes nothing, needs no key and approves nothing.
An operator or an approver can run it, and so can an agent.
An agent never runs the printed commands: they are for a person with root on the target.

It sends `plan_show` for the plan and checks the block as `fix approve` does.
The gateway answers for a plan in any state.
The command prints the text for each one, because the undo is in it.
The state can change after the answer.
So the text tells the person not to run the commands when Seawall has applied the plan.
When the state of the plan is `unknown`, nobody knows yet whether the step is applied.
So the text sends the person to `seawall fix settle <target>` first.
The person goes on only when the state is then `failed` or `reversed`.

The gateway does not see a change by hand, so a waiting plan stays open.
An approver ends it with `seawall fix decline <plan>`.
An approver never approves it after the person starts, also not with a signature that exists already.
An approval does not look for the finding again.
The target then saves the changed state as the earlier one.
A later `seawall fix reverse` ends with the state `reversed`, and the old setting does not come back.
`seawall fix settle` ends only a plan with the state `unknown`.
Without a decline, the pending plan stays open until an approver approves it, until `not_after`, or until the gateway restarts.
Until then, the gateway refuses another fix of the target, and a reverse of its other plans, with `target_busy`.
The text says this before the first step.
After `UNDO`, an approver can approve a plan that still waits.

For a declined plan, the text says that the plan is declined and can never run.
It has no time limit and no advice about an applied or an unknown plan.
Seawall takes no part in that change, and `seawall fix reverse` does not undo it.
While the gateway holds the plan, the command prints the same bytes as after the decline.

The gateway keeps a waiting plan in memory only.
After a restart of the gateway, the command answers `unknown_plan` for it and cannot print the text again.
So the text tells the person to save it before the first step, because `UNDO` is in it.

The text has these parts, in this order:

*   The target, the change and the plan id, with the end of the plan's validity or the word `declined`.
*   The warning not to approve the plan, or that the plan is declined, and what to do before the first step.
*   The reason for the fix, its worst effect and what its rights allow.
    The SSH fix and the account fix are as strong as root, and the text says so.
*   What is not the same as with Seawall.
*   The numbered steps, each with its sentences and commands.
    The first step sets the messages of the session to English, because the text names English words.
    The next steps look whether somebody ran the commands before.
    For the SSH fix, the person also stops when its settings file is a link.
    A `Match` block of the SSH server can keep password login on for some accounts.
    So the person reads these blocks before the server loads the change.
    If a block does that, the text sends the person to `UNDO`, as Seawall refuses the change.
    The SSH fix and the firewall fix start a timer that undoes the change when the person does not stop it.
    The account fix has no timer.
*   `UNDO`, which takes the change back.
    For the firewall fix, it also removes the folders that the commands made, when they are empty.
*   The command that checks the target again.

These differences from Seawall can come up, and no other:

*   The firewall table has its own name, `manual-port-<port>`, with its own file, unit and drop-in.
    The port is open for a moment while `nftables.service` reloads.
    The commands do not make the folder `/etc/seawall-target/nftables`.
*   The undo timer runs plain commands.
    A restart of the server ends it.
    An SSH change that nobody confirmed then stays, and a firewall table that nobody confirmed is gone.
*   Seawall saves nothing.
    The commands for SSH and for an account keep the earlier state in `/root`.
*   The check of the SSH login is stricter in one case.
    With `UsePAM no`, the text goes to `UNDO` for a server or a block that turns on only keyboard-interactive login.
    Seawall accepts both.

The JSON has `plan_id`, `target`, `title`, `not_after`, `warning`, `why`, `worst_effect`, `rights`, `differences` and `parts`.
Each part has a `kind` (`look`, `step`, `check`, `confirm` or `undo`), a `number`, `sentences` and `commands`.
The `number` of the undo is null.
`warning` says not to approve the plan after the start, why, and how long the plan stays open.
For a declined plan, it says that the plan can never run and that Seawall takes no part in the change.
The JSON leaves out the other sentences at the start and the end of the text.
So an agent that passes on the commands also passes on `warning`, and tells the person three things:

*   Do not run the commands when Seawall has applied the plan.
    If the state of the plan is `unknown`, run `seawall fix settle <target>` first.
    Go on only when the state is then `failed` or `reversed`.
*   Save all parts before the first step.
    `UNDO` is in them, and a restart of the gateway loses the plan.
*   Keep the session open until the end.

The fingerprint is unknown, because `plan_show` writes no record line.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The commands are printed. |
| A refusal reason of the gateway | 1 | The gateway refused `plan_show`, such as `unknown_plan`. Standard error has `seawall: fix manual refused: <reason>`. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | As for `fix export`. Or the guard delay of the block does not fit its step. The command then prints no commands. |
| `recipe_mismatch` | 1 | The block holds the checksum of another recipe than the one of this command. Usually the command and the gateway are not of one release. No commands are printed. Install the command and the gateway of one release, restart the gateway and make a new plan. |

### seawall fix reverse

```text
seawall fix reverse <plan> [--socket <path>]
```

This command is for a person in the approvers group.
An agent never runs it.
The gateway refuses it to an operator with `not_allowed`.

The command sends `{"op":"fix_reverse","plan_id":"<plan>"}` and reads one response line.
The write has a timeout of 60 seconds.
The read has a timeout of 300 seconds.
The one executor request takes at most 180 seconds, so the gateway answers first.
When the executor does not answer in that time, the command prints `state: unknown` and exits 1, and the target stays busy.
The state can also be `reverse_failed` when the reverse got no connection in that time.
"When the executor does not answer" says what to do.
A response line over 1 MiB is `bad_response`.

The text output is that of `fix approve` without the `health` lines.
When the state is not `reversed`, standard error has `seawall: fix reverse: plan <plan id> ended <state>`.
An accepted response has a `fingerprint`, a `plan_id`, a `target` and a `state`, in the forms of `fix approve`.
`record_failed` with `plan_id` and `state` prints as for `fix approve`.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The plan state is `reversed`. |
| None | 1 | The plan state is `reverse_failed` or `unknown`. `state` gives the result. |
| A refusal reason of the gateway | 1 | The gateway refused the request, such as `not_allowed` or `plan_not_applied`. Standard error has `seawall: fix reverse refused: <reason>`. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form. |

After a timeout, the plan can still be running.
The `outcome` line of the plan id in the record gives its end.

### seawall fix settle

```text
seawall fix settle <target> [--socket <path>]
```

An operator and an approver can run this command.
It finds out how each plan of the target with the state `unknown` ended, and frees the target when it can.
Run it after a person repaired what the line `what to do:` named.
An agent runs it only after the person says that the cause is repaired.
The command never applies and never reverses a step.

The command sends `{"op":"fix_settle","target":"<target>"}` and reads one response line.
The write has a timeout of 60 seconds.
The read has a timeout of 390 seconds.
The steps take at most 270 seconds.
The command allows 60 more for the read of the record.
A very large record can take longer.
The command can then end before the gateway answers.
A response line over 1 MiB is `bad_response`.

The text output has these lines for each plan:

```text example
plan: <plan id>
target: <target>
state: <plan state>
what to do: <text>
```

The state is `failed` when the step is not applied, `reversed` when it is reversed, or still `unknown`.
An `unknown` plan has the line `what to do:`, with the text of the table in "seawall fix approve".

The command does not settle a plan with the state `reverse_failed`, but such a plan keeps the target busy.
The output lists each such plan last, with the line `what to do: run seawall fix reverse <plan id>. When that changes nothing, restart the gateway: sudo systemctl restart seawall-gatewayd.service`.
When the target has no plan to settle and no plan with a failed reverse, the output is `no plan of <target> has an unknown end`.

The fingerprint line comes last.
It is `fingerprint: unknown` when the gateway wrote no line.
With `--json`, the output is the gateway's response, with any missing `error`, `detail` and `fingerprint` set to null.

When a record write fails, the gateway answers `record_failed` with the plans.
The output then starts with the line `what to do first:` of "seawall fix approve" when a plan is still `unknown`.
When the attempt found nothing else to repair for an `unknown` plan, its line is `what to do: run seawall fix settle <target> again`.
A plan that the target still lists needs `seawall fix reverse` first, and its line says so.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | No plan of the target is `unknown` or `reverse_failed`. |
| None | 1 | At least one plan is still `unknown`. Standard error has `seawall: fix settle: still unknown: <plan ids>`. |
| None | 1 | A plan of the target is `reverse_failed`. Standard error has `seawall: fix settle: <target> is still busy, reverse failed: <plan ids>`. When a plan is `unknown` too, this text follows the one for `unknown`. |
| `settle_wait` | 1 | The last attempt was too short a time ago. The output has `next try: <UTC time>`. |
| A refusal reason of the gateway | 1 | The gateway refused the request, such as `target_busy` or `not_in_scope`. "The fix_settle operation" gives the reasons. Standard error has `seawall: fix settle refused: <reason>`. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form. |

After a timeout, the gateway can still be at work, and it finishes the attempt.
Run the command again to see the result.

### When the executor does not answer

These steps are for a person in the approvers group who can use `sudo` on the tool's machine.
An agent can help to read the record and the journal.
In step 6, it can run `seawall fix settle` once the person says that the cause is repaired.
It runs none of the other steps.

A fix command can end with `state: unknown` or `state: reverse_failed` for several reasons.
The output of `fix approve` says what to repair for `state: unknown`, but it does not give the executor's answer.
The record has that answer.
The target stays busy, so `seawall fix plan` for it is refused with `target_busy` until the plan is settled.

1.  Run `seawall evidence verify`, then read the last `outcome` line of the plan id in the record files.
    Go on only when `outputs.apply`, `outputs.confirm` or `outputs.reverse` has one of these errors:
    *   `executor_no_response`
    *   `executor_unreachable` with a `detail` that ends in `no result within 180 seconds`

    For any other answer, see "The fix_approve operation".
2.  Look at the executor:

    ```sh
    systemctl status seawall-executord.service
    sudo journalctl -u seawall-executord.service
    ```

3.  If somebody can have taken over the executor, stop and disable it, then go to step 6:

    ```sh
    sudo systemctl disable --now seawall-executord.service
    ```

    A disabled executor stays stopped when the machine starts again.

4.  If the executor hangs, restart it:

    ```sh
    sudo systemctl restart seawall-executord.service
    ```

    The executor then holds no request, but a command that already runs on the target can still finish.
    The plan keeps its state until step 5 or step 6 settles it.
5.  With the executor running, run `seawall fix reverse <plan>`.
    When the step was applied, this undoes the fix, also when only the `confirm` got no answer.
    To get the fix back, make a new plan and approve it.
    If the plan ends `unknown` or `reverse_failed`, go to step 6.
6.  Settle the plan.
    For the state `unknown`, run:

    ```sh
    seawall fix settle <target>
    ```

    For the state `reverse_failed`, restart the gateway:

    ```sh
    sudo systemctl restart seawall-gatewayd.service
    ```

    A restart loses the pending plans of all servers, so those need a new plan.
    With the executor stopped, the gateway settles the plan only in one case.
    The plan's block is used, or expired more than 5 minutes ago, and the target lists no saved state.
    If the plan is not settled, "Recovery at start" says what to repair or wait for.
    With the executor stopped, the person can repair the target only with their own access.
7.  If you disabled the executor in step 3, enable it again only after the tool's machine is repaired:

    ```sh
    sudo systemctl enable --now seawall-executord.service
    ```

### seawall stop

```text
seawall stop [--socket <path>]
```

An agent can run this command.
It sends `{"op":"stop"}` and reads one response line.
The write and the read each have a timeout of 60 seconds.
A response line over 1 MiB is `bad_response`.
While the gateway is stopped, it makes no new plan and runs no further step of a running one.
"The stop operation" gives the details.

The text output is `gateway: stopped` and the fingerprint.
With `--json`, the output is the gateway's response, `{"ok":true,"error":null,"detail":null,"stopped":true,"fingerprint":"<fp>"}`.

The stop is in force only once the command prints `gateway: stopped`.
The gateway serves at most 4 connections for each user, and one more that can only send `stop`.
So a `stop` gets through while the 4 connections of the user are open.
Without a free place, the gateway closes the connection with no response, and the command reports `gateway_unreachable`.
"Framing and limits" gives the places.
Run the command again then: it makes one try only.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The gateway accepted the request. |
| A refusal reason of the gateway | 1 | The gateway refused the request, such as `record_failed`. The stop state does not change. Standard error has `seawall: stop refused: <reason>`. |
| `gateway_unreachable` | 1 | The connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response` | 1 | The response is not of the gateway's form. An accepted response has a `fingerprint` and a bool `stopped`. |

### seawall resume

```text
seawall resume [--socket <path>]
```

This command is for a person in the approvers group.
An agent never runs it.
The gateway refuses it to an operator with `not_allowed`.

The command sends `{"op":"resume"}` and reads one response line, with the limits of `stop`.
The text output is `gateway: running` and the fingerprint.
The JSON is the gateway's response, with `stopped` false.
The reasons and exit codes are those of `stop`, and standard error has `seawall: resume refused: <reason>`.

### seawall retest

```text
seawall retest [--socket <path>]
```

An agent can run this command.
The timer `seawall-retest.timer` also runs it once a day, as the user `seawall-retest` ([docs/install.md](install.md), step 8).
It sends `{"op":"retest"}`.
The gateway reads its record, starts a run and answers with the run's `corr`.
Then the command follows the run and reads its results in pages, with the times and the sizes of `seawall check`.
It prints nothing until the run has ended.
The `retest` request has a read timeout of 600 seconds, because the gateway reads its whole record first.
When that time passes, the re-test can still have started.
A later `seawall retest` then answers `run_in_progress` with its `corr` while it goes.
The `started` line in the record holds the `corr` too.
"The retest operation" says which checks run.

The text output has the result lines of `seawall check`, one for each entry of `lines`.
Then it has `skipped: <name>` for each target that has left the scope file.
After those come the lines `skipped check: <target> <check id>` for each closed finding whose check id names no built-in check.
The last line is the fingerprint of the last result line.
Without a result line, it is that of the last response.
With `--json`, the command prints one object at the end:

```json
{"ok":true,"error":null,"detail":null,"lines":[],"skipped":["<name>"],"skipped_checks":[{"target":"<name>","check":"<id>"}],"fingerprint":"<fp>"}
```

When the run did not complete, or an error came after its start, the object also has the run's `corr` and `state`.
`state` is null when the command does not know how the run ended.
Standard error then names the run and `seawall status --run <corr>`.
After such an error, the command prints no `skipped` lines.
The `started` line of the run in the record holds them.
When the command ends early, the re-test goes on in the gateway.

The command checks the entries of `lines` as `seawall check` does.
It also checks that `skipped` is an array of strings, and that `skipped_checks` is an array of objects with a string `target` and `check`.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The run completed and every entry is `clean`, or there was nothing to check because the scope file holds no target. A skipped target or check does not change the exit code. |
| None | 1 | At least one entry is not `clean`. For example, a weakness has returned, a read failed, the checks do not cover the release of a target, or a target failed its gate. An open finding that only a person can fix, such as a package below its fixed version, counts too. So does an open finding with a declined plan. |
| None | 1 | The run is `stopped` or `interrupted`. Standard error has `seawall: the run <corr> is <state>` and how to read it. |
| A refusal reason of the gateway | 1 | The gateway refused the request, such as `record_unreadable`, `scope_file_invalid` or `run_in_progress`. Standard error has `seawall: retest refused: <reason>`. |
| `gateway_unreachable` | 1 | A connection failed, the gateway closed it before it answered, or no answer came in time. |
| `bad_response`, `run_timeout` | 1 | As for `seawall check`. |

An open finding that only a person can fix gives exit 1 at every run until that person fixes it.
That is a finding of a human-only check, or one whose fix the helper does not perform yet.
An open finding with a declined plan does the same until the change is made.
So the timer's unit fails each day until then.
A failed `seawall-retest.service` in the system journal has one or more of these causes:

*   A finding that only a person can fix is open, a finding with a declined plan is open, a finding has returned, or a check gave no result.
    `seawall status` tells which.
*   A target failed its gate, for example because the gateway cannot reach it.
    `seawall status` does not count gate lines or refusals.
    It shows `no_complete_run` for a target that had no full check, until `seawall check` gives it one.
    The output of `seawall retest` names the target: read it with `journalctl -u seawall-retest.service`.
*   The re-test was stopped or interrupted, or the command failed.
    The journal names the run or the reason.

### seawall advisories import

```text
seawall advisories import [--socket <path>]
```

An agent can run this command.
It makes the gateway read the security data that `seawall-fetch` wrote to its folder.
Then it prints how old the data in use is.
It downloads nothing.
"The advisories_import operation" describes the data and the folder.
No check uses the data yet.

The command sends `{"op":"advisories_import"}`, with a read timeout of 600 seconds, because the gateway does one import at a time.
After an accepted answer, it sends `{"op":"advisories_status"}` on a second connection, with a read timeout of 60 seconds.
A response line over 1 MiB is `bad_response`.

The text output has one line for each release of the first answer, and then one line for each release of the second:

*   `<release> import <result>`.
    `<result>` is `imported` for new data, or the `reason` of the answer: `unchanged`, `advisory_parse_failed` or `no_advisory_data`.
    When older data replaced newer data, the line ends with ` older_than=<time>`, the time of the replaced data.
    It can also follow `unchanged`, when the same data now has an earlier time.
*   `<release> <state> source=<source> data_time=<time> age_hours=<n>`, as `seawall advisories status` prints it.

The last line is the fingerprint of the import, or `fingerprint: unknown` when the import wrote no record line.
With `--json`, `imports` is `releases` of the first answer, and `releases` is that of the second:

```json
{"ok":true,"error":null,"detail":null,"imports":[{"release":"debian-13","imported":true,"reason":null,"sha256":"<hex>","data_time":"<time>","older_than":null,"entries":<number>}],"releases":[{"release":"debian-13","source":"feed","data_time":"<time>","age_hours":<number>,"stale":false,"entries":<number>,"sha256":"<hex>"}],"fingerprint":"<fp>"}
```

The exit code tells only the state of the data in use.
When the gateway refuses the new data of a release or finds none, the data in use stays.
So `advisory_parse_failed` and `no_advisory_data` exit 0 while the data in use is fresh.
A script that needs the result of the import reads `reason` in `imports`.

When the second request fails, the import is done and its lines stay on standard output.
Standard error has `seawall: the import ended, and then the state of the data is not known: <reason>`.
With `--json`, `ok` is then false, `imports` is there and `releases` is null.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | Every release of the configuration has data that is not stale. |
| None | 1 | A release is stale or has no data. |
| A refusal reason of the gateway | 1 | The gateway refused a request, such as `config_invalid` or `record_failed`. Standard error has `advisories import refused: <reason>`, or `advisories status refused: <reason>` for the second request. |
| `gateway_unreachable` | 1 | A connection failed, the gateway closed it before it answered, or no answer came in time. After a timeout, the gateway can still be importing: `seawall advisories status` shows the data in use. |
| `bad_response` | 1 | An answer is not of the gateway's form. |

It is safe to run the command again: an import of the same data gives `unchanged` and writes no record line.

### seawall advisories status

```text
seawall advisories status [--socket <path>]
```

An agent can run this command.
It sends `{"op":"advisories_status"}`, with a read timeout of 60 seconds and a response line of at most 1 MiB.
It imports nothing and writes no record line.

The text output has one line for each release of the configuration: `<release> <state> source=<source> data_time=<time> age_hours=<n>`.

| Part | Meaning |
| --- | --- |
| `<state>` | `fresh`, `stale` or `missing`. Data is stale when it is older than `max_age_days`, or dated more than one hour in the future. `missing` is a release without data |
| `<source>` | `feed` for data from the download of `seawall-fetch`, or `kept_copy` for the gateway's own copy from before its last start |
| `data_time` | The time of the data |
| `age_hours` | The age of the data in whole hours, rounded down. It is 0 for a time in the future |

A release without data has `-` in the last three parts.
The last line is `fingerprint: unknown`, because the gateway gives no fingerprint with this answer.
With `--json`, the output is the gateway's answer, with `error`, `detail` and `fingerprint` set to null.

The exit codes and the reasons are those of `seawall advisories import`.
Standard error has `seawall: advisories status refused: <reason>` after a refusal.

What to do about the output of both commands:

| Output | What to do |
| --- | --- |
| `missing` | Ask the person to run `sudo systemctl start seawall-fetch.service`, then run `seawall advisories import`. When the release is still `missing`, ask the person for the failure lines from `sudo journalctl -u seawall-fetch.service`. On a machine without internet access, the person brings copied files, as [install.md](install.md#on-a-machine-without-internet-access) says. Also compare `sources` with the releases of the targets |
| `stale` | Do the same as for `missing`. When `data_time` stays the same, `seawall-fetch` fails for this release, or the timer `seawall-fetch.timer` is not enabled. A time in the future comes from a wrong clock or a wrong file time |
| `advisory_parse_failed` | Read `cause` and `detail` in the `refusal` line of the record with action `import`, and report both to the person. The person starts `seawall-fetch.service` again. When `feed_dir` is a link, the person must name the real folder in the configuration file |
| `no_advisory_data` with data in use | The import found no data of the release. Do the same as for `missing`. When the result stays, make sure that `feed_dir` is the folder that `seawall-fetch` writes, and that `sources` names the release |
| `older_than` | Older data replaced newer data. Tell the person, and give both times |

### seawall web

```text
seawall web
```

The command serves the page of Seawall on 127.0.0.1 to the user who runs it.
The page shows the user, the role (`operator`, `approver` or none), and each server of the scope file with its state.
It also shows the fixes, the lines of the record, and whether the record is whole.
The states, the fixes and the lines come from the record, which the command reads itself.
Every user who can read the record and the scope file gets them, also without a role.
The command connects to the gateway socket every 5 seconds, to see whether the gateway answers.
If the record has a run without an end line, it also sends `status`, but only for a user with a role.
For such a user, it also sends `plan_show` for each plan that waits or started, and for a kept fix that the page has open.
While the gateway names an undo that the record does not have, the command goes on with that kept fix.
One look asks about at most 100 plans, first those that started, then those that the page has open, then the others.
It sends no other operation, so the page starts no check of a server, approves and undoes no fix, and changes nothing.
When a person asks for it, the command reads the whole record again.
[page.md](page.md) is the guide for a person.

An agent can run this command as its own user, and gets a page with the role of that user.
An agent never opens the address of a person.
The command has no option for an address, a port or a folder.

As text, the output is the address and two lines that explain it:

```text
http://127.0.0.1:<port>/#code=<32 hex>
Copy this address, do not click it. It works once, for 2 minutes.
Enter gives a new address and ends the session. Ctrl-C ends the page.
```

A line on standard input makes a new address, which ends the session of the old one.
Lines that arrive together make one address.
Wait for the new address before you send the next line.
The end of the input ends nothing.
One more line then says that a new address needs a new start.
That line starts with `The input has ended`.
When a code is used for the second time, the session ends, and one more line starts with `This address was used twice.`

With `--json`, one object comes at the start:

```json
{"ok":true,"error":null,"detail":null,"address":"http://127.0.0.1:<port>/#code=<32 hex>","fingerprint":null}
```

The command then does not read standard input, and it writes the line about a second use to standard error.
Start the command again for a new address.

| Reason | Exit | When |
| --- | --- | --- |
| `is_root` | 1 | The real or the effective user is root. |
| `page_missing` | 1 | The program was built without the page. `detail` gives the command that builds it. |
| `user_check_failed` | 1 | On Linux, the kernel does not say who owns a connection (`NETLINK_SOCK_DIAG`). |
| `bind_failed` | 1 | No port of 127.0.0.1 is free after 100 tries, or the system refuses one. |

Any argument is a usage error with exit 2.

### seawall model statement

```text
seawall model statement [--config <file>]
```

An agent can run this command, and it needs no group.
It prints what the programs of Seawall can send, and what Seawall does not control.
It reads the settings file of the model service, by default `/etc/seawall/model.toml`, and asks systemd for the unit `seawall-modeld.service`.
systemd has 10 seconds to answer.
The command sends nothing to another machine, and it reads and writes no record.

[docs/model.md](model.md) gives a whole statement and explains each line and each claim.
The last line is `fingerprint: unknown`, because the command reads no record.
With `--json`:

```json
{"ok":true,"error":null,"detail":null,"config_path":"<path>","config_found":true,"mode":"local","default_route":"local","local":{"url":"<url>","model":"<name>","model_sha256":"<64 hex>","model_path":<path or null>,"api_key_file":<path or null>,"timeout_seconds":600,"max_output_tokens":4096},"hosted":null,"service":{"unit":"seawall-modeld.service","load_state":"loaded","active_state":"active","user":<name or null>,"ip_address_deny":["0.0.0.0/0","::/0"],"ip_address_allow":["127.0.0.0/8","::1/128"]},"prompt_holds":["<item>"],"prompt_never_takes":["<item>"],"prompt_limit":"<text>","connections":["<text>"],"claims":["<text>"],"config_sha256":"<64 hex or null>","fingerprint":null}
```

| Field | Value |
| --- | --- |
| `config_path` | The path of the settings file that the command looked for |
| `config_found` | False when there is no file at that path. `mode` is then `off` |
| `mode` | `off` or `local` |
| `default_route`, `local` | Null in mode `off` |
| `hosted` | Always null. The hosted route is not built yet |
| `service` | Null when the unit was not read |
| `service.load_state` | `loaded`, or why systemd has no usable unit, such as `not-found`. The unit does not ship with Seawall yet |
| `service.user` | Null when the unit names no user. systemd then runs it as root |
| `connections` | The text of each `connection:` line, in the same order |
| `claims` | The text of each `claim:` line. The last one says what Seawall does not control |
| `config_sha256` | The digest of the settings file, or null when there is no file |

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | The settings file is missing, which means that models are off, or it is valid. A `service` of null does not change the exit code. |
| `config_invalid` | 1 | The settings file cannot be read or breaks a rule. `detail` names the key and never repeats its value. The command prints no statement. |

When `config_found` is false, the first claim holds only if the model service reads the file at `config_path`.
Make sure that the path has no typing error.
When you report the claim to the person, also give the path.

When `service` is null in mode `local`, the first claim is the weaker one of [docs/model.md](model.md), "The claims".
Report this to the person.
On a machine with systemd, the person can run the command again with `sudo`.

### seawall uninstall

```text
seawall uninstall [--root <dir>]
```

An agent never runs this command.
The person who installed the tool runs it as root, with `sudo seawall uninstall`.
Run by any other account, it refuses with `not_root` and changes nothing.
`--root`, by default `/`, goes before every path and goes to `userdel --root` and `groupdel --root`.
It is for tests only, because `systemctl` and `chown` still act on the live machine.
[docs/install.md](install.md), "Uninstall", gives the steps.

The text output has one line for each item it removed, in order: `removed <path>`, `removed user <name>` or `removed group <name>`.
When the files `gw/probe` and `probe.pub` of the probe key exist, each has a line before the line of the key folder.
A run that removed nothing prints `nothing to remove`.
Then it prints:

*   `kept <record folder>`, with ` owner root` added when this run gave the folder to root, and a line on how to copy and remove the record by hand.
*   `kept <content folder>`, in the same form, and a line on how to copy and remove the folder by hand, when the folder exists.
*   `record unreadable: <error>` when the record cannot be read, and `scope file unreadable: <detail>` when the scope file cannot be read.
    Neither stops the run.
*   `placed <target> <corr> <outputs>` for each `placed` line of the record with no later `removed` line of the same `target` and `corr`.
*   `target: <name>` for each target of the scope file.
*   `warning: plan <plan id> on <target> is not settled. Its step can still be in force, and the commands below remove its undo` for each plan that the record leaves open.
    An `apply` or a reverse of such a plan has no result yet or an unknown one, a health check failed and the reverse did not start yet, or the reverse failed.
    The command reads the record again after it stopped the gateway, so a plan that started during the uninstall has its line too.
    When the record cannot be read to its end, only the open plans that the command found before the error have a line.
*   `warning: the record cannot be read to its end, so it can hide an open plan. Look for open plans on each target` when the record cannot be read.
*   `on each target: <command>` for each command that removes what the tool placed on a target.
    The person runs them in this order: they close the sockets first, and stop the guard timers only after the fixes that run have ended.
    Two of the lines are comments.
    The second one warns that the next command stops the automatic undo of a plan that waits for its confirm.

The last line is the fingerprint of the record, or `fingerprint: unknown` when the record is missing or cannot be read.
With `--json`:

```json
{"ok":true,"error":null,"detail":null,"removed":["<item>"],"kept":{"path":"<record folder>","owner_root":<true or false>},"kept_content":{"path":"<content folder>","owner_root":<true or false>},"placed":[<record line>],"targets":["<name>"],"open_plans":[{"plan_id":"<plan id>","target":"<name>"}],"target_commands":["<command>"],"record_error":<text or null>,"scope_error":<text or null>,"fingerprint":"<fp or null>"}
```

`kept_content` is null when there is no content folder.
`open_plans` has the plans of the `warning: plan` lines.
When `record_error` is not null, the list can lack an open plan.

| Reason | Exit | When |
| --- | --- | --- |
| None | 0 | Every removal and command succeeded, also when there was nothing to remove. |
| `not_root` | 1 | `--root` is `/` and the command does not run as root. Nothing changed. |
| `uninstall_failed` | 1 | A command or a removal failed. `detail` names it with its error. The text output lists what the run removed before it, then the `placed` lines, the target names, the warnings and the target commands. The JSON has the same keys as a whole run, without `kept` and `kept_content`. A second run goes on from there. If the failed run removed the scope file, the second run names no targets. |

## The gateway socket

The gateway is the service `seawall-gatewayd`.
Its code is [crates/gateway/src/main.rs](../crates/gateway/src/main.rs).
It takes its socket path from `--socket`, and `seawall` uses `/run/seawall/gateway.sock` by default.
Every local user can connect.
The gateway reads the caller's user from the socket and gives the user a role by group.

### Roles

| Role | Group | Operations |
| --- | --- | --- |
| Approver | `seawall-approvers`, or the name in `--approvers-group` | All twenty-three |
| Operator | `seawall-operators`, or the name in `--operators-group` | All but `fix_approve`, `fix_decline`, `fix_reverse`, `resume`, `check_approve` and `check_withdraw` |
| None | Neither group | None: every request is `no_role`, or `line_too_long` |

A user is in a group when the group is its primary group or the group's member list names it.
A member of both groups is an approver.

### Framing and limits

*   A request is one JSON object on one line, ended by a line feed.
    A last line without a line feed at the end of the stream counts too.
*   A response is one JSON object on one line, ended by a line feed.
*   One connection can carry several requests, one after the other.
*   A request line holds at most 64 KiB (65536 bytes), without its line feed.
    After a longer line, the gateway answers `line_too_long` and closes the connection.
*   A request line must arrive whole within 60 seconds of the connect or of the previous response.
    Otherwise the gateway closes the connection.
*   The gateway closes a connection that does not take a response within 60 seconds.
*   The gateway serves at most 4 connections for each user.
    It also has a number of places for each role, and no role can use the places of another:

    | Places | Operators | Approvers | Users without a role |
    | --- | --- | --- | --- |
    | For any request | 24 | 24 | 8 |
    | For one `stop` only, at most one for each user | 4 | 4 | None |
    | For the lookup of the role, at most 5 for each user | 20 | 20 | 40 |

*   A connection of an operator or an approver that finds no place for any request gets a place for one `stop`.
    The line must arrive whole within 5 seconds.
    The gateway answers a `stop` and closes the connection.
    After any other line, it closes the connection with no response and writes no record line.
*   A connection has a lookup place while the gateway looks up the role of its user.
    The gateway looks up the role again for each connection.
    The role of the last lookup decides which lookup places the user has.
    A lookup that ends with an error does not take them away.
    A user whom the gateway has not seen with a role uses the 40 places.
    At its start, the gateway looks up the members that the member lists of the two groups name.
*   The gateway closes a connection that finds no place, with no response.
*   At most 128 new connections wait until the gateway accepts them.
    On Linux, a connect waits while that queue is full, and a connect that does not block fails.

### Requests and responses

A request has the field `op`, the name of the operation, and the arguments of that operation.
The gateway ignores any other field.

| Operation | Operator | Approver | In this version |
| --- | --- | --- | --- |
| `scope_check` | Yes | Yes | Built |
| `check` | Yes | Yes | Built |
| `status` | Yes | Yes | Built for one run of `check` or `retest`, with `corr`. Without `corr`, `not_available` |
| `report` | Yes | Yes | Built |
| `fix_plan` | Yes | Yes | Built |
| `plan_show` | Yes | Yes | Built |
| `fix_approve` | No: `not_allowed` | Yes | Built |
| `fix_decline` | No: `not_allowed` | Yes | Built |
| `fix_reverse` | No: `not_allowed` | Yes | Built |
| `fix_settle` | Yes | Yes | Built |
| `retest` | Yes | Yes | Built |
| `stop` | Yes | Yes | Built |
| `resume` | No: `not_allowed` | Yes | Built |
| `evidence_export` | Yes | Yes | `not_available` |
| `advisories_import` | Yes | Yes | Built |
| `advisories_status` | Yes | Yes | Built |
| `draft_add` | Yes | Yes | Built |
| `check_approve` | No: `not_allowed` | Yes | Built |
| `check_withdraw` | No: `not_allowed` | Yes | Built |
| `domain_add` | Yes | Yes | Built for the proof by DNS. With `proof` `"file"`, `not_available` |
| `domain_prove` | Yes | Yes | Built |
| `discover` | Yes | Yes | Built for one domain with a proof by DNS |
| `domain_daily` | Yes | Yes | Built for the proof check of every domain |

An answered `plan_show`, `status`, `report` or `advisories_status` writes no record line, and neither does an `advisories_import` that finds no new data and refuses none.
A `fix_settle` that finds nothing to settle writes none either, and neither do its refusals `target_busy`, `settle_wait` and `executor_busy`.
For a user without a role, the gateway writes at most one line in a minute and counts the other requests.
A line that is not a `stop`, on a connection that can only send `stop`, writes none.
Every other request writes at least one.
A response after a written line carries `fingerprint`, the fingerprint of the last line that the request wrote.
A refusal has this form:

```json
{"ok":false,"error":"<reason>","fingerprint":"<fp>"}
```

The gateway checks the refusal reasons in this order:

1.  `line_too_long`: the line is over 64 KiB.
2.  `no_role`: the caller is in neither group.
3.  `malformed_request`: the line is not UTF-8 or not JSON, it is not an object, or `op` is missing or not a string.
    A `scope_check`, `check` or `report` with a `target` that is not a string is `malformed_request` too, `null` included.
    So is a `check` with a `profile` that is not a string.
    So is a `status` whose `corr` or `target` is not a string, or whose `results` is not a boolean.
    So is a `status` with `results` true and no `target`.
    So is a `fix_plan` without a `target` string and a `check` string, or with an `argument` that is not a string or `null`, and a `plan_show`, `fix_approve`, `fix_decline` or `fix_reverse` without a `plan_id` string.
    So is a `fix_decline` whose `reason` or `commands_sha256` does not have the form in "The fix_decline operation".
    So is a `fix_settle` without a `target` string.
    So is a `draft_add` without a `text` string, or with a `source` that does not have the form in "The draft_add operation".
    So is a `check_approve` without a `digest` string, and a `check_withdraw` without an `id` string.
    So is a `domain_add`, `domain_prove` or `discover` without a `domain` string, and a `domain_add` whose `proof` is not `"dns"` or `"file"`.
    The gateway checks these fields after `not_allowed`, so an operator's `fix_approve` is `not_allowed` whatever its fields.
4.  `unknown_operation`: `op` is not one of the twenty-three operations.
5.  `not_allowed`: the role cannot run the operation.
6.  `not_available`: this version does not build the operation, or the form of it that the request asks for.

The answer to a request that the gateway only counts has no `fingerprint`: `{"ok":false,"error":"no_role"}`, or the same with `line_too_long`.

The record line of a refused request keeps the request, without its field `text`.
When the caller has no role, or the line is too long or is not a JSON object, the record keeps nothing of its text.
It keeps the number of bytes that the gateway read and their SHA-256 ([evidence-schema.md](evidence-schema.md), "The request in a line").
"Requests without a role" on the same page gives the counts.

When the record write fails, the response is `{"ok":false,"error":"record_failed"}`, with no `fingerprint`.
The gateway takes a failed line back before it writes or reads the record again.
If the gateway ends before that, the line can still be in the record, and the next start reads it.

The gateway writes only to the record that it read at its start.
Before each line, it compares the record folder and the last record file with the ones that it opened.
If the folder is missing, or if another folder or file is in its place, the response is `record_failed` and the gateway writes nothing.
The same holds when another program changed the length of the last file, or made the next record file.
The journal shows `seawall-gatewayd: writing the record: <error>`, and the error says what is wrong.

When another program made the next record file, the error names that file.
Move it out of the record folder and keep it, because it can hold lines of the record.
The next request then works, with no restart.
If only the next file is wrong, never restart the gateway before you move it.
A start reads that file as part of the record.

If the last file changed too, the error is about the last file and does not name the next one.
In that case, leave the next file in the folder.
Then restart the gateway only with the complete record at the path.
If the next file holds lines of the record, the complete record includes it.

When the folder or the last file is not the right one, there are two ways back:

*   Move the original folder back to its path with a rename.
    The next request then works, with no restart.
*   Put a complete copy of the record at the path, then restart the gateway.
    A copy always needs the restart, even when it is complete.

Never restart the gateway while the record is missing or incomplete.
A start with a missing or empty folder begins a new record.
The gateway then no longer knows that it was stopped, so it accepts fixes again without a `resume`.
It also loses the approved check files, the taken ids, the domain tokens and the unfinished actions.
An older copy lacks everything that was written after it.

### The scope_check operation

`{"op":"scope_check"}` checks every target of the scope file, one after the other in file order.
`{"op":"scope_check","target":"<name>"}` checks one target.
For each target, the gateway connects over SSH as `seawall-read` and accepts only the pinned host key.
It compares the checksum of the installed helper with the lines of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` that the tool ships.
`SHA256SUMS` has the current helper, one line for each architecture.
The build of the helper generates it, and the build of the tool embeds it.
`SHA256SUMS.previous` has the helper of the previous release, and no line before the first release.

Two more refusals come before any connection, each with the refusal form and a `fingerprint`:

*   `scope_file_invalid`: the scope file is missing, unreadable or invalid.
*   `not_in_scope`: the scope file has no target of that name.

A target whose `profile` in the scope file names no profile of the library gets a `refusal` line with `profile_unknown` and `outputs.profile`.
Its entry has state `refused` and that reason.
The gateway does not connect to it.
The other targets are checked as usual.

Otherwise the response lists the targets:

```json
{"ok":true,"targets":[{"target":"<name>","state":"<state>","reason":"<reason or null>","approver_keys":<object or null>,"fingerprint":"<fp>"}],"fingerprint":"<fp of the last line>"}
```

A scope file with no target gives `"targets":[]` and a fingerprint.

| State | Reason | Meaning |
| --- | --- | --- |
| `clean` | null | The host key matches, and the helper checksum is a line of `SHA256SUMS`. |
| `clean` | `previous_helper` | The host key matches, and the target runs the helper of the previous release, a line of `SHA256SUMS.previous`. Reads run on it, but `fix_plan` refuses it with `helper_too_old`. To fix it, do "Replace an earlier helper" in [helper/install.md](../helper/install.md), then install the current helper. |
| `refused` | `host_key_mismatch` | The target offered another host key. No command ran. |
| `refused` | `helper_checksum_mismatch` | The installed helper is none that the tool ships. The helper printed one line that is no line of either file, even a line that is not a checksum at all. |
| `check_failed` | `read_key_invalid` | The read key is missing, unreadable or invalid. No connection was made. |
| `check_failed` | `unreachable` | A timeout, a refused connection, or a connection that broke off |
| `check_failed` | `auth_refused` | The target refused the sign-in. The account of Seawall or its key line on the target is missing or wrong. |
| `check_failed` | `cannot_read` | The helper exited 1. When it cannot reach its socket, the detail names the socket. |
| `check_failed` | `helper_refused` | The helper exited 64 for a reason other than an unknown fact or id. A target that still has the key lines of an earlier version gives this for every call. |
| `check_failed` | `helper_failed` | Any other exit, no exit status, output over the fact's limit, output that is not UTF-8, no value, or more than one line for a fact of one line. Exit 4 means that the answer was cut, for example because systemd ended the check service. In a batch, the facts that arrived before the cut keep their values, and only the others get this reason. Exit 127 means that the helper is missing. The limit is 256 KiB for `listening_ports`, `active_units`, `glob_meta`, `pam_stack`, `accounts` and `groups`, 4 MiB for `package_versions` and `scan`, and 64 KiB for every other fact. |

The record line of a `helper_checksum_mismatch` refusal has kind `refusal` and `outputs` `{"reason":"helper_checksum_mismatch","expected":{"current":{"x86_64":"<hex>","aarch64":"<hex>"},"previous":{...}},"helper_arch":"none","helper_version":"none","installed":"<hex>"}`.
`expected` holds the lines of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` by architecture, and `previous` is `{}` while that file has no line.
The checksum matched no line, so `helper_arch` and `helper_version` are `none`.
A clean target gets a line of kind `check`, with `host_key`, `helper_checksum`, `expected`, `helper_arch` (`x86_64` or `aarch64`) and `helper_version` in `outputs`.
`helper_version` is `current`, or `previous` for a target on the previous helper.
[evidence-schema.md](evidence-schema.md), "Gate lines", gives the fields.

#### Approver keys

The gateway reads `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` once for each `scope_check`, after the scope file and before any connection.
For a target that ends `clean`, it then reads the fact `approver_keys` in a second call as `seawall-read`, and compares it with those files.
A target that the gate stops gets no read, and its `approver_keys` is null.
The other entries get this object:

```json
{"missing":["<key id>"],"revoked":["<SHA256 fingerprint>"],"invalid":"<reason or null>","error":"<reason or null>","detail":"<text or null>"}
```

| Field | Meaning |
| --- | --- |
| `missing` | The key id of each line of `/etc/seawall/approvers` whose key the target does not enroll, in file order. A key that `/etc/seawall/approvers-revoked` lists is never missing. A target value `none` gives every other key. When the first line of the value is `hardware-keys-only`, the `ssh-ed25519` keys are left out, because that target refuses them. |
| `revoked` | Each fingerprint of the target's value, in the target's order, that `/etc/seawall/approvers-revoked` lists. |
| `invalid` | The reason of a target value `invalid <reason>`, such as `missing`, `bad_owner` or `file_key`. |
| `error` | `approvers_file_invalid` when the files of the tool's machine did not load. The gateway then makes no read. A read reason of the table above when the read failed, or `helper_too_old` from a helper that does not know the fact. `unexpected_value` when the value is not of the form of `approver_keys`. |
| `detail` | With `approvers_file_invalid`, the error text, which names the file and the cause. With a read reason, the text of the failed read. For `host_key_mismatch`, it names the pinned and the offered fingerprints. Otherwise null. |

When `invalid` or `error` is set, `missing` and `revoked` are empty.
A target that takes hardware keys only and has no key yet also gives `none`.
So `missing` then lists the keys of the file type too.
Never enroll one there: it makes the file invalid with `file_key`.
The `state` and `reason` of the target stay those of the gate, so a target can be `clean` and still lack a key.

An approver key finding writes no other record line.
The record line of a `clean` target holds the same object in `outputs.approver_keys`, with key ids and fingerprints only.
So the record shows when the gateway found that a target lacks a key or still enrolls a revoked one.

The code has one more reason, `invalid_fact`, for a fact outside the closed list.
`scope_check` asks only for the facts `helper_checksum` and `approver_keys`, so it never gives that reason.
The connect has a timeout of 10 seconds, and each whole call one of 30 seconds, so a target takes at most 60 seconds.
When a record write fails partway, the response is `record_failed`, and the gateway checks no further target.

### The check operation

`{"op":"check"}` starts a run of the checks against every target of the scope file, one after the other in file order.
`{"op":"check","target":"<name>"}` starts a run against one target.
The checks are the `[[check]]` entries of the area files of `checks-library/`, built into the gateway.
[checks-library/README.md](../checks-library/README.md) describes each check.
"Check format" in [designs/check_library.md](designs/check_library.md) gives the format.

Each target runs the checks of its profile, in id order.
The profile is the target's `profile` key in the scope file, by default `baseline`, or the request's `profile` string for every target.
The library has the profiles `baseline` and `strict`.
`strict` has all 325 checks, and `baseline` has 217 of them.
[checks-library/README.md](../checks-library/README.md) names the other 108.

These refusals come before the run starts, in this order, each with the refusal form and a `fingerprint`:

*   `scope_file_invalid` and `not_in_scope`, as for `scope_check`.
*   `config_invalid`: the configuration file is invalid.
    The gateway reads it at each `check` and `retest` for `check_deadline_seconds` and the table `[advisories]`, and for no other key.
    Without the file or the key, a target has 900 seconds.
    Without the table, its defaults hold ("The advisories_import operation").
    `check` and `retest` do not require the keys of `fix_plan`.
*   `profile_unknown`: a profile names no profile of the library.
    The line's `outputs` hold the `profile`, and its `target` is the target whose scope-file key named it.
    A request's `profile` names no target.
*   `run_in_progress`: a run of `check` is going.
    One run of `check` goes at a time, and a re-test can go beside it.
    The response and the refusal line hold the `corr` of that run, so a client can follow it: `{"ok":false,"error":"run_in_progress","corr":"<corr>","fingerprint":"<fp>"}`.
*   `run_id_failed`: the gateway failed to read `/dev/urandom` for the run's id.

Otherwise the gateway writes the `run` line `started` and answers at once:

```json
{"ok":true,"corr":"<corr>","targets":[{"target":"<name>","profile":"<profile>"}],"fingerprint":"<fp>"}
```

`corr` is the run's id: `r` and 16 lower-case hexadecimal digits.
Every record line of the run has it.
A thread of the gateway then checks the targets one after the other.
A scope file with no target gives `"targets":[]`, and the run is complete at once.
Follow the run with `status`, as "The status operation" says.

For each target, the gateway opens one connection and sends one `inspect batch` call.
The batch holds `helper_checksum`, then `os_release`, then each read of the target's checks once.
The reads come in check-id order and then read order, with the reads of the checks they require.
The gateway takes the gate's decision from the first entry, as `scope_check` does: the pinned host key and the helper checksum.
A target on the helper of the previous release passes it.
A target that the gate stops gets its gate line only.
A batch that fails as a whole, such as an unreachable target, gives the gate line of that failure.
When the gate passes, the gateway writes one `read` line for each read of the batch after `helper_checksum`.
Then it writes the target line, if there is one, and the check lines.
The value of `os_release` is the target's distribution.
A check that another check names in `requires` runs too, before the check that requires it.

`status` with `results` gives the entries of a target, one for each `check` or `refusal` line of the target, in write order:

```json
{"target":"<name>","check":"<id or null>","state":"<state>","reason":"<reason or null>","items":[],"results":[],"fingerprint":"<fp>"}
```

An entry of a check line can also have `not_changed_by_seawall` and `not_changed_by_seawall_more`.
They name the declined findings that the line shows gone while Seawall did not change them.
A file that the scan left out gets no such entry.
A file whose folder moved to a network mount behind a link can still get one, although it is not gone.
[evidence-schema.md](evidence-schema.md), "Declined findings in check lines", gives their form.

| State | `check` | Meaning |
| --- | --- | --- |
| `refused` | null | The gate refused the target with `host_key_mismatch` or `helper_checksum_mismatch`, or, in `fix_plan` only, with `helper_too_old`. No check ran. |
| `check_failed` | null | The gate read failed, with a reason of the `scope_check` table, such as `unreachable`. No check ran. |
| `not_checked` | null | The target line, with reason `no_checks_for_distribution`: the target passed the gate, and the checks that name exact releases do not name its release. Only `boot-os-supported` can have a line beside it. |
| `finding` | The check id | The reads of the check are a finding. A finding wins over a failed read. |
| `check_failed` | The check id | The state cannot be known. The reason says why. |
| `not_checked` | The check id | A check that this check requires is not `clean`. The reason is `requirement_not_met`. |
| `not_checked` | The check id | The helper on the target does not know a fact that the check reads, or an id in the fact's argument. No read failed for another reason, and the check is not a finding. The reason is `helper_too_old`. Do "Replace an earlier helper" in [helper/install.md](../helper/install.md) first, then install the current helper on the target. |
| `not_checked` | The check id | The scan of the file systems shows no finding, and it did not see or does not show every file. The reason is `scan_incomplete`. In the object `scan` of the result, `end`, `lines`, `count` and `unknown` show the cause. |
| `clean` | The check id | Every read of the check arrived whole, and the reads are not a finding. |

A check that does not run on the release of the target writes no line.
`boot-os-supported` runs on every Debian and Ubuntu release and on RHEL, Rocky Linux and AlmaLinux 9 and 10.
The other checks run only on Debian 13 and 12 and on Ubuntu 24.04 and 22.04.
On RHEL, Rocky Linux and AlmaLinux, the checks use the major release, so `rocky 9.9` counts as `rocky 9`.
So a server on Debian 10 gets two entries, first the target line and then the finding of `boot-os-supported`.
The test range runs the helper only on those four releases, so a server on another release can also fail the gate.
[helper/install.md](../helper/install.md), "Older releases", gives the limits of the helper on Debian 11 and Ubuntu 20.04 LTS.
The state of a check line is the state of "Check format" in [designs/check_library.md](designs/check_library.md).
Its `reason` is null for `finding` and `clean`.
The reasons of `check_failed` are:

*   `no_distribution`: the read of `os_release` failed or gave a value that `os_release` cannot print.
    Every check of the target gets it.
*   `read_failed`: a read of the check failed, and no read is a finding.
*   `cannot_tell`: the helper read a file of the target and does not know what a line of it does.
    No read is a finding.
    The `detail` of the read names the file and the line, such as `/etc/profile line 12`.
    That line can be one that Debian or Ubuntu ships, and the cause is then an earlier line or another file.
    [helper/install.md](../helper/install.md), "The account and login files", lists the lines that the helper knows and these cases.
    `accounts-home-exists` and `accounts-home-owner-mode` have this reason for another cause: the home folder of a login account is behind an automount that is not mounted.
    The line of that account in the value of `accounts` has the word `not-mounted`.
*   `deadline`: a read passed its deadline, and no read is a finding.
*   `unexpected_value`: the helper printed a value that the fact cannot print.
*   `owner_lookup_failed`: the scan found files whose owner or group got no answer, and none whose owner or group does not exist.
    Repair the source of the account names on the target, such as its directory service.
*   `release_unknown`: `boot-os-supported` does not know the Debian or Ubuntu release of the target, such as one that is newer than the installed Seawall.
    Update Seawall.
*   `clock_too_early`: the clock of the tool's machine is earlier than the day on which the dates of `boot-os-supported` were read.
    Correct the clock.
    Then run the check again.

`boot-os-supported` compares the UTC day of the tool's machine with the end of the security support of the release.
For RHEL, that is the end of the maintenance support, whose updates need a subscription.
For RHEL, Rocky Linux and AlmaLinux, it looks only at the major release.
So a minor release that gets no more updates is still `clean`.
A wrong clock that shows a later day gives a wrong state, and Seawall cannot detect it.
The `time` of the record line comes from the same clock.
For Debian, the free support includes LTS, which covers fewer architectures and packages.
So a single package can lack updates on a release that is `clean`.

The `items` of a finding hold one entry for each account, port, package or matching line of the finding: `{"key":"<key>","fields":["<field>"]}`.
The `key` is the argument of the read, such as `guest`, `8080`, `libde265-0` or `maxauthtries`.
For a read that takes no argument, it is the name of the fact, such as `ssh_password_login`.
The fields are the value that made the finding.
For `boot-os-supported`, the key is `os_release`.
The fields are the release, the date on which its support ended, and each extended support programme with its end, or `no extended support`.
A check that looks for lines in a value has other items.
With `any_line`, the key is the first field of the matching line, such as a keyword of `sshd_match_keywords`, a service of `active_units`, the firewall manager of `firewall_input` or a table of `seawall_tables`.
For `unit`, the key is the unit, the argument of the read.
For `config_value`, it is the file id and the key in the file, such as `journald Compress` or `rsyslog $FileCreateMode`.
For `file_meta`, it is the path id, also the argument of the read, such as `passwd`.
For `glob_meta` and `sshd_host_keys`, it is the path of the file.
For `sudo_defaults`, it is the setting, such as `!use_pty`.
For `package_versions`, it is the name and the architecture of the package, such as `libc6:amd64`.
For `sudo_rules`, `apt_sources` and `apt_sources_unsigned`, it is the whole line.
For `listening_ports`, the key is the protocol and the port, such as `tcp/8081`.
Two services on one port give two items with the same key.
The `fields` are all fields of the line.
For `scan`, the key is the path of the file, also with `not_empty`.
Its `fields` are the other fields of the line, without the path.
For `pam_stack`, one item has the service as its key and each matching rule as a field.
With `no_line`, no line matched, so the key is that of the read.
For a `faillock` or `pwquality` setting that comes from the line of its PAM module, the field is the argument, such as `deny=100`.
With `has_line`, the key is the whole line, and `fields` is `[]`.
With `duplicate_field`, the key is the value that several lines share, such as the user id `1000`.
The `fields` are the first field of each of these lines, such as the names of the accounts.
Any other state has `"items":[]`.

The `results` of a check line hold one entry for each read of the check, in read order:

```json
{"fact":"<fact>","argument":"<argument or null>","value":"<value or null>"}
```

A value over 16 KiB has `value_head`, its first 16 KiB, with `bytes` and `sha256` in place of `value`.
The `items` still come from the whole value.

The entry of a `scan` also has the object `scan`, unless the read failed:

```json
{"class":"setuid","end":"complete","lines":2000,"count":2140,"unknown":3,"left_out":["/mnt/share"]}
```

It says whether the scan saw and shows every file.
When it does not, a finding can lack files.
[evidence-schema.md](evidence-schema.md), "The scan in a check line", explains each field.

The `argument` of this entry holds the paths of `scan_exclude` of the target, separated by spaces, or null without the setting.
`left_out` of `scan` holds the mounts that the scan did not look into, such as network file systems and images.
The scan says nothing about the files in all these paths, also when the check is `clean`.
It does not look into kernel file systems either.
It names one only outside its usual places, which are `/proc`, `/sys`, `/dev` and a few folders below `/run`.
A folder that the scan reads, such as `/dev/shm`, is not one of them.
In a container of LXC, LXD, Incus or `systemd-nspawn`, other folders are usual places too, such as `/dev/pts`.
[install.md](install.md), "5. Write the scope file", describes the setting.

A failed read adds two fields.
`read_reason` is the reason of the read, such as `cannot_read`, `cannot_tell`, `deadline`, `unreachable`, `auth_refused`, `host_key_mismatch` or `helper_too_old`.
`detail` is the first line of the helper's stderr or the error text, at most 4 KiB of it.

Each check line holds `os_release`, the value read, or null when the read failed.
After a failed read, the line also holds `os_release_reason`, the reason of the read, and `os_release_detail`, its text.

`fix_plan` reads each fact with its own call, `os_release` first.
It skips the reads of a check that does not run on the distribution.
After a read ends as `unreachable`, `auth_refused` or `host_key_mismatch`, it does not connect to that target again in this request.
Each remaining read of the target fails with that reason as its `read_reason`.
Its `detail` is "not tried after an unreachable read", "not tried after a refused sign-in" or "not tried after a host key mismatch".
When the read of `os_release` gives no distribution, it makes no further call to the target.
Every check is then `check_failed` with `no_distribution`.
Each read of the checks has the reason of the `os_release` read, or `helper_failed` for a value that `os_release` cannot print.
Its `detail` is "not tried without a distribution", unless that read ended as `unreachable`, `auth_refused` or `host_key_mismatch`.
After `os_release`, a check with a read not tried is `check_failed` with `read_failed`, unless another of its reads is a finding.

In a run, each target has `check_deadline_seconds` of the configuration file, 900 by default, from its connection to its last read.
A read that misses the deadline gets `deadline`.
The batch also has a timeout of 120 seconds, or 420 with a `scan`.
A read that misses it gets `unreachable`.
The `scan` is the last read of the batch.
When 120 seconds have passed, the helper leaves out the other reads that are left and starts the `scan`.
A read that it left out gets `deadline`.
So slow reads do not take the time of the scan.
A slow scan does not cost the other checks their results.
These times do not depend on the number of checks.
`fix_plan` runs one check and the checks that it requires.
They have at most 12 reads in total.
With the gate and `os_release`, `fix_plan` takes at most 14 calls and 660 seconds.

Each record line of a run has component `gateway`, action `check` or `retest`, and the run's `corr`.
A `run` line has kind `run`, no target, and `outputs` `{"phase":"<phase>","targets":["<name>"],"profiles":{"<name>":"<profile>"}}`.
The `started` line also has `"hosts":{"<name>":{"host":"<host>","port":<port>,"host_key":"SHA256:<base64>"}}`, with the values of the scope file and the fingerprint of the pinned host key.
The phase is `started` when the run starts, then `complete` after the last target, or `stopped` after a `stop`.
The `complete` or `stopped` line also has `"advisories":{"<release>":"<sha256>"}`, the security data that the run used.
It is `{}` when the run had no data or no target.
Before its first target, a run imports the security data, as "The advisories_import operation" says.
The lines of that import have the run's `corr` and action `import`, and `status` and `report` do not count them.
A `read` line has kind `read`, the target, and `outputs` `{"fact":"<fact>","argument":"<argument or null>","status":"complete","value":"<value>"}`.
A value over 16 KiB keeps its first 16 KiB in `value_head`, with its length in `bytes` and its SHA-256 in `sha256`.
A failed read has the read's reason as `status`, `value` null and `detail`.
A check line has kind `check`, the target, the state, and `outputs` `{"check":"<id>","class":"<class>","reason":"<reason or null>","items":[],"results":[],"os_release":"<value or null>","profile":"<profile>","reads":[<seq>]}`.
`reads` holds the `seq` of the `read` lines of `os_release` and of the check's reads.
`profile` is the target's profile, or `requirement` for a check outside it that a check of the profile requires.
A `finding` with the profile `requirement` counts as accepted for `exit`, and so does a check that is `not_checked` because of it.
The check lines of `retest` and `fix_plan` have no `profile` and no `reads`.
A `not_checked` line with the reason `requirement_not_met` adds `requirement`, the id of the required check.
Checks of the library can have no rule for the release of the target.
Each check line and the target line then add `checks_without_rule`, the number of these checks.
The target line has kind `check`, state `not_checked`, and `outputs` `{"check":null,"checks":0,"reason":"no_checks_for_distribution","os_release":"<value>"}`.
It comes before the check lines of the target.
Its response entry has `"items":[]` and `"results":[]`.
The target line of `check` also has `profile`.
A gate line has the `outputs` of `scope_check` without `approver_keys`.
When a record write of a run fails partway, the run checks no further target and writes no end line.
`status` then gives the run as `interrupted`.
In `fix_plan`, the response is then `record_failed`, and the gateway runs no further read or check.

### The status operation

`{"op":"status","corr":"<corr>"}` gives the state of the run of `check` or `retest` with that `corr`.
Add `"results":true,"target":"<name>"` for the entries of one target, in pages.
The gateway writes no line.
It reads a run that goes in this gateway from memory.
It reads an ended run, and the results of a target, from the record.
`status` without `corr` is still `not_available`.

```json
{"ok":true,"corr":"<corr>","state":"<state>","exit":<0 or 1>,"targets":[{"target":"<name>","profile":"<profile>","progress":"<progress>","counts":{"clean":<n>,"finding":<n>,"check_failed":<n>,"not_checked":<n>,"refused":<n>},"gate":<null or {"state":"<state>","reason":"<reason>"}>,"no_checks":<null or {"state":"<state>","reason":"<reason>"}>}],"fingerprint":"<fp>"}
```

| Field | Meaning |
| --- | --- |
| `state` | `running` while the run goes in this gateway, `complete` or `stopped` from its end line, and `interrupted` for a run with no end line that no longer goes, such as after a restart of the gateway or a failed record write |
| `exit` | 0 when every check line of the run so far counts as accepted, by "Exit codes" in [designs/check_library.md](designs/check_library.md). A gate line or a target line is not accepted. In a re-test, only a `clean` line is accepted. A `stopped` or `interrupted` run gives 1. |
| `profile` | The profile of the target in the run, or null in a re-test |
| `progress` | `checking` for the target of a running run, `done` for a target with all its lines, `partial` for a target of an interrupted run with some check lines or the target line missing, `waiting` for a later target of a running run, and `not_run` for a target with no line in a run that has ended. The gateway writes the lines of a target after it has read all its facts. So a target that was cut off during the reads is `not_run`. |
| `counts` | The target's entries by state. A gate entry counts as `refused` or `check_failed`. |
| `gate` | The state and reason of the target's gate line, or null |
| `no_checks` | The state and reason of the target line, `not_checked` with `no_checks_for_distribution`, or null. A gateway of an earlier version does not send the field. |
| `checks_without_rule` | The number of checks of the library that have no rule for the release of the target. The field is missing when no line of the target has it: the number is 0, the release is not known, or an earlier gateway wrote the lines. |
| `clean_with_left_out` | The number of the target's clean checks whose scan left out folders. The field is missing when it is 0. The results name the folders. |
| `fingerprint` | The last fingerprint of the record. For a run that goes, it is the fingerprint of the run's last line. |

With `results`, the answer also has `target`, `lines`, `from` and `next`.
`lines` holds a page of the entries of that target, in the form of "The check operation".
`run` and `read` lines have no entry.
The first entry of a target has the index 0.
To read all entries:

1.  Send the request with no `from`, or with `"from":0`.
    The answer repeats `from`.
2.  While `next` is a number, send the request again with `"from":<next>`.
    When `next` is null, the target has no further line now.

A page holds whole entries, at most 4 MiB of them.
An entry that is larger is a page of its own.
The same `from` gives the same entries again.
While a run goes, a later request can give more entries.
[designs/check_library.md](designs/check_library.md), "Changes to the gateway's check flow", says in "Results in pages" why a new check raises no limit.
A `from` that is not a whole number of 0 or more, or a `from` without `results`, is `malformed_request`.

These answers write no line:

*   `{"ok":false,"error":"unknown_run"}`: the `corr` names no run.
*   `{"ok":false,"error":"not_in_run"}`: the `target` is not in the run.
*   `{"ok":false,"error":"no_such_line"}`: `from` is above 0, and the target has no line with that index.
*   `{"ok":false,"error":"record_unreadable","detail":"<text>"}`: the record cannot be read, or another record is in its place.

### The report operation

`{"op":"report"}` gives the current state of every target of the scope file, in file order.
`{"op":"report","target":"<name>"}` gives that of one target.
The gateway reads the scope file and the record.
It connects to no target and writes no line.

The current state of a target is its lines in the latest complete run of `check` that lists it with the profile that the scope file gives it.
A run with another profile does not count, in either direction, and neither does a run whose `started` line has no profile for the target.
A run that is `running`, `stopped` or `interrupted` does not count.
The lines of `retest` and `fix_plan` do not count either.
So a finding that was fixed after that run still shows until the next `check`.
A weakness that `retest` found again after that run does not show until then, and `exit` can be 0.
`seawall status` without `--run` shows it, because it reads the record itself and also counts the lines of `retest`.

The gateway compares the `host`, `port` and `host_key` of the target in the scope file with `hosts` in the `started` line of that run.
When one differs, or the line has no `hosts`, no complete run counts for the target, because the same name can then be another server.

```json
{"ok":true,"targets":[{"target":"<name>","profile":"<profile>","corr":"<corr>","time":"<time>","no_checks":null,"by_area":{"<area>":{"clean":<n>,"finding":<n>,"check_failed":<n>,"not_checked":<n>}},"by_exposure":{"<exposure>":{"clean":<n>,"finding":<n>,"check_failed":<n>,"not_checked":<n>}},"findings":[{"check":"<id>","rank":<1 to 5>,"items":<n>}]}],"exit":<0 or 1>,"fingerprint":"<fp>"}
```

| Field | Meaning |
| --- | --- |
| `profile`, `corr` | The target's profile, and the run's id. Null when no complete run counts for the target. |
| `time` | The time of the run's `complete` line. Null when no complete run counts for the target. |
| `no_checks` | Null for a target that the checks cover. Otherwise `{"state":"<state>","reason":"<reason>"}`: `refused` or `check_failed` with the reason of the gate line, `not_checked` with `no_checks_for_distribution`, or `not_checked` with `no_complete_run`. With `no_checks_for_distribution`, the counts and `findings` can still hold `boot-os-supported`. |
| `checks_without_rule` | As in the answer to `status`, for the lines of the run |
| `left_out` | One entry for each clean check of the profile whose scan left out folders: `{"check":"<id>","folders":["/srv/data"],"more":<n>}`. `folders` has at most three paths, and `more` is the number of the others. The field is missing when there is no such check. |
| `by_area`, `by_exposure` | The check lines by state, for each area and each exposure that has a line. A line with the profile `requirement` is not in them. |
| `findings` | The checks of the profile whose state is `finding`, by rank and then check id. `items` is the number of items of the finding. |
| `exit` | 0 when every check line of the listed targets counts as accepted, by "Exit codes" in [designs/check_library.md](designs/check_library.md). A target with `no_checks` gives 1. |
| `fingerprint` | The last fingerprint of the record |

The rank comes from the exposure of the check: 1 for `initial-access`, 2 for `privilege-escalation`, 3 for `detection` and 4 for `hardening`.
The record can hold a check that the built-in library no longer has.
Its area and exposure are `unknown`, and its rank is 5.

A scope file that does not load is refused as `scope_file_invalid`, and a `target` that it lacks as `not_in_scope`.
Each refusal writes one line.
A record that cannot be read gives `{"ok":false,"error":"record_unreadable","detail":"<text>"}` and writes no line.
So does another record in its place.

### The fix_plan operation

`{"op":"fix_plan","target":"<name>","check":"<check id>","argument":"<argument>"}` plans the fix of one finding on one target.
`argument` is the `key` of the finding item, such as an account name, a port, a keyword of `sshd_match_keywords`, a service of `active_units`, a path id of `file_meta`, a path of `glob_meta` or `sshd_host_keys`, a setting of `sudo_defaults` or a socket such as `tcp/8081`.
When the key is the name of the fact, as for `ssh-password-login`, leave `argument` out or give `null`.
An operator and an approver can run it.

The gateway reads the configuration file of `--config` (`/etc/seawall/config.toml` by default) and the scope file at each `fix_plan`.
It refuses the request before any connection, with the refusal form, for these reasons, in this order:

| Reason | When |
| --- | --- |
| `stopped` | The gateway is stopped. See "The stop operation". |
| `config_invalid` | The configuration file is missing, over 64 KiB, or invalid. `guard_delay_seconds` (30 to 3600) and `plan_expiry_seconds` (1 to 604800) are required. `check_deadline_seconds`, when present, is 60 to 3600. The line's `outputs` hold the error in `detail`. |
| `scope_file_invalid` | The scope file is missing, unreadable or invalid. |
| `not_in_scope` | The scope file has no target of that name. |
| `unknown_check` | No built-in check has that id. |
| `argument_not_in_file` | No item of the check can have that key, or the check needs an argument and the request has none. For `package-below-fixed`, the argument is the package that its read takes. For `ssh-match-overrides`, it is a keyword of the SSH server, such as `permitrootlogin`. For `ssh-config-perms`, it is the path id `sshd_config`. For `ssh-dropin-perms`, `ssh-host-private-keys` and `ssh-host-public-keys`, it is the full path of one file, as the finding gives it. When `ssh-host-private-keys` finds no key file at the standard paths, it is `ssh_host_private_keys`. When none of the key files that the SSH server names exists, leave the argument out. When a line turns `use_pty` off for a narrower scope, such as one user, the argument of `sudo-use-pty` is `!use_pty`. In the same case, that of `sudo-logfile` is `!logfile`. When the setting is missing or turned off for everyone, leave the argument out. For `ssh-client-ciphers-fips`, it is `ssh_client Ciphers`. For `ssh-client-macs-fips`, it is `ssh_client MACs`. Put quotation marks around these two on the command line, because each is one argument. The argument of every other check of `config_value` also has two words, such as `journald Compress`. |
| `target_busy` | Only for a check whose fix the helper performs. The target has another plan that is pending and not expired, that runs, or that ended `reverse_failed` or `unknown`. Another `fix_plan` of the target can also run now. One plan per target at a time. |
| `plan_id_failed` | Only for a check whose fix the helper performs. The gateway cannot read `/dev/urandom` for the plan id or the nonce of the plan block. |

Then the gateway runs the gate and the one check on the target, as `check` runs them, and writes the same lines with action `fix_plan`.
When the helper performs the fix of the check and the finding has an item for the argument, the gateway keeps a pending plan and answers:

```json
{"ok":true,"plan":{"plan_id":"<id>","check":"<check id>","argument":"<argument or null>","step":"<step type>","params":[],"reachability_affecting":true,"guard_delay":300,"health":[{"health":"ssh_reconnect","argument":null}],"expires":"<RFC 3339 UTC>","block":"<plan block>","block_sha256":"<hex>"},"found_at":"<UTC time>","declined_before":null,"lines":[],"fingerprint":"<fp>"}
```

*   `lines` has the form of the `check` response.
*   The plan id is `p` and 16 lower-case hex digits.
*   `params` holds the words of the step: none, the account name, or the port and the allowed addresses.
*   `guard_delay` is the configured guard delay for a step that can cut the tool's access, and null for `account_lock`.
*   `health` lists the health checks of the step type, in order.
    `tcp_connect` has the port as its argument, and `fact_value` the fact and its words, such as `unit cron.service`.
    `ports_unchanged` also has `expected_closed`, the ports that the step closes, and `units_unchanged` has `expected_stopped`, the services that it stops.
    `fact_value` has `expected`, the list of the values that pass.
    In such a value, the word `*` stands for any word.
    `expected` is null when the value from before the step counts.
    Then a unit that is `active` now with the same unit file state passes too.
*   The plan expires at `expires`, which is `plan_expiry_seconds` after the plan was made.
*   `block` is the plan block that an approver signs: eleven lines that each end in a line feed.
    The first line is `seawall-plan 2`.
    Then come `target`, `host-key` (the SHA-256 fingerprint of the target's pinned host key), `plan`, `finding` (the check, and the account or the port when there is one), `step`, `args` (the words, or `-`), `guard` (the guard delay, or `-`) and `recipe` (the checksum of the recipe of the step).
    Last come `not-after` (the expiry) and `nonce` (32 hex digits from `/dev/urandom`).
    "Approver-signed plans" in [designs/check_library.md](designs/check_library.md) gives the form.
    `block_sha256` is the SHA-256 of the block in 64 lower-case hex digits.
*   `found_at` is the time at which the gateway made the plan, right after its check found the weakness, as `YYYY-MM-DDTHH:MM:SSZ`.
    The record line does not hold it.
*   `declined_before` is null, or says that an approver declined an earlier plan for this finding, in the form of "The plan_show operation".
*   The check line holds the plan under `plan` in its `outputs`, and its `corr` is the plan id.

A human-only check, such as `package-below-fixed`, has no fix, so its finding never becomes a plan.
The gateway reserves no target for it and makes no plan id, and its check line has `corr` null.
When the finding has an item for the argument, the gateway writes a `refusal` line with `not_reversible`.
The line holds the advice in `detail`.
The gateway answers:

```json
{"ok":false,"error":"not_reversible","detail":"<advice>","lines":[],"fingerprint":"<fp of the refusal line>"}
```

*   `lines` has the form of the `check` response.
*   The advice is `<item key> <item fields>: <advice of the check>`.
    For `package-below-fixed`, that is the package and its installed version, then the advice of the area file.
    That advice names the fixed version of each distribution.
*   Two services on one port have the same key.
    The advice then starts with both items, with `; ` between them.
    It names at most 20 items, then `and <n> more`.
*   The check line with state `finding` of a human-only check opens a pair for `retest`, as a `check` line does.

A reversible check whose step type the helper does not perform yet takes the same path.
Today these are the 25 checks with the step type `sshd_set`, the 25 with `service_disable` and the two with `firewall_default_drop`: `firewall-default-drop` and `firewall-loopback-only-local`.
The checks of the login stack with the step type `config_set` are among them too.
The accounts area has eight more.
Six have `config_set`, `accounts-empty-password` has `account_lock_empty`, and `accounts-system-no-shell` has `account_nologin`.
The files area and the `ssh` area add each check with `file_restrict` or `glob_restrict`.
The logging area adds each check with `config_set`, `service_disable` or `service_enable`.
The time area adds `time-daemon-active` with `service_enable` and `time-one-daemon` with `service_disable`.
The cron area adds each check with `file_restrict`, `glob_restrict` or `service_enable`.
The sudo area has five.
They have the step types `sudo_default_set`, `file_restrict` and `glob_restrict`.
The area of kernel settings adds each check with `sysctl_set`, which is every one but `sysctl-kexec-off`.
The area of kernel modules adds all 15 checks, with `kmod_disable`.
The boot area adds four: `boot-core-dumps-limited`, `boot-coredump-storage-off` and `boot-max-logins` with `config_set`, and `boot-grub-cfg-perms` with `file_restrict`.
The audit area adds 25: 17 with `audit_rules_add`, and eight with `config_set`, `file_restrict`, `glob_restrict` or `service_enable`.
The `refusal` line and the answer have the reason `fix_not_yet_available` in place of `not_reversible`.
The gateway reserves no target and makes no plan id.
`retest` runs the check of such an open finding again, as for a human-only check.

For a check that can get a plan, the gateway can also refuse a finding after the check ran.
It writes the check line with `corr` null, then a `refusal` line, and the target stays free.
The response has the form above, with one of these reasons:

*   `argument_not_in_file`: the step refuses the argument.
    The response has no `detail`.
*   `plan_id_failed`: the gateway cannot make the plan block.
    The response has no `detail`, and the `refusal` line holds the error.

In three more cases no plan exists and the target stays free: the gate stops the target, the check does not run on the target's distribution, or the finding has no item for the argument.
The response is `{"ok":false,"error":"not_a_finding","lines":[...],"fingerprint":"<fp>"}`, with the lines written.
When the check ran, `lines` has the form of the `check` response.
For a check of another distribution, `lines` holds the target line.
When the gate stops the target, `lines` holds one response line of the gate, with state `refused` and the reason of the refusal.
For a check that reads the `scan`, `not_a_finding` does not prove that the file is repaired.
The path can be in `scan_exclude` of the target or below a mount that the scan did not look into, or the scan did not see or show every file.
The `argument` and the object `scan` of the result in `lines` tell these cases apart.

The gate of `fix_plan` is stricter than the gate of `check`.
A target on the helper of the previous release gets no plan, because the executor applies a plan only with the current helper.
The gateway writes a `refusal` line with `outputs` `{"reason":"helper_too_old","expected":{...},"helper_arch":"<x86_64 or aarch64>","helper_version":"previous","installed":"<hex>"}`, with `expected` as for `scope_check`.
Its response line has state `refused` and reason `helper_too_old`, and the response is `not_a_finding`.
A helper that matches no line gives the `refusal` line of `helper_checksum_mismatch`, with `helper_arch` and `helper_version` `none`, as for `scope_check`.

A `stop` can arrive while the gate and the check run.
Then the gateway keeps no plan, even for a finding.
It writes a `refusal` line with `stopped`, `corr` the plan id, and answers with the refusal form.

The gateway keeps plans in memory.
A restart loses every plan, except the plans that the recovery at start keeps in plan state `unknown` or `reverse_failed`.
See "Recovery at start".

### The plan_show operation

`{"op":"plan_show","plan_id":"<id>"}` gives the plan block of a plan that the gateway holds, and values for its fix card.
An operator and an approver can run it.
`seawall fix approve` and `seawall fix export` send it before they sign, and `seawall fix manual` sends it to print the commands.
The answer is:

```json
{"ok":true,"plan_id":"<id>","target":"<name>","block":"<block>","block_sha256":"<hex>","card":{"check":"<check id>","step":"<step type>","words":["..."],"health":["ssh_reconnect","tcp_connect <port>"],"worst_effect":"<text>"},"not_after":"<RFC 3339 UTC>","found_at":"<UTC time>","declined_before":<null or {"plan_id":"<id>","at":"<UTC time>","by":"<user or null>","reason":"<text or null>"}>,"state":"<plan state>"}
```

`block` and `block_sha256` are those of the `fix_plan` answer.
`card.health` lists the health checks in the plan's order, `tcp_connect` with its port and `fact_value` with its fact and words.
`card.worst_effect` is the worst effect of the step with its words.
When the step names a setting, it is the worst effect of that exact setting.
`seawall fix approve` does not show this value.
It shows its own text, which the recipe checksum in the signed block covers.
`not_after` is the plan's expiry, the `not-after` time of the block.
`found_at` is that of the `fix_plan` answer, and the block does not hold it.
It is null for a plan that the recovery at start kept.
`declined_before` is the last decline of another plan for the same target, check and argument, on a machine with the same host key.
`at` is the time of its record line, `by` the approver and `reason` the text that they gave.
No signature covers these values.
The field is null when there is no such decline.
The gateway reads the declines from its record at each start.
`state` is the plan state at the time of the answer.
It is `pending`, `running`, `declining`, `declined` or one of the five end states that "The fix_approve operation" lists.
`declining` lasts only while the gateway writes the line of the decline.
A plan that waits for an approval is `pending`, also after `not_after`.
The recovery at start keeps a plan as `unknown` or `reverse_failed`, with the block of its `intent` line.
If that line has no block, the answer is `{"ok":false,"error":"unknown_plan"}`.
A plan id that the gateway does not hold gets the same answer.

The answer changes nothing and reads no target, so the gateway writes no record line for it, and the answer has no `fingerprint`.
A `plan_show` without a `plan_id` string is `malformed_request`.
The gateway writes a refusal before the operation runs, such as `malformed_request`, to the record as for any request.

### The fix_approve operation

`{"op":"fix_approve","plan_id":"<id>","signature":"<armored SSHSIG>"}` approves a pending plan and applies it.
`signature` is the approver's `SSHSIG` signature over the plan's block, namespace `seawall-plan` and hash `sha512`, from `-----BEGIN SSH SIGNATURE-----` to `-----END SSH SIGNATURE-----`.
Only an approver can run it.
An agent never runs it.

The refusals have the refusal form.
Each refusal line has `corr` the plan id, and the plan's target when the gateway knows the plan:

| Reason | When |
| --- | --- |
| `stopped` | The gateway is stopped. See "The stop operation". |
| `signature_missing` | The request has no `signature` string, or an empty one. |
| `unknown_plan` | No plan has that id. |
| `plan_not_pending` | The plan is not pending: it was approved before, it runs, or it has ended. A plan that the recovery at start kept gets this reason too, with or without a block. |
| `plan_expired` | The plan expired. The gateway removes it, and the target is free. |
| `approvers_file_invalid` | `--approvers` or `--approvers-revoked` is missing, a link, not a regular file, over 64 KiB, or has a line of another form. The line's `outputs` hold the error in `detail`. |
| `key_unknown` | The signature's key is not in the approvers file. |
| `signature_invalid` | The signature is not one armored `SSHSIG`, or its namespace, its hash or its Ed25519 signature over the block is wrong. |
| `key_revoked` | The key's fingerprint is in the revoked file. |
| `key_not_yours` | The approvers file gives the key to another user than the caller. |
| `scope_file_invalid` | The scope file is missing, unreadable or invalid. |
| `not_in_scope` | The scope file no longer has the plan's target. |
| `read_key_invalid` | The read key is missing, unreadable or invalid. The line's `outputs` hold the error in `detail`. |
| `read_failed` | The gateway failed to read the target before the step, for a health check that compares the target before and after it. The line's `outputs` hold the fact, the reason and the cause in `detail`. |
| `executor_busy` | 8 plans run now, the most that the executor serves at once. Try again when one ends. |

The gateway reads both approvers files at each `fix_approve`, so a revocation takes effect at the next request.
It checks the revoked file after the signature, so a forged signature never shows whether a key is revoked.
A refusal leaves the plan pending.

The gateway reads the target before the step only for a plan with `ports_unchanged`, `units_unchanged` or `fact_value`.
It does so after it checked every reason of the table down to `read_key_invalid`.
When 8 plans run, it refuses with `executor_busy` before the read.
The read takes at most 110 seconds.
After `read_failed`, nothing has changed on the target: find the cause in `detail`, then approve the plan again before it expires.

The gateway checks `executor_busy` for every plan when it moves the plan to running, after the other reasons.
That move checks again that the plan is pending and not expired, then `stopped`, then `executor_busy`.
So a `stop` that arrives during the other checks or the read refuses the approval too.
After the checks, the gateway writes these lines, each with `corr` the plan id, in this order:

1.  An `approval` line, action `fix_approve`, with the plan in `outputs`, and `key_id`, `key_fingerprint` and `signature` of the signer.
    The plan holds `block` and `block_sha256`.
    When the gateway read the target before the step, the plan also holds `before`, as "The state before and after the step" describes.
2.  An `intent` line, action `apply`, with the plan in `outputs`.
    When the approval or the intent write fails, nothing goes to the executor, the plan is pending again, and the response is `{"ok":false,"error":"record_failed"}`.
3.  The gateway sends `apply` to the executor with the plan's step, words and guard delay, the block and the signature.
    The executor writes the block and the signature to the helper's standard input, and the helper checks them again before any change.
    A refusal of the helper, such as `plan_expired`, gives `helper_refused`.
    When the apply fails, the gateway first settles the plan, as "A failed apply" below says.
    Then it writes one `outcome` line, action `apply`, and stops.
4.  After an applied step, the gateway runs the health checks of the plan in order, and stops at the first that fails.
    `ssh_reconnect` has a limit of 20 seconds and `tcp_connect` one of 10 seconds.
    `ports_unchanged`, `units_unchanged` and `fact_value` take at most 120 seconds together, a wait of 10 seconds included.
    A step can make sshd reload, and sshd then takes no connection for a moment.
    So `ssh_reconnect` connects again, inside its limit, when the target refuses, resets or closes the connection before it shows its host key.
    Its `detail` gives the number of attempts to connect when there was more than one.
    When the limit ends, it fails with `timeout`.
    Any other failure ends the check at once.
    The executor connects again by the same rule, for up to 30 seconds, before it sends `confirm` or `reverse`.
    It connects only once for `apply`.
    It sends each of the three at most once.
5.  When every health check passes, the gateway sends `confirm` for a plan with a guard delay.
    Then it writes an `outcome` line, action `apply`, with state `applied`.
    When the confirm fails, the state is `unknown`, because the timer on the target can still reverse the step.
6.  When a health check fails, the gateway writes an `outcome` line, action `apply`, with state `failed`.
    Then it writes an `intent` line, action `reverse`, and sends `reverse` to the executor.
    Last, it writes an `outcome` line, action `reverse`.
    The reverse runs even when its intent write fails.

The guard timer on the target starts with the apply.
With the default guard delay of 300 seconds, the health checks take at most 140 of them before the confirm.
The health checks and the confirm can take longer than a short guard delay.
Then the target reverses the step by itself, the confirm fails, and the plan ends `unknown`.

After a failed health check, no `confirm` goes out, so the guard timer of a plan with a guard delay is still armed.
When the reverse changes nothing, its outcome state is `unknown`, because the timer can still reverse the step.
The plan then ends `unknown`.

#### The state before and after the step

`ports_unchanged`, `units_unchanged` and `fact_value` compare the target after the step with its state from before the step.
From the approval on, the plan holds that state as `before`.
In the `outcome` line and the response, the `health` entry of each of these checks holds the state after the step as `after`.
`before` and `after` have this form:

*   `reads`: one entry for each fact that was read, in the form of the `outputs` of a `read` line: `fact`, `argument`, `status` and `value`.
    A value over 16 KiB has `value_head`, `bytes` and `sha256` in place of `value`.
*   `accepted_ports`: the TCP ports that accepted a connection from the tool's machine, or null for a check that connects to no port.
*   `unconnected_ports`: the number of ports that got no connection because the target has more than 64, or null.

Each result in `health` has `item`.
It is null for a pass, and for `ssh_reconnect` and `tcp_connect`.
The three checks fail in these ways:

| Health check | Reason | Item |
| --- | --- | --- |
| `ports_unchanged` | `port_lost` | The first port that no longer listens or accepts a connection, such as `tcp/5432` |
| `units_unchanged` | `unit_lost` | The first service that failed, restarted by itself, is still starting or is gone |
| `fact_value` | `value_differs` | The value that was read |
| Each of them | `timeout`, or the reason of a failed read, such as `unreachable` | The name of the fact that was not read |

For `port_lost` and `unit_lost`, `detail` holds two lines of the fact: one from before the step and one from after it.
The second is `none` when the port or service is gone.

A service that a person restarts by hand during the fix does not fail `units_unchanged`.
A one-time job that ends does not fail it when its unit has `Type=oneshot`.
When a job of another type ends, such as `simple`, the check fails and the gateway reverses the fix.
Then make a new plan when no such job runs.
A service whose start did not end before the read after the step fails it too, also when that start is only slow.

The undo service of another plan does not fail `units_unchanged`, whether it ended, failed or restarted.
systemd unloads an undo service when it ends, also when it failed.
So the check `service-failed-units` does not show a failed undo.
The journal of that service on the target says why the undo failed.

`ports_unchanged` also fails when a port closes that a service opened for a short time:

*   A TCP port for one transfer, such as a passive FTP data port.
*   A UDP port of a client outside 32768 to 60999, on a target that changed `net.ipv4.ip_local_port_range`.

The gateway then reverses the fix, and `item` names the port.
Make a new plan when no such transfer or client runs.

`ports_unchanged` does not connect to the port of the scope file or to the TCP ports of `ssh.service` and `ssh.socket`.
When no TCP port has one of these two units, it also leaves out the ports with the unit `-` or `init.scope`.
`ssh_reconnect` tests the login there, and a firewall can limit the connections.
The check still sees when such a port no longer listens.
"Health types" in [designs/check_library.md](designs/check_library.md) lists the other ports and services that the checks leave out.

#### A failed apply

A copy of a failed `apply` can still reach the target later.
The target accepts it until the plan's block is used up or expired.
So the gateway settles the plan before it writes the outcome.
It takes the steps of "Recovery at start": the gate, the executor's `cancel`, the fact `nonce` and the fact `pending`.
It does so in two cases:

*   The executor answered that the target is not changed.
*   The gateway connected to the executor, and got no answer of the right form.

The plan ends `failed` when the target shows that the block can never run again and `pending` does not list the plan.
In every other case it ends `unknown`.
The answer to the `cancel` alone settles nothing.
The settlement takes at most 270 seconds: 30 for the gate and for each of the two reads, and 180 for the `cancel`.
Until the settlement ends, the plan counts as running and its target is busy.
The gateway sends each request once.

The scope file can change while the `apply` runs.
When it now gives the target another host, port or host key, the gateway reads nothing from the target and sends no `cancel`.
The plan ends `unknown` with the reason `target_changed`.

When the gateway has no connection to the executor, the plan ends `failed` with no `cancel` and no read.
The executor never got the block then.

#### The outcome of a plan

An `outcome` line's `outputs` hold `plan_id`, the executor responses under `apply`, `confirm` or `reverse`, and the results of the health checks under `health`.
The apply outcome of a `plan_in_use` response also holds `reason` `plan_in_use`.
After a settlement, the apply outcome also holds `nonce`, `cancel`, `pending` and `reason`, with the meaning that "Recovery at start" gives them.
The gateway maps each executor response to an outcome state:

| Executor response | Outcome state | The target |
| --- | --- | --- |
| `ok` | `applied` for an apply, `reversed` for a reverse | Changed as asked |
| No connection to the executor socket | `failed` | As before the request |
| A refusal before the mode such as `busy`, `mode_failed` or `helper_refused` | `failed` for a reverse. For an apply, `failed` or `unknown`, as the settlement finds | As before the request, but a copy of the `apply` can still run when the state is `unknown` |
| A lost connection, a timeout after the request, or a response of another form | `unknown` for a reverse. For an apply, `failed` or `unknown`, as the settlement finds | As before the request for `failed`, else not known |
| `mode_failed_changed`, `plan_in_use`, `no_result` or any other reason | `unknown` | Not known |

`plan_in_use` means that the helper's `apply` exited 3: another run of the helper held the plan id or its nonce.
That run can apply the step, for example a copy of the same signed block that a compromised executor sent.
The plan ends `unknown`, never `failed`, so the target stays busy.
When the copy's step failed and was restored, `fix_reverse` changes nothing and leaves the plan `unknown`.
A `fix_settle` or a later start of the gateway settles it ("Recovery at start").
A copy that ended before the apply and left no saved state gives `plan_replayed` instead.
The block is used then, so the settlement gives `failed`, and the target is as before.

When the gateway cannot reach the executor, the response under `apply`, `confirm` or `reverse` is `{"ok":false,"error":"executor_unreachable","detail":"<text>"}`.
When no response of the right form comes back, it is `{"ok":false,"error":"executor_no_response","detail":"<text>"}`.
One limit of 180 seconds covers the whole call, from the connect to the last byte of the response.
For `apply`, the gateway tries the connection once.
For `confirm` and `reverse`, it tries again every 250 milliseconds while the executor's queue of waiting connections is full, until the limit.
Any other failed connection ends the call at once.
A call that got no connection sent nothing, and its response is `executor_unreachable`.
At the limit, a call that has a connection gives `executor_no_response` with the detail `no result within 180 seconds`.
The executor can still finish the request.
So the state is `unknown` for a confirm or a reverse, and an apply gets the settlement of "A failed apply".
"When the executor does not answer" gives the steps for a person.

The plan ends in one of five states:

| Plan state | Meaning | The target |
| --- | --- | --- |
| `applied` | The step is applied and its health checks passed. | Free |
| `reversed` | The step was reversed. | Free |
| `failed` | The apply failed. The step is not applied, and the target or the gateway showed that no `apply` of the plan is on its way. | Free |
| `reverse_failed` | A reverse failed, and no guard timer can reverse the step. The step is still applied. Its `outcome` line has action `reverse` and state `failed`. `fix_reverse` can try again. | Busy |
| `unknown` | The result is not known. | Busy until `fix_reverse`, `fix_settle` or a later start settles it |

The response is `{"ok":true,"plan_id":"<id>","target":"<name>","state":"<plan state>","health":[],"fingerprint":"<fp>"}`.
`health` lists only the checks that ran.
The response of a plan that ends `unknown` can have three more fields.
Each is left out when it has no value:

| Field | Value |
| --- | --- |
| `reason` | `plan_in_use`, or the `reason` of the settlement |
| `cancel_error` | The `error` of the `cancel` that the settlement asked for. An answer without an error of the right form gives `bad_response`. The record line has the whole answer |
| `wait_until` | 5 minutes and 1 second after the plan's `not-after`, as `YYYY-MM-DDTHH:MM:SSZ`. From that time on, a `fix_settle` or a start of the gateway takes the block as expired |

Every response of a plan that ends `unknown` has `wait_until`.
When the settlement gives no `reason`, `pending` lists the plan, and `outputs.pending` of the record line has the plan id.
The person then uses `fix_reverse`.
"seawall fix approve" gives what the person does in each case.
When a record write after the intent fails, the gateway finishes the flow and answers `{"ok":false,"error":"record_failed","plan_id":"<id>","state":"<plan state>"}`.
With the state `unknown`, this response of `fix_approve` has the three fields too.
The record then misses the line that failed.

### The fix_decline operation

`{"op":"fix_decline","plan_id":"<id>","reason":"<text or null>","commands_sha256":"<hex>"}` ends a pending plan, which then can never run.
Only an approver can run it.
An agent never runs it.
A stopped gateway still runs it, because it starts nothing.

*   `reason` is null, or at most 600 characters on one line.
    It has no control character, no line separator and no blank except the ordinary space.
    It has no character that is invisible or changes the direction of the text.
*   `commands_sha256` is the SHA-256 of the commands by hand that the command line prints after the decline.
    It is 64 lower-case hexadecimal characters, and the gateway checks only this form.

The refusals have the refusal form, with `corr` the plan id:

| Reason | When |
| --- | --- |
| `unknown_plan` | No plan has that id, for example after a restart of the gateway. |
| `plan_expired` | The plan expired. The gateway removes it, and the target is free. |
| `plan_not_pending` | The plan is not pending: it runs, it has ended, or another request declines or declined it. |

One step checks the plan and takes it, as for `fix_approve`.
So of a decline and an approval at the same time, one gets the plan and the other gets `plan_not_pending`.
The plan is `declining` while the gateway writes one `decline` line, action `fix_decline`, with the plan and `commands_sha256` in `outputs`.
In that time, another `fix_plan`, `fix_reverse` or `fix_settle` of the target is `target_busy`.
After the write, the plan is `declined` and its target is free.
When the write fails, the plan is pending again, and the response is `{"ok":false,"error":"record_failed"}`.
Nothing goes to the executor or the target.

The response is `{"ok":true,"plan_id":"<id>","target":"<name>","state":"declined","fingerprint":"<fp>"}`.

A declined plan never comes back, also not after a restart.
After a restart, the gateway does not hold it, and every request for it is `unknown_plan`.
A signature that an approver made before the decline is still valid for the helper on the target until `not-after`.
The gateway never sends it, so this needs an attacker who holds the executor ([threat-model.md](threat-model.md)).

### The fix_reverse operation

`{"op":"fix_reverse","plan_id":"<id>"}` reverses a plan that ended `applied`, `reverse_failed` or `unknown`.
Only an approver can run it.
An agent never runs it.
A stopped gateway still runs it, because a reverse restores a state in which the tool was connected.

The refusals have the refusal form, with `corr` the plan id:

| Reason | When |
| --- | --- |
| `unknown_plan` | No plan has that id. |
| `plan_not_applied` | The plan is not `applied`, `reverse_failed` or `unknown`. A plan that runs is none of them. |
| `target_busy` | Another plan of the target is pending or runs, or a `fix_plan` of the target runs now. |
| `scope_file_invalid` | The scope file is missing, unreadable or invalid. |
| `not_in_scope` | The scope file no longer has the plan's target. |
| `executor_busy` | 8 plans run now, the most that the executor serves at once. Try again when one ends. |

Then the gateway writes an `intent` line, action `reverse`, and sends `reverse` to the executor.
It writes an `outcome` line, action `reverse`, with the state map of `fix_approve`.
The reverse runs even when its intent write fails.
The plan ends `reversed`, `reverse_failed` or `unknown`.
The response is the one of `fix_approve` without `health`, `reason`, `cancel_error` and `wait_until`.

A plan in state `unknown` can have no saved state on the target, for example when the apply never ran.
The helper's `reverse` then changes nothing, and the executor answers `mode_failed`.
So a reverse of a plan in state `unknown` that changes nothing leaves the plan `unknown`, with outcome state `unknown`.
Only a `fix_settle` or a start of the gateway can then settle the plan, and neither runs by itself.
"Recovery at start" says when they settle it, and what to repair when they do not.

### The fix_settle operation

`{"op":"fix_settle","target":"<name>"}` settles every plan of the target in state `unknown`, while the gateway runs.
An operator and an approver can run it.
It takes the steps of "Recovery at start" for this one target, with the same rules for the end of a plan.
It sends the executor only `cancel`, never `apply`, `confirm` or `reverse`.
A plan in state `reverse_failed` is not for it: use `fix_reverse` or a restart.
A stopped gateway still runs it.

The gateway looks at these cases in this order.
None of them writes a record line, and none has a `fingerprint`:

| Answer | When |
| --- | --- |
| `target_busy` | A plan of the target runs, also in another `fix_settle`. |
| `ok` with an empty `plans` | The target has plans, and none is `unknown`. Or it has none, and the scope file has its name. |
| `target_busy` | A `fix_plan` of the target runs, or a pending plan of the target is not expired. |
| `settle_wait` | The last attempt left a plan `unknown`, and its wait is not over. `next_try` gives the time of the end, as `YYYY-MM-DDTHH:MM:SSZ`. |
| `executor_busy` | 8 plans run now, the most that the executor serves at once. |

When neither the gateway nor the scope file knows the target, the refusal is `not_in_scope`.
When the gateway holds no plan of the target and cannot read the scope file, it is `scope_file_invalid`.
These two write a `refusal` line.

Else every `unknown` plan of the target counts as running until its line is written.
In that time, a `fix_plan` of the target is `target_busy` and a `fix_reverse` of such a plan is `plan_not_applied`.
The gateway reads the record for the signed block and the signature of each plan.
When it cannot read the record, it writes one `refusal` line with the target and answers `record_unreadable`.
Then it takes the steps and writes one `outcome` line for each plan.
"Recovery at start" gives the form of the line.

The scope file can now give the target another host key than a signed plan has.
For such a plan, the gateway reads nothing from the target and sends no `cancel`.
The plan stays `unknown` with the reason `target_changed`.
The gateway still takes the steps for the other `unknown` plans of the target.
A new address with the same host key is no change.
The gateway cannot read the host key in a signed block of an earlier version.
It then takes the steps for that plan on the machine that the scope file names.

The response is:

```json
{"ok":true,"target":"<name>","plans":[{"plan_id":"<id>","state":"<plan state>"}],"fingerprint":"<fp>"}
```

A plan that is still `unknown` can also have `reason`, `cancel_error` and `wait_until`, as in the response of `fix_approve`.
It has `"listed":true` when the target lists the plan in `pending`.
When an `outcome` line cannot be written, its plan stays `unknown`, and the answer is `record_failed` with `target` and `plans`.
A plan with neither `reason` nor `listed` in that answer only needs another `fix_settle`.

When the target has plans in state `reverse_failed`, an `ok` answer has their ids in `reverse_failed`, also when `plans` is empty.
Those plans keep the target busy.

An attempt that leaves a plan `unknown` starts a wait before the next one.
The waits are 10, 20, 40, 80, 160 and 300 seconds, and 300 from then on.
A request that comes too early does not make the wait longer.
The gateway counts the refused requests, and the first line of the next attempt has the number as `refused_before` in `outputs`.
The wait and the count end with the last `unknown` plan of the target, and with a restart.

### The stop operation

`{"op":"stop"}` stops the gateway.
An operator and an approver can run it.
It takes no field.
While the gateway is stopped:

*   `fix_plan` and `fix_approve` are refused with `stopped`, before any other refusal.
*   A plan that runs sends no further step.
    When the stop comes before the apply, nothing goes to the executor.
    The gateway writes an `outcome` line, action `apply`, state `failed`, with `"stopped":true` in `outputs`, and the plan ends `failed`.
*   A stop can come after the gateway sent `apply` to the executor.
    The executor makes only one attempt to connect for that `apply`.
    When that attempt fails, the target did not change, and the executor answers `unreachable`, or `auth_refused` when the target refuses the sign-in.
    The stop does not hold back the settlement that follows ("A failed apply"), because its `cancel` only takes a permission away.
*   When the stop comes after an `ok` apply, the gateway runs no further health check and sends no `confirm`.
    It writes an `outcome` line, action `apply`, state `unknown`, with `"stopped":true` and the health checks that ran in `outputs`.
    The plan ends `unknown`, and its target stays busy.
    A `confirm` that already waits for a connection to the executor when the stop comes is still sent.
    With a guard delay, the timer on the target reverses the step.
    After `resume`, an approver can reverse the plan with `fix_reverse`.
*   A failed health check still runs its reverse, because the reverse restores a state in which the tool was connected.
    `fix_decline`, `fix_reverse`, `scope_check`, `check` and `retest` still run.
*   A start of the gateway and a `fix_settle` still send the executor the `cancel` of each open plan ("Recovery at start").
    The `cancel` only stops a signed plan from running later.
*   A run of `check` and a re-test that are going each stop before their next target.
    The target in progress ends first, within its deadline.
    The run writes its `run` line `stopped`.
    A `check` or `retest` after the stop starts a new run.
*   A running `discover` or `domain_daily` drops its open lookups and ends at once, and a waiting `domain_daily` ends without a lookup.
    Each writes its `outcome` line `stopped`.
    Before that line, a `discover` writes each of its checks that has no line as `not_checked` with `stopped`.
    During the search for hosts, these are the checks of the hosts that are an alias in the record.
    A new `discover` or `domain_daily` is refused with `stopped`.
    `domain_add` and `domain_prove` still run.

The gateway writes one `control` line, action `stop`, with `target` and `corr` null and `outputs` `{"stopped":true,"was_stopped":<true or false>}`.
A stop of a stopped gateway is answered `ok` and recorded too.
The response is:

```json
{"ok":true,"stopped":true,"fingerprint":"<fp>"}
```

The stop lasts over a restart: at start, the last `control` line of the record decides whether the gateway starts stopped.
When the write fails, the response is `record_failed` and the gateway is not stopped.

### The retest operation

`{"op":"retest"}` runs again the checks behind closed findings, open findings that only a person can fix and open findings with a declined plan.
It also runs every check with `retest = "always"` on every target of the scope file, whatever the profile of the target.
`package-below-fixed` and `firewall-seawall-tables-loaded` are such checks.
An operator and an approver can run it.
It takes no field.
It runs while the gateway is stopped too, as `check` does.

First the gateway reads the record up to the line that is the last when the read starts.
Other requests can write lines during the read.
A finding is a pair of target and check id.
The lines of a pair are the lines with kind `check`, component `gateway`, action `check`, `fix_plan` or `retest`, the pair's `target` and the pair's check id in `outputs.check`.
The gateway picks three kinds of pair:

*   A closed pair: a line of the pair has state `finding`, and a later line closes it.
    That later line is a line of the pair with state `clean`, or an `outcome` line, action `apply`, state `applied`.
    The `corr` of that `outcome` line is the plan id in `outputs.plan.plan_id` of a line of the pair.
    A closed pair stays closed, so every later `retest` runs it, also after the weakness returns or its plan is reversed.
    A weakness that returns is reported at each run, until it is closed again or its target leaves the scope file.
*   An open pair that only a person can fix.
    Its check id names a built-in check that gets no plan.
    That is a human-only check, such as `package-below-fixed`.
    It is also a check whose step type the helper does not perform yet, such as `firewall-default-drop`.
    A line of the pair has state `finding`, and the latest line of the pair is not `clean`.
    So the timer writes the `clean` line that closes a package finding once a person upgrades the package.
*   An open pair with a declined plan.
    A `decline` line has the id of a plan of the pair as its `corr`.
    A line of the pair has state `finding`, and the latest line of the pair is not `clean`.
    So the timer also closes a finding that a person fixed by hand after a decline.

Then the gateway loads the scope file and reads `check_deadline_seconds` and the table `[advisories]`, as `check` does.
It starts a run and answers at once.
The run goes over every target in scope-file order, also a target with no line in the record.
Each target gets one connection and one `inspect batch` call within its deadline, as in `check`.
The run takes the checks of the target's pairs, every check with `retest = "always"`, and the checks that they require.
Each check runs once per target.
The batch holds the gate's read, then the reads of these checks.
A target that the scope file does not hold is not run and goes to `skipped`.
A pair whose check id names no built-in check is not run and goes to `skipped_checks`.
That happens after a check is renamed or removed.
A target whose release the checks do not cover gets the target line of `check`, then the line of `boot-os-supported`.

The answer has the form of the answer to `check`, with `profile` null, and adds `skipped` and `skipped_checks`:

```json
{"ok":true,"corr":"<corr>","targets":[{"target":"<name>","profile":null}],"skipped":["<name>"],"skipped_checks":[{"target":"<name>","check":"<id>"}],"fingerprint":"<fp>"}
```

Follow the run with `status`, as for `check`.
One re-test goes at a time, and a run of `check` can go beside it.
The record lines are the `run`, gate and check lines of `check`, with action `retest`.
They have the run's `corr`.
A re-test writes no `read` lines, and its check lines have no `profile` and no `reads`.
The `started` line has `checks`, `skipped` and `skipped_checks` in place of `profiles`.
`checks` gives the check ids of each target: `{"<name>":["<id>"]}`.
The other `run` lines have the phase, the targets and `advisories`, as in a run of `check`.

If the scope file holds no target, there is nothing to check, and the gateway starts no run.
It writes one line, as `scope_check` does: kind `check`, action `retest`, `target` null, state `clean`, and `outputs` `{"targets":0,"skipped":[<names>],"skipped_checks":[<pairs>]}`.
The answer then has `"corr":null` and `"targets":[]`.

The refusals:

*   `record_unreadable`: the record cannot be read, a broken chain or a malformed line included.
    The `refusal` line holds the error in `outputs.detail`, and no check runs.
    When the record is missing, or another one is in its place, the gateway cannot write that line.
    The response is then `record_failed`.
*   `scope_file_invalid`: the scope file does not load.
*   `config_invalid`: the configuration file has an invalid `check_deadline_seconds` or an invalid table `[advisories]`, as for `check`.
*   `run_in_progress`: a re-test is going.
    The response and the refusal line hold its `corr`.
*   `run_id_failed`: the gateway failed to make the run's id.

When the write of the `started` line fails, the response is `record_failed`, and no run starts.
When a later write fails, the run ends with no end line, and `status` gives it as `interrupted`.

### The resume operation

`{"op":"resume"}` clears the stop.
Only an approver can run it.
An agent never runs it, and an operator gets `not_allowed`.
It takes no field.
The gateway writes one `control` line, action `resume`, with `outputs` `{"stopped":false,"was_stopped":<true or false>}`, and answers `{"ok":true,"stopped":false,"fingerprint":"<fp>"}`.
A resume of a gateway that is not stopped is answered `ok` and recorded too.
It starts no run that a stop ended.
When the write fails, the response is `record_failed` and the stop state does not change.

### The advisories_import operation

The security data says what each distribution fixed, and in which version.
The program `seawall-fetch` ([crates/fetch](../crates/fetch/README.md)) downloads it and writes it to a folder on the tool's machine.
The timer `seawall-fetch.timer` starts it once a day.
`{"op":"advisories_import"}` makes the gateway read that folder.
The command `seawall advisories import` sends it.
The gateway also reads it at its start and before the first target of each run of `check` and `retest`.
So the operation is only for new data that must count before the next run.
No check uses the data yet.

An operator and an approver can run it, also while the gateway is stopped.
It takes no field and connects to no target.

The table `[advisories]` of the configuration file names the folder and the releases:

| Key | Default | Meaning |
| --- | --- | --- |
| `feed_dir` | `/var/lib/seawall-feed` | The folder that `seawall-fetch` writes. It must be a real folder and not a link. |
| `max_age_days` | 7 | The age in days after which the data is stale, 1 to 60. |
| `sources` | Debian 12 and 13, Ubuntu 20.04, 22.04, 24.04 and 26.04 LTS | The releases, each with the form and the address of its feed. |

"The `[advisories]` table" in [designs/check_library_advisories.md](designs/check_library_advisories.md) gives the form of each key.
`sources` also accepts RHEL, Rocky Linux and AlmaLinux 9 and 10, with the format `rpm-advisories`.
`seawall-fetch` cannot make data for these releases yet.
Each run gives a failure line for each of them and exits with 1.

The answer has one entry for each release of `sources`, in the order of the file:

```json
{"ok":true,"releases":[{"release":"debian-13","imported":<true or false>,"reason":<reason or null>,"sha256":"<hex or null>","data_time":"<time or null>","older_than":"<time or null>","entries":<number or null>}],"fingerprint":"<fp>"}
```

`fingerprint` is there only when the import wrote a record line.
`imported` is true when the release now has other data than before.
`sha256`, `data_time` and `entries` describe the data in use after the import, and are null when the release has none.
`older_than` is null, unless the import replaced newer data with older data.
Then it is the data time of the replaced data, and `data_time` is the earlier time of the data now in use.
The gateway accepts older data, because a person can load an older file with `seawall-fetch --from-file`.
When `older_than` is not null, tell the person and give both times.

| `reason` | Meaning |
| --- | --- |
| null | The release has new data. |
| `unchanged` | The folder has the data that is in use already. Its `data_time` counts, also when it is older, and no line is written. |
| `advisory_parse_failed` | The gateway refused the data, and the data in use stays. The record line gives the cause. |
| `no_advisory_data` | The folder is missing, or it has no data of the release. The data in use stays. |

A run that is going keeps the data that it started with.
The new data is for the runs that start after the import.

**The record lines** have component `gateway`, action `import` and one `corr` for the whole import.
A release with new data gets a line with kind `data_import`, the release as `target`, and `outputs` `{"url","sha256","fetch_time","feed_time","data_time","entries","form_version"}`.
`form_version` is 1 for data by source package, and 2 for data by RPM package.
When the data replaced newer data, `outputs` also has `older_than`, as in the answer.
Its `inputs` have `generation`, the name of the folder that held the data.
A refused release gets a line with kind `refusal` and `outputs` `{"reason":"advisory_parse_failed","cause":"<cause>","detail":"<text>","source":"<source>","generation":"<name>"}`.
`target` is null when the gateway refused the data of all releases.
`source` is `feed`, or `kept_copy` for the gateway's own copy.
`generation` is missing when the gateway does not know it.

| `cause` | Meaning |
| --- | --- |
| `bad_current` | The link `current` of the folder does not lead to a folder of data inside it, or `feed_dir` is a link or no folder. |
| `too_large` | A file has more bytes than its limit, 64 KiB for `meta.json` and 64 MiB for a release. |
| `checksum` | A file is not the one that `meta.json` describes. |
| `form` | A file is missing, cannot be read or breaks a rule of its form. |

After a refusal, report the `cause` and the `detail` to the person.
The next run of `seawall-fetch` writes a new folder of data.
That does not help when `feed_dir` is a link.
The person must then name the real folder in the configuration file.

The refusals of the request:

*   `config_invalid`: the configuration file has an invalid table `[advisories]` or an invalid `check_deadline_seconds`.
*   `run_id_failed`: the gateway failed to make the `corr` of the import.

When a record write fails, the response is `record_failed`, and the data in use stays.

### The advisories_status operation

`{"op":"advisories_status"}` answers which security data is in use and how old it is.
The command `seawall advisories status` sends it.
An operator and an approver can run it, also while the gateway is stopped.
It takes no field, reads no feed and writes no record line.

```json
{"ok":true,"releases":[{"release":"debian-13","source":"<source or null>","data_time":"<time or null>","age_hours":<number or null>,"stale":<true, false or null>,"entries":<number or null>,"sha256":"<hex or null>"}]}
```

There is one entry for each release of `sources`.
A release without data has null in every other field.
`source` is `feed` for data that the gateway read from the folder of `seawall-fetch`.
It is `kept_copy` when the gateway still uses its own copy from before its last start.
`stale` is true when the data is older than `max_age_days`, or dated more than one hour in the future.
Tell the person when a release is stale or has no data.

The one refusal is `config_invalid`, as for `advisories_import`.

### The draft_add operation

`{"op":"draft_add","text":"<TOML>"}` stores a draft: a check file in the format of an area file of [checks-library/](../checks-library/README.md).
An operator and an approver can run it.
No command sends it yet.
A draft runs only after an approver approves it with `check_approve`, and an approved file does not run yet.

Send the text as raw UTF-8, and escape only what JSON requires: quotes, backslashes and control characters.
Then every text of at most 24 KiB fits in the 64 KiB of a request line, with a `source` of up to 15 KiB.
With `\u` escapes for other characters, the line can go over 64 KiB, and the gateway answers `line_too_long`.

The optional `source` says that the text comes from an OSV record.
It is null or absent for a file that a person wrote, or has exactly these keys:

```json
{"kind":"osv","sha256":"<digest of the OSV record>","osv_id":"<id of the OSV record>","map":{"<source package>":["<binary package>"]}}
```

`sha256` is 64 lower-case hexadecimal characters, and `osv_id` is not empty.
The gateway records `source` as stated and checks nothing more.
The first `draft_add` of a text sets its origin.
A later one with another `source` does not change it.

These refusals come in this order, each with the refusal form and a `fingerprint`.
The gateway stores nothing, with the one exception that `content_failed` names:

*   `input_too_large`: the text is over 24 KiB (24576 bytes).
*   `input_not_text`: the text has a control character other than tab, line feed and carriage return.
*   `id_taken`: a built-in check has the id, or a file with the id was approved before, withdrawn or not.
    Use another id.
    The exact text of a file that is approved now is not refused.
*   `content_failed`: the gateway failed to write the file, for example because the disk is full.
    The journal of the gateway gives the cause.
    When only the last sync of the folder fails, the complete file stays in the folder.

Otherwise the gateway stores the text in the content folder, under the SHA-256 of its bytes, and writes one `draft` line.
It stores an invalid draft too, and answers `ok` with `valid` false:

```json
{"ok":true,"digest":"<sha256>","id":"<check id or null>","valid":<true or false>,"reason":"<reason or null>","origin":"<person or osv>","approved":<true or false>,"repaired":<true or false>,"fingerprint":"<fp>"}
```

A valid draft has exactly one `[[check]]`, with an `area` of its own or in `[defaults]`.
The parser of the area files accepts it, so its `requires` can name no check outside the file.
Its class is `human-only`.
It has neither `refs` nor `refs_reason`, because no test compares these keys of a draft with the benchmark mappings.
It has none of the keys `problem`, `problem_one`, `means` and `why`, because only the built-in checks have a reviewed explanation.
`reason` says in one line why a draft is invalid.
It can quote the draft, and the record keeps only the key and the position of the error.
`id` is null when the text does not hold exactly one check with a valid id.
Read `valid` as well as `ok`, because an invalid draft cannot be approved.
`origin` is the origin that counts for this text: `osv` for an import, `person` otherwise.
`approved` says whether the text is an approved file now.
Adding it again leaves the approval as it is.
`repaired` is true when the text is approved, its stored file was missing or damaged, and this request wrote it again.

The record keeps the digest and never the text, also when the gateway refuses the draft or cannot read the request.
It keeps every other field of the request, so send the text only in `text`.
Do not put a secret into a draft: the content folder keeps the file, and every member of the operators group can read it.

### The check_approve operation

`{"op":"check_approve","digest":"<sha256>"}` approves the exact bytes of one draft.
Only a person in the approvers group sends it, and an agent never does.
It needs no signature, because an approved file can only report and changes no target.

These refusals come in this order, each with the refusal form and a `fingerprint`:

*   `draft_unknown`: no draft has the digest, or its file is missing or was changed.
    Adding the same text again with `draft_add` repairs the file, also when it is approved.
*   `draft_invalid`: the draft is not valid.
*   `id_taken`: as for `draft_add`.
    An id never names two files, so a withdrawn file cannot be approved again under its id.
*   `too_many_checks`: 16 files are approved.
*   `too_many_reads`: with this file, the approved files add more than 20 reads to those of the built-in checks.
    A read that a built-in check makes adds none, and a read that several approved files make counts once.

Otherwise the gateway writes one `approval` line, action `check_approve`, and answers:

```json
{"ok":true,"id":"<check id>","digest":"<sha256>","fingerprint":"<fp>"}
```

### The check_withdraw operation

`{"op":"check_withdraw","id":"<check id>"}` withdraws an approved file.
Only a person in the approvers group sends it, and an agent never does.
It is refused with `not_approved` when no approved file has the id.
Otherwise the gateway writes one `withdrawal` line and answers as `check_approve` does.
The id stays taken.

The three operations on check files reach no target, so they also run while the gateway is stopped.
When the record write of one fails, the response is `record_failed`, and the approved files and the taken ids stay as they were.
While the record is missing, or another one is in its place, each of them answers `record_failed`.

### The domain_add operation

`{"op":"domain_add","domain":"<name>","proof":"dns"}` makes the proof token of a domain.
The scope file must hold the domain in a `[[domain]]` table.
The operation asks no server.
The refusals, in order:

*   `scope_file_invalid`: the scope file is missing, unreadable or invalid.
*   `not_in_scope`: the scope file has no such domain.
*   `domain_exists`: the domain has a token.
    The response also has `value`, the value of that token.

Otherwise the response is:

```json
{"ok":true,"domain":"<name>","label":"_seawall-proof.<name>","value":"seawall-proof=<token>","fingerprint":"<fp>"}
```

The person who controls the DNS zone adds a TXT record with the name `label` and the text `value`.
A domain keeps its token over a restart of the gateway.

A refusal of `domain_add`, `domain_prove`, `discover` and `domain_daily` also has `detail`, a text or null:

```json
{"ok":false,"error":"<reason>","detail":"<text>","fingerprint":"<fp>"}
```

The refusals of "Requests and responses" come before the operation starts and have no `detail`.

When the record write of one of these four operations fails, the response is `record_failed`.
The tokens and the proof results stay as they were.
While the record is missing, or another one is in its place, each of the four operations answers `record_failed`.
A refusal such as `not_in_scope` then also becomes `record_failed`.
No DNS query goes out in that case.

### The domain_prove operation

`{"op":"domain_prove","domain":"<name>"}` checks the proof of one domain.
The gateway asks the lookup service, which asks each name server of the domain for the TXT record.
The answer can take up to 90 seconds.
The refusals, in order, after `scope_file_invalid` and `not_in_scope`:

*   `no_token`: no `domain_add` made a token for the domain.
*   `lookup_unavailable`: the lookup service did not answer, or it refused the request.
    `detail` says which.
*   `lookup_bad_output`: the answer of the lookup service does not have the form of its messages.

A refusal changes no proof result, so a lookup service that is down never makes a domain lapse.
Otherwise the response is:

```json
{"ok":true,"domain":"<name>","state":"<state>","lapsed":<true or false>,"error":<text or null>,"servers":[{"name":"<server>","address":"<address or null>","answer":"<answer>"}],"cname":<object or null>,"fingerprint":"<fp>"}
```

`state` is `proved` only when `error` is null and every name server gives the token.
Otherwise it is `not_proved`, and `servers` shows what each server gave.
`cname` has the `name` and the `servers` of the target when the record is a CNAME.
`lapsed` is true when the proof has failed for at least one hour, and a `proved` result ends the lapse.
"Ownership proof" of [docs/designs/domain_assessment.md](designs/domain_assessment.md) gives each `answer` and `error`.

The operation runs beside a `discover` or a daily run, and also while the gateway is stopped.

### The discover operation

`{"op":"discover","domain":"<name>"}` starts a run that checks the proof of one domain, then its mail and DNS settings, and then searches for its hosts.
The refusals, in order:

*   `stopped`: the gateway is stopped.
*   `run_in_progress`: another `discover` or a `domain_daily` is going or waits.
    A `discover` never waits.
    A `check` or `retest` does not count.
*   `scope_file_invalid`, `not_in_scope` and `no_token`: as for `domain_prove`.
*   `lookup_unavailable` and `lookup_bad_output`: as for `domain_prove`.
    The gateway only asks the lookup service whether it answers, and no DNS query goes out.
*   `proof_lapsed`: the domain is lapsed.
    A `domain_prove` with the result `proved` ends the lapse.

Otherwise the gateway answers before the first DNS query:

```json
{"ok":true,"run":"<run id>","wait_seconds":2100,"fingerprint":"<fp>"}
```

`wait_seconds` is the longest time that the run can take: 1800 for the questions about the domain, 240 for the lines about its hosts, and 60 more.
The run writes these lines, each with the run id as `corr`.
The `target` is the domain, or `<domain>/<host>` for a line about a host:

1.  An `intent` line, action `run`, before the answer.
2.  A `proof` line, action `before_run`.
    When the domain is not proved, a `refusal` line with action `discover` and the reason `not_proved` or `proof_lapsed` follows.
    When the lookup failed, there is only the `refusal` line, with `lookup_unavailable` or `lookup_bad_output`.
    After a `refusal` line, the run writes no `check` line and ends `completed`.
3.  A `check` line, action `outside_check`, for each of nine checks about the domain.
4.  For each host that is an alias, a `check` line of `cname-dangling`.
    A wildcard record that is an alias gets one too, with the target `<domain>/*.<domain>`.
    For each host that is new, changed or gone, a `discovery` line, action `discover`.
5.  An `outcome` line, action `run`, with a state as for `domain_daily`.
    It is `completed` also when a check has a finding or failed.
    It is `failed` also when the answer did not go out within 120 seconds, or when the hosts of the record cannot be read.

The run asks for the TXT, MX and CAA records of the domain and the TXT records of `_dmarc` and `_mta-sts`.
It also asks for the names in the SPF records.
For DKIM, it asks for the selectors that Seawall knows and for those of the scope file.
A DNS answer that failed makes only the checks that read it `check_failed`.

The run asks every name server of the domain for the TXT, MX and CAA records of the domain.
When two servers hold different records, the checks that read them are `check_failed` with the reason `servers_disagree`.
When a server gives no usable answer, these checks are `check_failed` too, with a reason such as `timeout`.
For every other question, the run uses the first usable answer.

To find hosts, the run asks for the addresses and the alias of these names:

*   the domain itself.
*   each name under it in the certificate logs.
*   the 50 common labels of `checks-library/outside/labels.txt`, such as `www` and `vpn`.
*   each host of the record that is not gone.

The run asks for the domain and the labels first.
Then it asks for the names of the logs that the record does not have, and at the end for the hosts of the record.
These questions end 90 seconds before the 30 minutes do.
The rest of the time is for the owners and the reverse names of addresses.
When the time for the names ends first, the last names stay unasked, and a host of the record among them stays as it was.
An owner that a run had no time for is asked in the next run.

A random label shows whether the domain answers for every name.
In such a domain, a label with the same answer is no host.
For each new public address, the run asks for its owner and its reverse name.
A second run on an unchanged domain adds no `discovery` line.

Two limits can hide a problem:

*   A DKIM key with a selector that Seawall does not know is not seen.
    A person can add the selector to `dkim_selectors` of the domain in the scope file.
*   A host whose name is in no certificate log and not in the list of labels is not found.

`status` does not know the run, and a restart ends it, as for a daily run.

### The domain_daily operation

`{"op":"domain_daily"}` starts a run that checks the proof of every domain of the scope file, one after the other.
The refusals, in order:

*   `stopped`: the gateway is stopped.
*   `chain_queued`: a `domain_daily` waits already.
*   `scope_file_invalid`: the scope file is missing, unreadable or invalid.
*   `no_domain`: the scope file has no domain.
*   `lookup_unavailable` and `lookup_bad_output`: as for `domain_prove`.

Otherwise the gateway answers, without a wait for the first proof check:

```json
{"ok":true,"run":"<run id>","queued":<true or false>,"wait_seconds":<n>,"fingerprint":"<fp>"}
```

`queued` is true when the run waits for the `discover` or the daily run that is going.
`wait_seconds` is the longest time that the run can take, 1800 for each domain plus 60.
It does not count the time of a run ahead.

The run writes these lines, each with the run id as `corr`:

1.  An `intent` line, action `run`, before the answer.
2.  For each domain, a `proof` line with action `daily`.
    A domain with no token, or whose lookup failed, gets a `refusal` line with action `domain_daily` instead, and the run goes on.
3.  An `outcome` line, action `run`, whose `outputs.domains` names each domain that has its line.

| Outcome state | Meaning |
| --- | --- |
| `completed` | Each domain has its line, also when a proof failed. |
| `stopped` | A `stop` ended the run. |
| `failed` | A record write failed, or the run was not able to start. |
| `unknown` | The gateway ended during the run, or while the run waited. It also ends a run whose `outcome` line was not written. |

When a run writes a line, the record can be missing, or another one can be in its place.
The run then asks for no further domain, and a waiting run does not start.
The gateway goes on, and neither run gets an `outcome` line at that time.
The next start on the record of these runs writes `unknown` for both.

`status` does not know a daily run and answers `unknown_run`.
To follow the run, read the lines with its id in the record.
[docs/evidence-schema.md](evidence-schema.md), "Lines of domain assessment", gives their fields.

### Recovery at start

At start, before it answers on its socket, the gateway reads the whole record.
It takes the approved check files and the taken ids from it, so a restart changes neither.
It also removes each unfinished file, `<digest>.new`, from the content folder.
Then it looks for each plan whose last fix line leaves the action open:

*   An `intent` line, action `apply` or `reverse`, with no `outcome` line after it: an interrupted apply, confirm or reverse.
*   An `outcome` line with state `unknown`.
*   An `outcome` line, action `apply`, state `failed`, after an `ok` apply.
    A health check failed, and the reverse did not reach the record.
    The gateway resolves it as a reverse.
*   An `outcome` line, action `reverse`, state `failed`: the plan ended `reverse_failed`.

An `apply` that the last gateway sent can still be on its way to the target.
So the gateway settles a plan only when its signed block can never run again.
It takes these steps for each target of those plans, one target after the other:

1.  It runs the gate of `scope_check`.
2.  It sends the executor a `cancel` for each plan, which uses up the signed block on the target.
    It sends none when the block's `not-after` passed more than 5 minutes ago.
    It also sends none when the block is not in the form of this version, such as the block of an earlier version.
    It also sends none when the key that signed the block is revoked or unknown.
    When it cannot read an approvers file of the tool's machine, every key counts as revoked.
    It reads both files again for each plan.
3.  It reads the helper's fact `nonce` for each plan, which says whether the block is used.
    The answer to the `cancel` alone settles nothing.
4.  It reads the helper's fact `pending`: the plan ids with a saved state or an armed timer on the target.
    A run of the helper that was cut off can also leave the name of a plan that has neither.

Then it writes one `outcome` line for each open action, with `corr` the plan id:

| What the gateway finds | Outcome state |
| --- | --- |
| The scope file or the read key is invalid, the target is not in scope, or the gate or a read fails | `unknown`, with the reason |
| `nonce` is `held`: the block is used, and a run of the helper still works on the target | `unknown`, with the reason `write_lock_held` |
| `nonce` is `unused`, or null because the gateway cannot read the block, and the `not-after` passed less than 5 minutes ago or not yet | `unknown`, with the reason `block_not_used` |
| `pending` lists the plan id: the step is applied, the timer can still reverse it, or a run that was cut off left the name | `unknown` |
| `pending` does not list the plan id, and `nonce` is `used`, or it is `unused` or null more than 5 minutes after the `not-after` | `failed` for an apply, `reversed` for a reverse |

The steps for one target take at most 270 seconds.
After that, its open plans stay `unknown` with the reason `recovery_timeout`, and the next target starts.
The gateway answers on its socket only after the last target.

The line has `inputs` `{"op":"recover"}`, because no caller asked for it, and `outputs` `{"plan_id":"<id>","recovered":true,"nonce":<value or null>,"cancel":<response or null>,"pending":[<ids>] or null,"reason":<reason or null>}`.
`cancel` is the executor's response.
When the gateway did not accept the signing key, it is `{"ok":false,"error":"<reason>","detail":<text or null>}`, with the reason `key_revoked`, `key_unknown`, `signature_invalid` or `approvers_file_invalid`.
When the block is not in the form of this version, `cancel` has the same form with the reason `plan_malformed`, and `nonce` is null.

A running gateway takes the same steps after a failed `apply` of `fix_approve` ("A failed apply").
Its line has the caller and the request in `inputs`, and no `recovered`.
It also takes them for a `fix_settle`.
That line has the caller and the request in `inputs`, and `recovered` true.

A plan that ends `unknown` goes back into the plan table in plan state `unknown`, so its target stays busy.
When the target holds a saved state of the plan, an approver can reverse it with `fix_reverse`.
A plan that ended `reverse_failed` gets no new line when the gateway cannot settle it.
It goes back into the plan table in plan state `reverse_failed`.
When the gateway can settle it, it writes an `outcome` line, action `reverse`, state `reversed`, and the target is free.

Without a saved state, `fix_reverse` does not change the server and leaves the plan `unknown`.
The helper only clears the name of the plan that `pending` lists, and exits 1.
It keeps the name when the state folder of the kind is missing, because a missing mount can hide the saved state.
Only a `fix_settle` or another start of the gateway can then settle the plan.

If a person removed the saved state by hand, tell them to take these steps in this order:

1.  Make sure that no mount of `/var`, `/var/lib` or `/var/lib/seawall-target` is missing and that there is no backup to restore.
    "A plan with no saved state" in [helper/install.md](../helper/install.md) gives the commands.
2.  Run `/usr/local/sbin/seawall-helper reverse <plan id>` as root on the target, or `fix_reverse`.
    Each one fails, because there is nothing to restore, and clears the name.
    When the reason says that the name stays, remove the file that it names.
3.  For a plan in state `unknown`, run `seawall fix settle <target>`.
    For a plan in state `reverse_failed`, restart the gateway.
    Each one frees the target when the signed block can never run again, as the table above says.

For every other plan that stays `unknown`, the `reason` of the `outcome` line decides what to do first.
The table is also for an `outcome` line of `fix_approve` or `fix_settle` with state `unknown`.
`outputs.cancel.error` is the `cancel_error` of the table in "seawall fix approve", which gives the repair for each error.
Tell the person what to repair or wait for:

| Reason | What to repair or wait for |
| --- | --- |
| `block_not_used` | `outputs.cancel` says why the block is not used. Start or repair the executor service, or repair the write key, the scope file, the approvers files, the helper or its sockets. If this cannot be repaired, wait until 5 minutes after the block's `not-after` time. With `key_revoked` or `signature_invalid` in `outputs.cancel.error`, the gateway sends no `cancel`, so wait until that time. With `plan_malformed` there, the block usually comes from an earlier version. The gateway sends no `cancel` for it either, so wait until that time. With `key_unknown` there, the key is not in the approvers file. If somebody removed its line by mistake, put it back. Otherwise, wait until that time. With `approvers_file_invalid` there, repair the file that `outputs.cancel.detail` names. |
| `write_lock_held` | Wait until the run of the helper on the target ends, and look at that process when it does not end. |
| `recovery_timeout` | The target or the executor answers too slowly. Repair the connection or the executor. |
| `helper_too_old` | Finish each open plan with the old helper, as "Replace an earlier helper" in [helper/install.md](../helper/install.md) says. Then do the rest of that section, which installs the helper and the way in. |
| `cannot_read` | Run `/usr/local/sbin/seawall-helper inspect pending` as root on the target. If it says that a folder in `/var/lib/seawall-pending` is missing, do "A lost folder of the names" in [helper/install.md](../helper/install.md). If it works, do what the table in "seawall fix approve" says for `cannot_read`. |
| Any other reason | Do what the table in "seawall fix approve" says for that reason. |

When the key of an open plan is revoked, tell the person that the server stays busy until the plan expires.
The gateway refuses every new fix for that server with `target_busy`.
The `not-after` time is at most 7 days after the plan was made.

The gateway finds the target of a plan by its name in the scope file.
So the entry must name the machine that got the plan.

After the repair, run `seawall fix settle <target>`.
Only a machine with a new host key needs a restart of the gateway.
The person restarts it once the plan's block expired:

```sh
sudo systemctl restart seawall-gatewayd.service
```

A run of `discover` or `domain_daily` with no `outcome` line gets one with state `unknown`, before the gateway connects to any target.
The gateway does not start that run again, and a new one can start at once.
The gateway also takes the token and the proof results of each domain from the `proof` lines.

A plan that really ended `applied` but lost its `outcome` line keeps its saved state, because the state stays after `confirm`.
A crash after `confirm`, or a lost reply to a `confirm` that ran, leaves such a plan.
`pending` lists it at every start and for every `fix_settle`, so it stays `unknown` each time, and its target stays busy.
The way out is `fix_reverse`, then a new `fix_plan` and `fix_approve`.

A record that cannot be read, a broken chain or a malformed line included, stops the start with exit code 1.
So does a `proof` line that the gateway does not know, and the error names the line.
So does a recovery line that cannot be written.
The start also stops when the gateway cannot open the last record file for writing.
When the last file is empty and the file before it ends with an incomplete line, the same holds for that file.
The journal then shows `seawall-gatewayd: opening the record: <error>`.
Another record that comes to the path during the start stops it too.
A gateway that starts anyway forgets the unfinished actions.
systemd restarts the gateway every 5 seconds, and the start fails again until a person acts.
The journal shows `seawall-gatewayd: cannot read the record: <error>`.
Leave the recovery to the person:

1.  Run `seawall evidence verify` to find the damaged line.
2.  Move the damaged record folder aside and keep it.
    Anchor it first with `seawall evidence anchor <file>` when that command still accepts it.
3.  Check `pending` on each target by hand, and settle each plan id that it lists.
4.  Start the gateway on a new record folder.

After the recovery, and before it answers on its socket, the gateway imports the security data.
First it takes its own copy in `/var/lib/seawall/advisories` into use, then it reads the folder of `seawall-fetch`.
When that folder has older data than the copy, the older data replaces it, and the `data_import` line has `older_than`.
The packaged unit creates the folder of the copy.
The lines have `inputs` `{"op":"import"}`, because no caller asked for them, and a `data_import` line also has `generation`.
A copy that the record does not name gets its `data_import` line here, such as after a move to a new record folder.
Missing or refused data does not stop the start, and neither does an invalid configuration file.
With an invalid file, the gateway uses its copy and does not read the folder.
An import line that cannot be written stops the start with exit code 1.

## The executor socket

The executor socket `/run/seawall-executor/executor.sock` is not for agents.
The executor `seawall-executord` holds the write key and admits only the gateway's user.
It answers any other user with `not_allowed` and closes the connection.
An agent never connects to this socket and never runs `seawall-executord`.
A fix goes through the gateway and a person's approval.

## The lookup socket

The lookup socket `/run/seawall-lookup/lookup.sock` is not for agents.
The lookup service `seawall-lookupd` asks DNS servers, a certificate search service and the address registries on the internet.
With the argument `--certspotter`, it also asks a second certificate search service, Cert Spotter.
Only root and the group `seawall-lookup` can connect to it.
The gateway's user is the one member of that group.
The gateway asks it for `domain_prove`, `discover` and `domain_daily`.
Only `discover` asks for certificates and for the owners of addresses.
An agent never connects to this socket, never runs `seawall-lookupd` and never joins the group.

## Check your own work

Each response and each command gives the fingerprint of the record.
Check the record after each step:

1.  Keep the fingerprint of each response, and the last line or the `fingerprint` field of each command.
    After a command that prints `fingerprint: unknown`, the last fingerprint you kept still counts.
2.  Run `seawall evidence verify`.
    It exits 0 and prints `record: whole` when the chain is whole.
    Its fingerprint equals the last fingerprint you kept, unless another caller wrote a line after you.
3.  Ask the person to run `seawall evidence anchor <file>` and keep the file off the machine.
4.  Run `seawall evidence export <dir>`, then `python3 scripts/verify_chain.py --anchor <file> <dir>` on that copy.
    The verifier needs no part of the tool.
    It reads the record once and never checks again, so a run on the live record fails when the gateway is in the middle of an append.

The exit codes of [scripts/verify_chain.py](../scripts/verify_chain.py):

| Exit | Last line of the output | Meaning |
| --- | --- | --- |
| 0 | `verify_chain: OK <fingerprint>` | The chain is whole. |
| 0 | `verify_chain: OK <fingerprint> anchor matches` | The chain is whole, and its last fingerprint equals the anchor. |
| 1 | `verify_chain: FAIL <file>:<line>: <reason>` | A line is malformed, or the chain breaks at this line. |
| 1 | `verify_chain: ANCHOR MISMATCH last <fingerprint> anchor <fingerprint>` | The chain is whole, but its last fingerprint differs from the anchor. |
| 2 | `verify_chain: ERROR <what>` on standard error | A missing directory, an unreadable file or a malformed anchor file |
| 2 | `verify_chain: error: <what>` on standard error, after the usage line | A usage error, such as an unknown option or a missing record directory |

Treat every exit other than 0 as a failed step.
Report it to the person with the last line of the output.

## Output for people only

These outputs have no machine-readable form.
Read their last line and their exit code:

*   `scripts/verify_chain.py` prints text only, with no `--json`.
*   A usage error of `seawall`, and its `--help`, print text, also with `--json`.
*   `seawall-gatewayd` prints its start errors as text on standard error: exit 2 for a usage error and 1 for any other error.

A `--json` output for each of them is a follow-up in [docs/tasks/test-2331/followups.md](https://github.com/seawallhq/seawall/blob/262b83f29bbfdc431fa668d2efe4d305e3901303/docs/tasks/test-2331/followups.md).
