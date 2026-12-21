# crates/cli

This crate is `seawall`, the command line of Seawall. It implements the commands of the design, "7. `crates/cli/`" in [docs/designs/seawall.md](../../docs/designs/seawall.md): `init`, `key create`, `key show`, `scope check`, `evidence`, `check`, `status`, `fix plan`, `fix approve`, `fix export`, `fix reverse`, `stop`, `resume`, `retest` and `uninstall`. The approver's key and the signing of plans follow "Approver-signed plans" in [docs/designs/check_library.md](../../docs/designs/check_library.md). Each command, its output and its exit codes are in [docs/agents.md](../../docs/agents.md).

## Files

*   [src/main.rs](src/main.rs): the program. It parses the arguments with clap, runs the command and maps its result to the exit code. It holds the clap types, the default paths and users, and the parser tests.
*   [src/gateway.rs](src/gateway.rs): the client of the gateway socket. It builds the request line and holds the time and size limits of a request. Each request has its own connection. It writes the request and reads the response. A failed exchange gives `gateway_unreachable`. It also parses the parts of a response that every command of the socket uses.
*   [src/output.rs](src/output.rs): the result of a command and how it is printed: the text lines or the one `--json` line, and the fingerprint line.
*   [src/record.rs](src/record.rs): the direct reads of the record. It verifies the record, with one retry after a failed read, and gives the failure of a read.
*   [src/commands/](src/commands/): one file for each command group, with the unit tests of its code. [mod.rs](src/commands/mod.rs) lists the files.
    *   [init.rs](src/commands/init.rs): `init`, with its folders, its files and the key pairs.
    *   [key.rs](src/commands/key.rs): `key create` and `key show`, the approver's key pair, and the passphrase prompt. From a terminal, `rpassword` reads the passphrase without echo. Otherwise the command reads one line of standard input for each prompt.
    *   [scope.rs](src/commands/scope.rs): `scope check`.
    *   [evidence.rs](src/commands/evidence.rs): `evidence verify`, `evidence export` and `evidence anchor`.
    *   [check.rs](src/commands/check.rs): `check`. It starts a run and prints its `corr`. It asks `status` of the run every 2 seconds and prints each target's line when the target is done. When the run ends, it asks the results of each target and prints them. It exits with the run's `exit`. It stops following after one hour per target plus 2 minutes, with `run_timeout`.
    *   [status.rs](src/commands/status.rs): `status`. Without `--run`, it reads the record and counts the lines of `check` and `retest`. With `--run <corr>`, it asks the gateway about that run, and with `--results --target <name>` about the lines of one target. `check` uses its request too.
    *   [fix.rs](src/commands/fix.rs): `fix plan`, the `fix_approve` request of `fix approve`, and `fix reverse`. It holds their time and size limits, the form checks of their responses, the fix card that `fix plan` prints, and the advice that it prints for a human-only finding.
    *   [approve.rs](src/commands/approve.rs): the signing of `fix approve`, and `fix export`. It asks the gateway for each plan with `plan_show`, checks the block against `block_sha256` and prints the fix card from the block. It signs with the `ssh-key` crate or with `/usr/bin/ssh-keygen`, or it takes the signatures from a folder.
    *   [control.rs](src/commands/control.rs): `stop` and `resume`.
    *   [retest.rs](src/commands/retest.rs): `retest`.
    *   [uninstall.rs](src/commands/uninstall.rs): `uninstall`. It reads the record and the scope file and stops the units. It removes the tool's files, users and groups under `--root`. It gives the record folder to root and keeps it, and prints the commands for each target.
*   [tests/cli_tests.rs](tests/cli_tests.rs): runs `seawall` in a temporary folder against a record from the evidence crate and a fake gateway socket. For the check, fix, control, re-test and uninstall commands, it checks the request that the gateway gets and the output of each case. The `check` cases are a run complete at the first `status`, a run that goes on and then ends, and `--target` with `--profile`. More cases are a stopped run, a refusal, `run_in_progress`, `--json` and no gateway. The last are a gateway lost during the run, a bad response, and results over 1 MiB. The `status --run` cases are a complete and a running run, the results of one target, and an unknown run. The `key` cases cover the modes and the encryption of a new key pair, a key that exists, an empty or mismatched passphrase, and `key show`. The `fix approve` cases check each signature with `protocol::sshsig::verify`. They sign with `--key`, with an encrypted key for two plans and one passphrase, with `--signatures` and with `--signer ssh-keygen`. The `ssh-keygen` case skips when `/usr/bin/ssh-keygen` is absent. They also cover a wrong passphrase, an unknown plan, a block that does not match `block_sha256`, and a stop after the first plan that does not end `applied`. `fix export` writes the blocks and refuses a file that exists. The other cases are a plan with and without a guard delay, `not_a_finding`, `not_reversible` with and without the advice and with `--json`, the plan states of `fix approve` and `fix reverse`, the refusals, `record_failed`, no gateway and a bad response. The `retest` cases are all clean, a finding, a human-only finding, skipped targets and checks, a refusal, no gateway and a bad response. A `status` case has a `retest` line that changes a state. The `uninstall` cases run in a temporary root, with a fake `etc/passwd` and `etc/group` and stubs of `systemctl`, `chown`, `userdel` and `groupdel` first on `PATH`. They cover a whole run and a second run that removes nothing, a group that `userdel` left, a stub that fails, a missing scope file and record, and a record and scope file that cannot be read.
*   [Cargo.toml](Cargo.toml): the package `cli`, with the binary `seawall`. It uses the `protocol` crate for the plan block, the key id and the text of the fix card. It uses `ssh-key` with `encryption` for the approver's key, and `rpassword` for the passphrase.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p cli --locked
```
