# crates/cli

This crate is `seawall`, the command line of Seawall. It implements the commands of the design, "7. `crates/cli/`" in [docs/designs/seawall.md](../../docs/designs/seawall.md): `init`, `key create`, `key show`, `scope check`, `evidence`, `check`, `status`, `report`, `fix plan`, `fix approve`, `fix export`, `fix reverse`, `stop`, `resume`, `retest` and `uninstall`. The approver's key and the signing of plans follow "Approver-signed plans" in [docs/designs/check_library.md](../../docs/designs/check_library.md). Each command, its output and its exit codes are in [docs/agents.md](../../docs/agents.md).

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
    *   [check.rs](src/commands/check.rs): `check`. It starts a run and prints its `corr`. It asks `status` of the run every 2 seconds and prints each target's line when the target is done. When the run ends, it asks for the results of each target that has some, page by page, and prints them. It exits with the run's `exit`. It stops following after one hour per target plus 2 minutes, with `run_timeout`. An error after the start names the run. After a lost gateway or `run_timeout`, it says that the run can still be going. After the end of the run, it says that the run has ended.
    *   [status.rs](src/commands/status.rs): `status`. Without `--run`, it reads the record and counts the lines of `check` and `retest`. A check line replaces the target line of its target only when the check names exact releases. A check that the built-in library does not have replaces it too. With `--run <corr>`, it asks the gateway about that run, and with `--results --target <name>` about the lines of one target. It holds the loop over the pages of results. The number of lines is fixed before the second page, so a gateway that repeats a page or never ends gives `bad_response`. `check` and `retest` use its request and its loop too.
    *   [report.rs](src/commands/report.rs): `report`. It asks the gateway for the current state of each target, from its latest complete run with its own profile. It checks the form of the answer, and prints the findings, the exposures and the areas. It exits with the answer's `exit`.
    *   [fix.rs](src/commands/fix.rs): `fix plan`, the `fix_approve` request of `fix approve`, and `fix reverse`. It holds their time and size limits, the form checks of their responses, the fix card that `fix plan` prints, and the advice that it prints for a finding with no plan: that of a human-only check, or of a fix that the helper does not perform yet.
    *   [approve.rs](src/commands/approve.rs): the signing of `fix approve`, and `fix export`. It asks the gateway for each plan with `plan_show`, checks the block against `block_sha256` and prints the fix card from the block. It signs with the `ssh-key` crate or with `/usr/bin/ssh-keygen`, or it takes the signatures from a folder.
    *   [control.rs](src/commands/control.rs): `stop` and `resume`.
    *   [retest.rs](src/commands/retest.rs): `retest`. It starts a run, follows it and reads its results with the code of `check.rs`. Then it prints what the gateway skipped. When the run did not complete, or an error came after the start, it names the run.
    *   [uninstall.rs](src/commands/uninstall.rs): `uninstall`. It reads the record and the scope file and stops the units. It removes the tool's files, users and groups under `--root`. It gives the record folder and the content folder to root and keeps them, and prints the commands for each target.
*   [tests/cli_tests.rs](tests/cli_tests.rs): runs `seawall` in a temporary folder against a record from the evidence crate and a fake gateway socket. For each command, it checks the request that the gateway gets and the output of each case. The case of `--signer ssh-keygen` skips when `/usr/bin/ssh-keygen` is absent, and the `uninstall` cases run in a temporary root with stubs of the system commands first on `PATH`.
*   [tests/support/script.rs](tests/support/script.rs): writes a script that a test starts. A child process writes it, so the test program never has the file open for writing. A process that another test thread starts briefly holds a copy of every file that the test program has open. While such a copy is open for writing, Linux refuses to start the script with "Text file busy". The tests of [crates/range-test](../range-test/README.md) use the same file.
*   [tests/test_hooks_off.rs](tests/test_hooks_off.rs): checks that a build without the feature `test-ranges` has no test hook of domain assessment. Each test argument is a usage error, and the standard address policy refuses 10.0.0.1.
*   [Cargo.toml](Cargo.toml): the package `cli`, with the binary `seawall`. Its feature `test-ranges` turns on the test hooks of [crates/domain](../domain/README.md#the-feature-test-ranges). No command uses that crate yet, so the feature changes nothing in `seawall`. It uses the `checks` crate for the built-in library, which `status` reads. It uses the `protocol` crate for the plan block, the key id and the text of the fix card. It uses `ssh-key` with `encryption` for the approver's key, and `rpassword` for the passphrase.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p cli --locked
```
