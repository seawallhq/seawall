# Contributing

This file says how a contribution is licensed and how a change gets into the repository. It says how to add a check, how to explain it, how to map it to a benchmark and how to add a reader of server text. It also says which jobs run on a schedule and how a release is made.

## License of a contribution

A contribution is licensed under the Apache License 2.0, as section 5 of [LICENSE](LICENSE) says. There is no separate contributor agreement.

Submit only work that you have the right to license.

## Process

Every change follows the process in [AGENTS.md](AGENTS.md). It starts from a task, goes through the reviews, and merges only with `scripts/merge.sh`.

To propose a change from outside, open an issue on [seawallhq/seawall](https://github.com/seawallhq/seawall/issues) that describes the change. Anyone can open one once the repository is public. The owner of the repository then creates the task and merges the result. An issue needs no task tool and no review record.

A pull request has a plain description: what changed, why, how it was tested and its known limits. Its comments are for people. The owner keeps the review records of a task outside the repository, so the pull request does not show them.

Commits use Conventional Commits, such as `feat:`, `fix:` and `docs:`.

## Add a check

These steps are for a check that reads built facts and, when it has a fix, uses a built step type. The "Status" columns of [docs/designs/check_library.md](docs/designs/check_library.md), "Facts" and "Step types", name the built ones. Such a check needs no change to the helper. These step types that are not built yet are allowed too: `sshd_set`, `config_set`, `account_lock_empty`, `account_nologin`, `service_disable`, `service_enable`, `file_restrict`, `glob_restrict`, `sudo_default_set`, `sysctl_set`, `kmod_disable`, `audit_rules_add` and `firewall_default_drop`. `sshd_set` needs a setting of the table `sshd_settings`, `config_set` one of `config_settings`, `sudo_default_set` one of `sudo_settings`, and `sysctl_set` one of `sysctl_settings`. `kmod_disable` needs an entry of the table `modules`, and `audit_rules_add` one of `audit_rulesets`. `service_disable` needs an entry of the table `units_disable`, `service_enable` one of `units_enable`, `file_restrict` one of `paths` and `glob_restrict` one of `globs`. `account_lock_empty`, `account_nologin` and `firewall_default_drop` need none of these. A finding of such a check gives advice only, until the helper performs the step.

A new fact, step type or entry in a closed list of the helper needs a task of its own. It changes `crates/protocol`, so it also changes the helper binary. Run `cargo run --locked -p xtask -- helper-build` after the change, as [AGENTS.md](AGENTS.md), "Build and test", says.

1.  Find or add the row of the check in [docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md). "How to read a row" explains the columns. Every check of the library has a row, and no test compares the rows with the area files.
    *   When the row exists, use its id.
    *   When the row is new, update the count in the area heading, the "Summary" table and the totals in the text. Update the counts of `docs/designs/check_library.md` too.
    *   In both cases, update the sentence of the catalogue's "Overview" that names the built rows.
2.  Add a `[[check]]` entry to `checks-library/<area>.toml`. "Check format" in `docs/designs/check_library.md` gives the keys.
    *   An id never changes and is never reused.
    *   `distributions` lists exact releases, such as `debian 13`. Each release needs a row in `SUPPORTED_RELEASES` of `crates/checks/src/tables.rs`. A pattern such as `debian *` is only for a check that reads nothing but `os_release`. On RHEL, Rocky Linux and AlmaLinux, a release has the major number only, such as `rocky 9`. The test range runs another release in place of some of these, such as `rocky 9` for `rhel 9`. A check that lists such a release also lists the one that stands in for it. A test holds the library to that, and step 4 names the table.
    *   `profiles` always holds `strict`. "Profiles" gives the rule for `baseline`.
    *   A fix with the step `sshd_set` also has the key `setting`, such as `fix = { step = "sshd_set", setting = "maxauthtries-4" }`. The check must read the `sshd_option` of that keyword. Add the keyword to the list of `ssh-match-overrides` too. The advice names the line to write, because a person makes the change today.
    *   A fix with the step `service_disable` also has the key `unit`, such as `fix = { step = "service_disable", unit = "avahi" }`. The check must read the fact `unit`. Give each unit two reads, one for the active state and one for the unit file state. A service is then a finding when it is active or its unit file state is `enabled`. A unit in the state `generated` or `indirect` can also start at boot. It is a finding only while it is active. The advice gives the `systemctl` command to run, says what stops without the service, and names the package to remove.
    *   A fix with the step `service_enable` has the key `unit` too, such as `fix = { step = "service_enable", unit = "cron" }`. The check must read the unit that the entry stands for, here `cron.service`.
    *   A fix with the step `file_restrict` also has the key `path`, such as `fix = { step = "file_restrict", path = "passwd" }`. The check must read the `file_meta` of that entry. A fix with `glob_restrict` has the key `glob`, and the check must read the `glob_meta` of that entry. The advice names the command to run.
    *   A fix with the step `config_set` has a `setting` of two words, such as `setting = "login_defs PASS_MAX_DAYS-365"`. The check must read the `config_value` of that file and key. When the setting belongs to a PAM module, the key `requires` names the check that looks for the module. An argument on the line of the module can set the same key and beats the file. When the helper prints that argument, give the read the key `module_line` with the PAM service, such as `module_line = "common-auth"`.
    *   For a limit of `/etc/security/limits.d`, the setting is `limits` and an entry such as `core-0`. The check must then read the fact `limits` of that item, and not `config_value`.
    *   A fix with the step `sudo_default_set` has the key `setting` too, and the check must read `sudo_defaults`.
    *   A fix with the step `sysctl_set` has the key `setting`, such as `fix = { step = "sysctl_set", setting = "net.ipv4.tcp_syncookies-1" }`. The check must read the `sysctl` of that key. Read its `sysctl_persisted` too, so that a value that is right only until the next start stays a finding.
    *   A fix with the step `kmod_disable` has the key `module`, such as `fix = { step = "kmod_disable", module = "usb-storage" }`. The check must read the `kmod` of that module.
    *   A fix with the step `audit_rules_add` has the key `ruleset`, such as `fix = { step = "audit_rules_add", ruleset = "cron" }`. The check must read the `audit_ruleset` of that set. Read its `audit_ruleset_persisted` too, so that rules that are loaded only until the next start stay a finding.
    *   A new check covers every release that `[defaults]` lists, from the start. When a value differs between releases, put it in `finding_when_by_distribution`. When a missing value means something else on one release, put that in `unset_is_by_distribution`. Take it from the package or the document of that release.
    *   When the check cannot hold on a release, give it a `distributions` list without that release. Write the reason in [checks-library/README.md](checks-library/README.md), and add the check and the release to `LEFT_OUT` in [crates/checks/src/tables.rs](crates/checks/src/tables.rs). A test there fails on a gap that the list does not have.
    *   A new area file takes one of the 17 names of [crates/checks/src/areas.txt](crates/checks/src/areas.txt).
3.  Write the explanation of the check in the same entry, as "Explain a check" says. A new check never gets a line in [checks-library/explanation-missing.txt](checks-library/explanation-missing.txt). The tests refuse such a line.
4.  Add a `[[plant]]` entry to [range/plants.toml](range/plants.toml) for each distribution that the check lists. One entry without `distributions` covers them all. The plants of a check with a pattern must list `distributions`, each an exact release. The range does not run every release of RHEL, Rocky Linux and AlmaLinux. For these, plant the check on the release that stands in. The table in "The release check" of [checks-library/README.md](checks-library/README.md) names it. The function `range_release` of `crates/checks/src/tables.rs` has the same table. The check must list the stand-in too, because the loader refuses a plant on any other release. "Range formats" in `docs/designs/check_library.md` gives the format, and `crates/checks/src/plants.rs` lists the actions that are not built yet.
    *   `planted` holds the actions that cause the finding. `clean` holds the actions that a clean machine needs, if any.
    *   `values` holds the planted value and the clean value of each read.
    *   When the range cannot plant the check, write `not_on_range` with the reason, and `values` only.
    *   When only a variant can plant the check, write `not_on_range` too, and add a `[[plant]]` entry with the `variant` name for each distribution. `firewall-one-manager` is an example.
    *   When the plant installs a package, give the version that the snapshot of the distribution has. Plants that install the same package on the same distribution give the same version, which the test `every_plant_installs_the_same_version_of_a_package` checks. The package of `package-below-fixed` also has its planted and fixed versions in the image keys of `range/machines.toml`.
    *   When the image has a package that a clean machine must not have, use `remove_package` in `clean`. For a unit, use `systemctl` with the verb `mask-now`.
    *   When the archive has no such package, write a stand-in: a unit file with `write_file`, or an entry of the `dpkg` status file with `append_line`.
    *   When the fix is `firewall_restrict_port` on a port other than 8080, add a forward of that port to `range/up.sh`. The health check `tcp_connect` of the fix cases connects to the port through the address of the planted machine.
5.  Write the committed plant scripts again with the command that follows. Then read their diff.

    ```sh
    SEAWALL_BLESS=1 cargo test -p library-tool --locked
    ```

6.  Add the expected value to each file of [checks-library/expected/](checks-library/expected/). It is the state of the check on the stock cloud image, a finding included. Write the line `"<check id>" = "<state>"` by hand, sorted by id. On a Linux host with KVM, the range test can write the files instead, after `range/up.sh`:

    ```sh
    cargo run --locked --release -p range-test -- --run <run folder> --bless-expected
    ```

7.  Add the check to the tests that hold a fixed list of the checks:
    *   One of two places in `crates/checks/tests/`. When the comment of a table in the folder `common/` covers the check, add it to that table. Otherwise, add it to the rows of `the_checks_of_each_profile` in `library_tests.rs`. That test fails while the check is in neither
    *   `machine_selection` in `crates/checks/tests/plant_tests.rs`, when the check has a plant
    *   The unit tests of `crates/gateway/src/check_flow.rs`. A test there holds the limits of the answers in `crates/gateway/src/limits.rs`
    *   In `crates/gateway/tests/gateway_tests.rs`: for a check that a test gives a state of its own, `check_server`, `check_batch`, `assert_check_lines` with its callers, and one of two lists. `CHECKS`, sorted by id, holds a check of `baseline`, and `STRICT_ONLY` one of `strict` only. The clean values of every other check come from `range/plants.toml`. Checks that share a read must have the same clean value there. The totals of `status` and `report` count all of them
    *   `CHECKS`, sorted by id, in `crates/range-test/src/inspect.rs`, and the line count in its unit test `a_full_check`. A check with `not_on_range` also goes into `NOT_PLANTED` of the same file, or into `VARIANT_ONLY` when a variant plants it. A check that is a finding on the clean machines too goes into `NEVER_CLEAN`
    *   `REVERSIBLE` in `crates/range-test/src/fixes.rs`, for a reversible check that the range plants and whose step the helper performs. The fix cases then run its fix. A check with `not_on_range` or with a step that the helper does not perform yet stays out of the list. For a check that leaves out a distribution, also change the cases `check`, `fix-closes`, `reverse` and `health-fails`
8.  Update the documents that name or count the checks:
    *   [checks-library/README.md](checks-library/README.md)
    *   The table "What is planted where" of [range/README.md](range/README.md)
    *   "Areas" in [README.md](README.md)
    *   [docs/agents.md](docs/agents.md)
    *   The case tables of [crates/range-test/README.md](crates/range-test/README.md)
9.  Map the check, or mark it, as "Map a check to a benchmark" says.
10. Run the tests. The first command writes `helper/SHA256SUMS`, which a new clone does not have and the tests need:

    ```sh
    cargo run --locked -p xtask -- helper-build
    cargo test --workspace --locked
    ```

The range test expects each check to run on every machine whose release the library lists for it. It expects a finding on every planted machine, except for the checks of `NOT_PLANTED` and `VARIANT_ONLY`. It reads from the library which releases a check leaves out. Most checks with such a gap need no change to its cases. [crates/range-test/README.md](crates/range-test/README.md), "A new check", names the exceptions.

The workspace tests name a check without a plant. They do not find a check that is missing from both the expected files and `CHECKS` of the range test. The `integration` job finds it: `full-check` compares `CHECKS` with the library, and `default-expected` compares the expected files with a run.

## Explain a check

The explanation of a check tells a person without security knowledge what a finding means. Four keys of the `[[check]]` entry hold it, after `title`:

| Key | What it says | Limit |
| --- | --- | --- |
| `problem` | The problem in a few words | 60 characters |
| `means` | What is true on the server | 300 characters |
| `why` | What somebody can do because of it | 300 characters |
| `problem_one`, optional | The problem of a single item, with `{item}` in the place of its name | 60 characters, and `{item}` counts as six |

The explanation of `ssh-login-grace-time` is an example:

```toml
problem = "An unfinished login can stay open for too long"
means = "Somebody can connect to this server over the network and not finish the login. The server then keeps the connection open for more than 60 seconds, or without any limit."
why = "An attacker can open many such connections and leave them waiting. The server can then refuse people who really want to log in."
```

1.  Read the `read` list of the check, and find every value that makes a finding.
2.  Write `problem`, `means` and `why`. Each is one line, with no blank at either end.
    *   Say only what the check reads. The text must be true for every value that makes a finding. For example, a check of a file also finds a link.
    *   Name what the check does not look at, if the reader can expect it. Also say when the danger is small.
    *   Leave out what to do. The key `advice` says it.
3.  If every item of the check is a name that a person can understand, you can add `problem_one`. The path of a file is such a name. An item can also be the argument of the read, such as `ssh_host_private_keys`. Such a check gets no `problem_one`.
4.  If the check has a line in `checks-library/explanation-missing.txt`, remove the line. A finished text never goes back onto the list. No test finds that, so the reviewer of the diff looks for it.
5.  Run the tests:

    ```sh
    cargo test -p checks --locked
    ```

The tests in [crates/checks/tests/explanation_tests.rs](crates/checks/tests/explanation_tests.rs) hold the wording rules:

*   A text has letters, digits, spaces and the signs `. , : ' ? ( ) -` only. So it holds no path and no setting.
*   It names no command, such as `chmod`.
*   It never says `secure`, `safe` or `healthy`, because a check cannot know that. It never says `hacker`, `finding`, `vulnerability` or `issue`.
*   A technical word with a plain one is refused, such as `daemon` or `config`.
*   A term such as `root` comes with its explanation. The list `TERMS` gives the terms and the words that explain them. When `problem`, `problem_one` or `means` has the term, `means` explains it. When only `why` has it, `why` can explain it too. If your text needs another term, add it to the list.

A program cannot tell whether a text is true or clear. So each text has a review in these steps:

1.  The writer names, for each sentence, the lines of the check that it comes from.
2.  A reviewer who knows Linux compares each sentence with what the check reads.
3.  A reader without that knowledge says in their own words what is wrong and what can happen. A wrong answer sends the text back.
4.  The owner reads the texts of the SSH checks and sets the tone. The other areas do not have this step.

Record each step in the review records of the task. Give the person, the date and the result. Write `open` for a step that nobody has done yet. If a text shows that a check is wrong, open a task for it. Never change the check in the same pull request.

## Map a check to a benchmark

A mapping file lists every rule of one version of a DISA STIG or a CIS Benchmark, with the checks that cover each rule. The files go into `checks-library/mapping/`. The library has none yet. "Mapping files" in [docs/designs/check_library_profiles.md](docs/designs/check_library_profiles.md) gives the format. To start the mapping of a new STIG, run `seawall-library import-stig`, as [crates/library-tool/README.md](crates/library-tool/README.md) says. It lists every rule as `unreviewed`.

1.  In each mapping of a release that the check runs on, find the rules that the check covers. Add the check id to `checks` of each of these items.
2.  Set the `status` of each item that you changed:
    *   `detected-and-fixable`: the helper performs the fix of every check in `checks`.
    *   `detected`: at least one of these checks is human-only, or has a step that the helper does not perform yet.
3.  When the checks cover only a part of the rule, say in `note` which part they leave out. Do this for both statuses, because no test can find a missing note there. The statuses `manual`, `not-covered` and `not-applicable` always need a note.
4.  When no mapping lists the check, look for its rule in the benchmarks. Then mark the check in its area file:
    *   When no benchmark has the check, write `refs = "none"` and give the reason in `refs_reason`.
    *   When a CIS benchmark has the check, write `refs = "cis-pending"`. If the check id is not in [checks-library/cis-pending.txt](checks-library/cis-pending.txt) yet, add it at its sorted place in the same change. The id needs a row in [docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md).
    *   When the library has a CIS mapping for a release that the check runs on, write no `cis-pending` and no line. A check can run on two releases when only one of them has a CIS mapping. If no item lists such a check, it has no mark until the CIS mapping of the other release lists it. Settle this case before the library gets the rule that every check has a mapping or a mark.
    *   When only a STIG has the check and the library has no mapping of that STIG yet, write no mark.
5.  When you add a check with a mark to a mapping, remove the mark. The tests refuse a check that has both. So a check with a STIG item has no mark, also when a CIS benchmark has the check. While no CIS mapping exists for a release that it runs on, such a check still gets its line in `cis-pending.txt`.
6.  When you add a CIS mapping, remove the mark `cis-pending` and the line of each check that runs on its release. When no line is left, delete `cis-pending.txt` and its test.
7.  Run the tests:

    ```sh
    cargo test -p checks --locked
    ```

The tests compute the status from the checks and compare it with the file. They also refuse a check that does not exist or does not run on the release of the benchmark.

The tests also compare `cis-pending.txt` with the marks. A check has the mark `cis-pending` exactly when the list names it and no mapping item lists it. When a check runs on the release of a CIS mapping, the tests refuse its mark and its line. In the list, they also refuse:

*   An id without a row in the catalogue
*   An id that is in the list twice, or out of order
*   A line that holds anything but an id
*   A last line without a line end

Another rule says that every check has a mapping or a mark, and that no item is `unreviewed`. It is not on yet for the library.

These rules hold for each mapping, of a STIG and of CIS:

*   Never copy text of a benchmark into any field: no title, no description, and no check or fix text. Write each note in your own words. The tests refuse an unknown key, but they cannot tell where the words of a note come from.
*   Write "checks mapped to" a benchmark. Never write that a server or Seawall is "compliant" with it.
*   Never add a CIS mapping file before the owner has recorded the answer of CIS.
*   When you change a check, its plant or a built fix, update the mapping in the same change. Look at the status, the checks and the note of each item that lists the check.

## Add a reader

A reader turns text or bytes of a server, such as the output of `nft`, into a value. A server can send anything, and a reader that skips a line hides a finding. So each reader has fixtures with recorded text or bytes, and tests on generated input.

1.  Add the module and its fixtures. A reader of a fact goes into `crates/protocol/src/parse/`, and its fixtures into a folder of `crates/protocol/tests/fixtures/`. "Fixture secrets" of [docs/designs/check_library.md](docs/designs/check_library.md) gives the form of a secret in a fixture.
2.  Add a test to `generated_tests.rs` of the crate that edits the fixtures. `edited_ss` in [crates/protocol/tests/generated_tests.rs](crates/protocol/tests/generated_tests.rs) is a short example. When the reader has no fixture folder, write the texts into the test. Call the reader through `read` of [crates/generated-input](crates/generated-input/README.md), which checks its time, its memory and that it gives one result.
3.  Add a test that builds the text from values that it knows. It checks that no built line is lost: the value has the line, or the read is an error. `pam_every_rule_is_in_the_stack` is an example.
4.  Run the tests with more inputs and another seed:

    ```sh
    PROPTEST_CASES=100000 PROPTEST_RNG_SEED=2 cargo test --release --locked -p protocol --test it generated_tests::
    ```

    The generated tests of the RPM database reader are in `rpmdb_tests.rs`, so run them with `--test it rpmdb_tests::`.

5.  When a run fails, it prints the smallest input that it found. When that input makes Seawall report a weak server as safe, it is a security flaw. Report it as [SECURITY.md](SECURITY.md) says, before you publish anything. For any other fault, make a small fixture from the input and a normal test beside the other tests of the reader. Then fix the reader.

## Leave a shell test out when nothing that it tests changed

`scripts/check.sh` runs every shell test of `scripts/tests/`. A test that takes long and reads few files can name them in one comment line near its top:

```text
# check.sh runs this test when one of these changes: range/up.sh range/domain/
```

1.  Write the paths with a space between them. A path that ends in `/` is a folder.
2.  Name every file of the repository that the test runs or reads. When a path is missing from the line, a change to that file does not start the test.
3.  When you rename a file, change the line too. A path that does not exist fails the step `shell-tests`.

`scripts/check.sh` compares your branch and your working tree with `origin/main`. When no named path differs, it prints `SKIP shell-tests (<test>)`. The result stays a clean PASS. A change to the test itself, `scripts/check.sh`, `scripts/lib/`, `scripts/tests/lib/` or `.github/workflows/` always runs the test.

To run every step and every test, as the merge queue does:

```sh
SEAWALL_CHECK_SELECT=false scripts/check.sh
```

To run some of these tests in their full size too, as the daily run does:

```sh
SEAWALL_CHECK_ALL=true scripts/check.sh
```

## Add a test file

The files of `tests/` of a crate are modules of one test program, `tests/it/main.rs`. Cargo links each test program on its own, so one program for each file makes the build of the tests much slower. A crate with a single test file needs no `it`.

1.  Write the file `crates/<crate>/tests/<name>.rs`.
2.  Add it to `tests/it/main.rs` of the crate:

    ```rust
    #[path = "../<name>.rs"]
    mod <name>;
    ```

    Without these lines, cargo leaves the file out and says nothing. The test `each_test_file_is_in_one_test_program` of [crates/xtask/src/test_files.rs](crates/xtask/src/test_files.rs) then fails.
3.  Load a module that two files share, such as `tests/common/mod.rs`, once in `tests/it/main.rs`, and write `use crate::common;` in the files. A second copy has counters of its own, so two tests can get the same temporary folder.
4.  When you add the second test file of a crate, make `tests/it/main.rs`. Set `autotests = false` in `Cargo.toml`, and add the entry `[[test]]` with the name `it` and the path, as in [crates/evidence/Cargo.toml](crates/evidence/Cargo.toml).
5.  Run the tests of one file with `cargo test --locked -p <crate> --test it <name>::`.

The tests of a program run at the same time in one process. So a test must not change what the process shares, such as its environment, its current folder, its umask or its panic hook. Start a child process for that. When that is not possible, give the file a program of its own with an entry `[[test]]`, and write the reason above the entry.

Two files have a program of their own for another reason: `names_tests.rs` of `protocol` and `policy_use.rs` of `domain` read the source of every crate. So `scripts/check.sh` runs them for a change of any crate, and leaves out the other tests of the two crates.

## A file that a crate reads

`scripts/check.sh` runs only the Rust tests that your change can affect. It knows which crates depend on each other. The table `READS` in [crates/xtask/src/check_plan.rs](crates/xtask/src/check_plan.rs) names the files that a crate reads outside its own folder.

A Markdown file in the folder of a crate counts only when a row names it.

When your crate reads a new file outside its folder, add the path to a row of the table:

1.  When the product code or the build script reads the file, use the kind `Shipped`. A change to the file then runs the tests of the crate and of each crate that depends on it.
2.  When only tests read the file, use the kind `Tests` with the names of the test programs. `it` is the program with the files of `tests/` ("Add a test file" below). In a crate with one test file, the program has the name of that file without `.rs`. The unit tests have the name of the library or of the program, with `_` for `-`. An empty list means every test of the crate.
3.  End the path of a folder with `/`.
4.  Run the test that compares the table with the code:

    ```sh
    cargo test --locked -p xtask each_file_that_a_crate_reads_has_a_rule
    ```

The test finds a path that stands in one string. It cannot find a path that the code puts together from parts, such as a loop over `crates/`. Add the row for such a path yourself. If it is missing, the pull request can pass without the test, and the merge queue runs it.

A changed file that no rule names runs everything. The output then has a line that starts with `check.sh: runs everything:`.

The rules that pick the range cases of a pull request are in [crates/xtask/src/range_plan.rs](crates/xtask/src/range_plan.rs). When a range case, or a program that it uses, reads a new file, run the tests of these rules:

```sh
cargo test --locked -p xtask range_plan
```

The tests name each file without a rule.

When you add a range case, add it to a part in the table `range_parts` of [scripts/check-integration.sh](scripts/check-integration.sh). That script is a gate file, so the owner must accept the change.

## Reuse of a pass

After a clean PASS, `scripts/check.sh` stores the pass in the git folder of your clone. When you run the script again on the same commit, or push it, the script reuses the pass. It prints this line:

```text
check.sh: reuses the pass of 2026-12-26T12:00:00Z, SEAWALL_CHECK_FRESH=true runs the checks again
```

A reused pass runs only the tool check and the steps `helper-sums-untracked`, `gitleaks` and `docs`. These steps keep a secret or a private detail on your machine. The last line is the same `check.sh: PASS <sha>`. The results of the other steps can be up to 24 hours old. Some of them can change without a commit, because `deny`, for example, reads a database of advisories.

The script runs the checks again in these cases:

*   The tree has a change or an untracked file. A file that Git ignores does not count, but `gitleaks` still reads it.
*   The commit, its merge base with `origin/main`, the system or the version of a tool differs from the stored pass.
*   You ask for another size of the run with `SEAWALL_CHECK_SELECT` or `SEAWALL_CHECK_ALL`. A pass of the default run never counts for a run of everything.
*   The clone has no `origin/main`, or a tool prints no version.
*   The pass is older than 24 hours, or the script cannot read it.
*   A run with the same commit and the same values as the stored pass failed. That run removed the pass of every size. A failed run with `CI` set leaves the pass. A failed run on a tree with a change leaves it too, and so does a run that ends with `check.sh: FAIL tools`.
*   `CI` is set. A run in CI stores no pass.

To run the checks again on a commit that already passed:

```sh
SEAWALL_CHECK_FRESH=true scripts/check.sh
```

## Scheduled jobs

| Workflow | When | What it does | On a failure |
| --- | --- | --- | --- |
| [advisory-feeds.yml](.github/workflows/advisory-feeds.yml) | Monday, 05:23 UTC | Downloads the live security feeds of Debian and Ubuntu, converts them with `seawall-fetch`, and prints the number of entries and the file size of each release | Opens the issue "Advisory feed changed", or adds a comment to the open one |
| [daily.yml](.github/workflows/daily.yml) | Every day, 03:41 UTC | Runs `scripts/check.sh` and the range tests in full, with the tests that a pull request leaves out. It also runs the four jobs of [copies.yml](.github/workflows/copies.yml). It builds nothing on macOS | GitHub sends a mail to the person who last changed the time of the schedule |
| [range-disks.yml](.github/workflows/range-disks.yml) | Every day, 05:23 UTC, and each push to `main` | Makes the prepared disks of the range machines, tests them and saves them in the cache, when the cache has none for the current files | GitHub sends a mail. The range tests go on with the full setup of the machines |
| [drift.yml](.github/workflows/drift.yml) | Wednesday, 12:17 UTC | Starts the default machines from the newest daily cloud images, and compares the state of every check with [checks-library/expected/](checks-library/expected/) | Opens the issue "Distribution drift", or adds a comment to the open one |

No pull request waits for a scheduled job. `advisory-feeds.yml` and `drift.yml` never close their issues. Close an issue by hand after the fix, so that the next failure opens a new one.

A failure before the conversion of the feeds, such as a failed build, opens the issue too. The issue then has no error lines and says so. The same holds for `drift.yml` and a failure before the start of the machines.

The issue "Distribution drift" names the build of each image, and each check whose state differs. If a check reads the new image wrongly, fix the check. If the distribution changed a default, wait until a release build of the image has the change. Then move the pin ([range/README.md](range/README.md), "Move a pin") and write the expected files again with `--bless-expected`, in one pull request.

To start a job by hand, run this command:

```sh
gh workflow run advisory-feeds.yml
```

For the daily run, use `daily.yml` as the name. For the comparison with the newest images, use `drift.yml`. For the four jobs of `copies.yml` alone, use that name. Two run the witness of [range/README.md](range/README.md), "The witness", with and without `/dev/kvm`. The other two run the range case `copy-shelf`. To test a branch in full, add `--ref <branch>`.

You can also select "Run workflow" on the page of the workflow in the Actions tab. A run of `advisory-feeds.yml` or `drift.yml` on a branch other than `main` writes no issue, and neither does a run that you cancel.

GitHub turns off the scheduled workflows of a public repository after 60 days without activity in the repository. To turn a workflow on again, run this command:

```sh
gh workflow enable <file name>
```

You can also select "Enable workflow" on the page of the workflow in the Actions tab.

## Releases

The owner makes a release. A release is a version tag `vX.Y.Z` and the GitHub release that [.github/workflows/release.yml](.github/workflows/release.yml) publishes for it.

1.  A release task comes first. It runs as every other task and merges through the process.
    *   It adds or updates the version line of [docs/install.md](docs/install.md): one line that names the release tag to check out. The first release task adds this line.
    *   It runs `cargo run --locked -p data-tool -- providers` and commits the new provider list. Read the diff of [checks-library/providers/](checks-library/README.md#provider-files) first, because the list decides which addresses count as third party.
    *   It runs `cargo run --locked -p xtask -- helper-build` after its last change to an input of the helper. Then it copies `helper/SHA256SUMS` to `helper/SHA256SUMS.release`. This file holds the reviewed value of the release. Between releases, `main` holds no reviewed value for its helper.
    *   It compares the new `helper/SHA256SUMS.release` with the output of `git show <last tag>:helper/SHA256SUMS.release`, the lines of the last release. When they differ, it replaces the content of `helper/SHA256SUMS.previous` with that output.
    *   At the first release, no earlier tag exists. `helper/SHA256SUMS.previous` stays empty.
2.  Create a lightweight tag `vX.Y.Z` on a commit of `main` whose helper inputs are those of the release task. The merge commit of the task is one. After a later change to an input, the workflow refuses the tag. Push it from a clean checkout of that commit. The pre-push hook refuses any ref other than the checked-out `HEAD`, and it runs `scripts/check.sh`.
3.  The workflow checks that the tagged commit is on `main`. It rebuilds both helpers on Linux and on macOS, and compares each build with `helper/SHA256SUMS.release`. The two build jobs have no write token. The job `publish`, which runs no build, compares both results again and holds the write token. It publishes the release only when they match, with both helpers of the Linux build, `helper/SHA256SUMS.release` under the name `SHA256SUMS`, and `helper/SHA256SUMS.previous`. GitHub refuses an empty file. While `helper/SHA256SUMS.previous` is empty, the release leaves it out, and its notes say so. A failed check publishes nothing.
4.  The job `daily` runs `scripts/check.sh`, the range tests in full and the four jobs of `copies.yml` on the tagged commit.
5.  When the job `build-macos` or `daily` does not pass, nothing is published. The job `not-published` then fails and gives each reason in the summary of the run. When `daily` did not pass, read the logs of the jobs whose names start with `daily`. The result of `build-macos` is one of these:
    *   `abandoned` means that no macOS machine took the job. The run shows the job as cancelled.
    *   `cancelled` means that no macOS machine took the job, that the job reached its time limit, or that a person cancelled the run. When `build-macos` has a log, read it first.
    *   `failure` means that the macOS build failed or gave other checksums. Read the log of `build-macos`.
    *   To run the failed jobs again, run `gh run rerun <run id> --failed`. When the run ends, make sure with `gh release view <tag>` that the release exists.
    *   The helpers of the Linux build stay for 7 days. After that, rerun all jobs with `gh run rerun <run id>`. GitHub allows no rerun more than 30 days after the first run.
6.  When an upload fails, the workflow can leave a draft release behind. A rerun then fails, because the release exists. Delete the draft with `gh release delete <tag>`, keep the tag, and rerun the job.

An operator checks the binaries of a release as [helper/install.md](helper/install.md), "Rebuild and compare", says.

## Security flaws

Report a security flaw as [SECURITY.md](SECURITY.md) says. Never open a pull request for it.
