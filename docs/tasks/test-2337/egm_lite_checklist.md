# Checklist: M1-A checks crate: load and validate check files

Macro task: 01a28990-2db0-7295-8520-210b9faa2a86
Task id: test-2337
Branch: task/test-2337
Review baseline: 1139f107eac7e8682faf0d1882731d46e3a92da4
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Check files", "Closed lists", "The helper" (the command forms of `apply`, the parameter rules and the `inspect` argument forms), "Dependencies" (the `toml` and `serde` rows and the crate order) and "Detailed Implementation Plan", "4. `crates/checks/` and `checks-library/` (M1)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions)

## Goal

Add the library crate `crates/checks`. It loads a check file and refuses one that breaks the format. It turns the value of a fact into a state: `clean`, `finding` or `check_failed`. It builds a plan from a finding: the step type and its parameters, and the health checks. The fact names, the step types and the account list live in one place in the crate, and a test compares them with `helper/seawall-helper` and with "Closed lists" of the design.

## Dependency

None. The helper (M0-F, M0-G and their follow-ups) and the gateway's fact reader are on `main` at the review baseline 1139f10, where the branch starts. The four check files of `checks-library/` are another M1 task. This crate only defines and checks their format.

## Check file format

The format that this task fixes. "Check files" of the design gets the same text in a shorter form.

```toml example
id = "management-port-public"
class = "reversible"
health = ["ssh_reconnect", "tcp_connect"]

[detect]
fact = "listening"
arguments = ["22", "3306"]
finding = "non-local firewall=allowed"

[fix]
step = "firewall_restrict_port"
allowed = "10.0.0.0/8,fd00::/8"
```

*   Top level: `id`, `class`, `detect`, and `fix` and `health` for class `reversible` only. Any other key, at any level, is refused (`deny_unknown_fields`).
*   `id` matches `^[a-z0-9][a-z0-9-]{0,63}$`. `load` also refuses a file whose name is not `<id>.toml`.
*   `class` is `reversible` or `human-only`.
*   `detect.fact` is one of the six facts of the closed list. `detect.arguments` is required, with 1 to 64 entries, for a fact that takes an argument (`account_state`, `listening`, `package_version`), each in the helper's `inspect` form for that fact and all distinct, and refused for a fact that takes none. Each argument is one fact read.
*   `detect.finding` is the value that counts as a finding. It must be a value that the fact can print: one of `enabled`, `disabled` for `ssh_password_login`, one of `absent`, `locked`, `unlocked` for `account_state`, one of the five `listening` values, 64 lower-case hex digits for `helper_checksum`, `none` or one plan id for `pending` (a plan id finding matches when any line of the value equals it, and `none` matches only exactly).
*   `package_version` is the one fact whose finding is not an exact value: a package is a finding when its version is below a fixed version. Its `detect` has no `finding` and no `arguments`, and holds `below`, a table from package name to fixed version, 1 to 64 entries. The package names are the arguments. A fixed version is a Debian version (`[epoch:]upstream[-revision]`) and is checked for that form. The value `not-installed` is `clean`.
*   `fix.step` is one of the three step types. Its parameters follow the command forms of `apply`:
    *   `ssh_disable_password_login` takes none, and needs `detect.fact = "ssh_password_login"` with the finding `enabled`.
    *   `account_lock` takes none in the file: its account name is the argument of the finding. It needs `detect.fact = "account_state"` with the finding `unlocked`, and every argument must be in the helper's account list and not `root`, `seawall-read` or `seawall-write`.
    *   `firewall_restrict_port` takes `allowed`, a list of allowed addresses one TOML string in the helper's comma-separated form, checked with the helper's rules (1 to 16 entries, standard form, prefix length 1 or more, no host bits set). An empty entry, a trailing comma and a blank are refused. Its port is the argument of the finding. It needs `detect.fact = "listening"` with the finding `non-local firewall=allowed` or `non-local firewall=restricted`.
    *   A finding that the step does not repair is refused with `BadFinding` (`StepType::repairs`).
*   `health` is a list of 1 or more distinct health types: `ssh_reconnect`, and `tcp_connect`, whose port is the port of the finding, so it needs `detect.fact = "listening"`.
*   A `human-only` file with `fix` or `health` is refused. A `reversible` file without `fix` or without `health` is refused.

## Change targets

- [x] [Cargo.toml](../../../Cargo.toml) (modify): add `"crates/checks"` to the workspace members, first, in sorted order.
- [x] [Cargo.lock](../../../Cargo.lock) (modify): the new package `checks`, made by the first build. `toml` and `serde` are already in the lock at their newest releases, so no other package changes.
- [x] crates/checks/Cargo.toml (create): package `checks`, version `0.0.0`, `publish = false`, the workspace `edition`, `license` and `rust-version`, as `crates/evidence/Cargo.toml` does. Dependencies at the design's pins, which `cargo search` gave as the newest stable releases on 2026-12-18: `serde = { version = "1.0.230", features = ["derive"] }` and `toml = { version = "1.2.3", default-features = false, features = ["std", "parse", "serde"] }`. No other dependency.
- [x] crates/checks/src/lib.rs (create), the public API of the crate:
    *   `FACTS` (the six facts), `STEP_TYPES` (the three step types), `HEALTH_TYPES` (`ssh_reconnect`, `tcp_connect`) and `ACCOUNTS` (the helper's seven accounts): the one list of each, as `pub const` arrays of `&str`, in the order of "Closed lists".
    *   `CheckFile` (`id`, `class`, `detect`, `fix`, `health`), `Class`, `Detect`, `Fix` and `Health`, the checked form of a file. `parse(text: &str) -> Result<CheckFile, FormatError>` parses and validates TOML text, and `load(path: &Path) -> Result<CheckFile, FormatError>` reads a file, calls `parse` and checks the file name. `FormatError` is an enum with one variant for each kind of refusal (read, TOML syntax or unknown key, bad id, file name, unknown fact, bad or repeated argument, bad finding value, bad fixed version, unknown step type, step that does not fit the fact, bad parameter, missing fix, missing health, fix or health on a human-only file, unknown health type), each with a message that names the key.
    *   `State` (`Clean`, `Finding`, `CheckFailed`) with `as_str` giving `clean`, `finding` and `check_failed`. `CheckFile::state(&self, argument: Option<&str>, value: Result<&str, ReadFailed>) -> State`: `ReadFailed` is a public unit struct of the crate. A failed read is `CheckFailed`. A value that the fact cannot print (the forms of the `detect.finding` bullet above, and for `package_version` a Debian version or `not-installed`) is `CheckFailed`, because the helper never guesses and an odd value means the read failed. Otherwise `Finding` when the value equals `detect.finding` (for a `pending` plan id finding, when any line of the value equals it), or for `package_version` when the installed version compares below the fixed version of that package, and `Clean` else. An argument that is not one of the file's arguments is `CheckFailed`, and so are `Some(argument)` on a fact that takes none and `None` on a fact that needs one. For `pending`, a value of several lines is valid when each line is a plan id and the lines are sorted and distinct.
    *   The Debian version comparison of `deb-version(7)` (epoch, then upstream version, then revision, each compared by the dpkg ordering in which `~` sorts before everything, letters before other characters, and digit runs as numbers), in a private function with unit tests: `1.0~rc1 < 1.0`, `1:0.9 > 2.0`, `1.0-1 < 1.0-2`, `2.30 > 2.4`, `1.0 = 1.0`.
    *   `Plan` (`check_id`, `step`, `parameters: Vec<String>`, `health: Vec<HealthCheck>`) and `HealthCheck` (`SshReconnect`, `TcpConnect(u16)`). `CheckFile::plan(&self, argument: Option<&str>) -> Option<Plan>` builds the plan for a finding: `None` for a human-only file, for an argument that is not one of the file's arguments and for `None` on `account_lock` or `firewall_restrict_port`, so that it never builds an `apply` command for an account or port that the file does not list, and the words after the step type of the `apply` command form otherwise (none, the account name, or the port and the allowed addresses). The plan id and the guard delay are not part of it: the gateway adds them in M2. `StepType::reachability_affecting` says which steps need a guard delay (`ssh_disable_password_login`, `firewall_restrict_port`).
    *   The forms of the helper, in private functions: account name `^[a-z_][a-z0-9_-]{0,31}$`, port 1 to 65535 with no leading zero, package name `^[a-z0-9][a-z0-9+.-]+$`, plan id `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$` (for `pending` values), and the allowed-address rules of "The helper", with unit tests for each refused form of `helper/tests/refused_input.sh` that applies to a parameter.
- [x] crates/checks/tests/format_tests.rs (create), tests through the public API with check files written as strings and, for `load`, in a temporary folder under `std::env::temp_dir()` that the test removes:
    *   The acceptance cases: unknown fact, unknown step type, missing fix on a reversible file, fix present on a human-only file. Each asserts the `FormatError` variant.
    *   Also: missing health on a reversible file, health on a human-only file, unknown key, unknown class, unknown health type, an argument on a fact with none and no argument on a fact that needs one, a bad argument form, a repeated argument (`arguments = ["22", "22"]`), a finding value the fact cannot print, a step that does not fit the fact, an account outside the list and `root`, a bad address list, a bad fixed version, `tcp_connect` without `listening`, a file name that differs from the id, `plan` with an argument that the file does not list and `plan(None)` on `firewall_restrict_port`, both `None`. One valid file for each row of the table in "Check files" loads, and its plan has the step words of the `apply` command form.
    *   States: a failed read and an unexpected value give `check_failed`. The finding value gives `finding`, and another valid value `clean`. For `package_version`: below gives `finding`, equal and above give `clean`, `not-installed` gives `clean`.
    *   The one list: the test reads `helper/seawall-helper` from `CARGO_MANIFEST_DIR` and takes the fact names from the arms of the `case $fact in` block of `run_fact()`, one fact per arm in the form `(name)`, the step types from the arms of `check_step()` and the accounts from the `return 0` arm of `check_account()`, and asserts that each equals `FACTS`, `STEP_TYPES` and `ACCOUNTS` as sets. It reads "Closed lists" of `docs/designs/seawall.md`. In each of the Facts, Step types and Health types bullets, it cuts the text at "The firewall part", takes each back-quoted text that matches `^[a-z_]+( <[a-z ]+>)*$`, comes right after "** ", ": " or ". " and is followed by " (", "." or the end of the line, and keeps its first word. It asserts that these, and the back-quoted accounts of the accounts bullet, equal the crate's lists. It reads `FACTS` of `crates/gateway/src/read.rs` as text and asserts the same six names. A rename in any of the four places fails the test.
- [x] crates/checks/README.md (create): what the crate does, its files, its test command `cargo test -p checks --locked`, the design sections it implements, and a link to the format in "Check files". Same layout as `crates/evidence/README.md`.
- [x] [crates/README.md](../../../crates/README.md) (modify, rule 18): a row for `checks/` (Library, "Check files: load, validate, state and plan", "Check files" and "4. `crates/checks/`"), and "the three crates" becomes "the four crates" in the Test section.
- [x] [llms.txt](../../../llms.txt) (modify, rule 18): a line for `crates/checks/README.md`, and "its three crates" becomes "its four crates".
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "Check files" gets the keys of the format above in a short list: `detect.arguments`, `detect.below` for `package_version`, the parameters of each step type and where the account name and the port come from, `tcp_connect` taking the port of the finding, and the refusals, with the same wording for `allowed` as the format above. "4. `crates/checks/`" names `crates/checks/README.md`. In "Dependencies", the `serde` row says the `derive` feature is for the scope file and the check files. No other section changes.
- [x] [docs/dependencies.md](../../dependencies.md) (modify, rule 18): add `checks` to the "Used by" cells of `serde` and `toml`. The version cells stay as they are: `cargo search` on 2026-12-18 gives `serde` 1.0.230 and `toml` 1.2.3+spec-1.1.0, which match the pins and `Cargo.lock`.
- [x] Section "Writing audit" of this checklist (fill during exec): `crates/checks/README.md`, `crates/README.md`, `llms.txt` and `docs/dependencies.md` are user-facing, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill.
- [x] Run `cargo fmt --all --check`, `cargo clippy -p checks --all-targets --locked -- -D warnings`, `cargo test -p checks --locked` and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p checks --locked`: the unit tests in `src/lib.rs` and `tests/format_tests.rs` above.
*   The one-list test fails when a fact is renamed in a copy of the helper text: checked once during exec by changing the string in the test input, not the helper, and recorded here. The same check is run and recorded for the design text and for the text of `crates/gateway/src/read.rs`.
*   Rename check, done in exec and kept as assertions in `tests/format_tests.rs`: renaming `(listening)`, the `account_lock)` arm and `pi` in a copy of the helper text, `pending`, `account_lock` and `ssh_reconnect` and `guest` in a copy of the design bullets, and `helper_checksum` in a copy of `crates/gateway/src/read.rs` each makes the extracted set differ from the crate list.
*   No range test: M1's range runs of the four check files are later tasks, which use this crate.

## Pre-review exclusions

*   `crates/gateway/src/read.rs` keeps its own `FACTS` in this task, because the task's file list leaves the gateway out. The test above holds it equal to the crate's list. The M1 gateway task, which adds the checks to the gateway, replaces it with `checks::FACTS`.
*   The four files of `checks-library/` are another M1 task. Their contents (which accounts, ports and packages) are not decided here.
*   The plan id, the guard delay, running the plan and the health checks themselves are M2 (`crates/executor/` and the gateway).
*   `scripts/check.sh` gets no new step: `cargo test --workspace` already runs the new tests.

Spec review: required

## Handoff

*   Step done: triage of diff review round 2 (fix-diff), Final verdict: LGTM. P2 fixed in this checklist, P3 in followups.md.
*   Last reviewed head: b11eb89ea380a81359823a9f4583dbc189327573. Only the records folder changed after it.
*   Next step: code-review tail step.
*   Files to read: docs/tasks/test-2337/diff-review.md "## Round 2 (fix-diff)", docs/tasks/test-2337/code-review.md.

## Code-review fixes

*   [1] FIXED: `check_fix` in `crates/checks/src/lib.rs` refuses with `BadFinding` a `detect.finding` that the step does not repair (`StepType::repairs`): `enabled` for `ssh_disable_password_login`, `unlocked` for `account_lock`, `non-local firewall=allowed` or `non-local firewall=restricted` for `firewall_restrict_port`. Test: `finding_the_step_does_not_repair` in `tests/format_tests.rs`. Rule added to "Check files" in `docs/designs/seawall.md`.
*   [2] FIXED: `CheckFile::state` matches a `pending` plan id finding against each line of the value, and `none` stays an exact match. `pending_states` now asserts `p1\np2` and `p0\np1` are `Finding` and `p0\np2` is `Clean`. The `detect.finding` bullet of "Check files" in the design says so.

## Writing audit

*   `crates/checks/README.md` (new):
    *   better-writing: the second bullet of "Files" had a sentence of about 30 words, over the 22-word limit for a concept page. Split into two sentences.
    *   no-ai-slop: detect found one finding, the trailing "here" in "The tool keeps one copy of each list, here." Edited the sentence.
    *   humanizer: the first paragraph had six sentences, over the four-sentence limit, so the design-section sentences became their own paragraph. The sentence about the one copy of each list contradicted the paragraph on the gateway's own `FACTS`, so it was removed.
*   `crates/README.md` (one table row, "three" to "four"):
    *   better-writing: no finding.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.
*   `llms.txt` (one line, "three" to "four"):
    *   better-writing: no finding.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.
*   `docs/dependencies.md` (`checks` in two "Used by" cells):
    *   better-writing: no finding.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
