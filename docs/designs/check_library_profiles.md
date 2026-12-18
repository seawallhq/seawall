# Check library: custom profiles, exceptions, mappings and coverage

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revision 3
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs how a defender builds a custom profile, how an approver accepts a finding on one target, how each check maps to DISA STIG and CIS Benchmark identifiers, and how Seawall publishes its coverage of each benchmark. It is one of three documents of the second slice of Seawall. The shared decisions are in [check_library.md](check_library.md) ("the core document" below): the check format, the built-in profiles `baseline` and `strict`, the exit codes, the record version, the range, the milestone order and the shared files. This document defines milestone CL6.

## Vocabulary

*   **Custom profile:** a named profile built from `baseline` or `strict` by adding and removing check ids.
*   **Exception:** an approver's record that given items of a finding of one check on one target are accepted, with a reason and an expiry date.
*   **Item key:** the `key` of a `FindingItem` (core document, CL2 API): the account, path, port, package or unit of one result. A check with one value and no items has the item key `""`.
*   **Benchmark:** one published version of one CIS Benchmark or DISA STIG for one distribution release.
*   **Recommendation:** one numbered item of a benchmark: a CIS recommendation or a STIG rule.
*   **Mapping file:** the file that lists every recommendation of one benchmark by identifier, with Seawall's status for it and the checks that cover it.
*   **Covered:** a recommendation whose status is `detected` or `detected-and-fixable`. The document uses the word in this sense only.

## The Problem

A defender's auditor asks for a benchmark at a level. The defender needs to run the matching set of checks, see the result per benchmark identifier, and explain each deviation that the site accepts on purpose, such as forwarding on a router. A number of how much of the benchmark the tool covers decides whether the defender trusts it.

Two constraints shape the answer. CIS Benchmark text is copyrighted, and its license does not fit an Apache-2.0 repository. And a coverage number is easy to inflate: a check that maps to a recommendation can test only part of it, and a check that never ran on a real machine can fail.

## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| PG1 Custom profiles | A target runs `baseline`, `strict` or a custom profile built from them. | Custom profile files. | A custom profile cannot add a check that the library does not have. |
| PG2 Exceptions | An approver accepts given items of a finding on one target, with a reason and an expiry date. The record keeps the finding and the exception side by side, and a new item is a finding again. | The `exception` record kind. | An exception is a record, not a fix. |
| PG3 Traceable | Each check lists, through the mapping files, the identifiers it covers, and each recommendation has a status. | Mapping files with identifiers only. | Seawall's reading of each recommendation. |
| PG4 An honest coverage number | Seawall publishes, per benchmark, the counts of every status and the share of covered recommendations whose checks are planted on the range. | `docs/coverage.md`, generated and checked in CI. | The counts are Seawall's reading. |

### Coverage targets

At the end of CL8: at least 75% of the applicable rules of the DISA Ubuntu 24.04 STIG covered. Once CIS has agreed: at least 90% of the automated recommendations of the CIS Ubuntu 24.04 LTS Benchmark at Level 1 Server covered, and at least 80% at Level 2 Server, with the same targets for the CIS Debian benchmark that CL2 names. At least half of what is covered is `detected-and-fixable`. These are owner decisions (A1 in the core document): fixes are added until the targets are met, and a target is lowered only where a fix cannot be made safe, with the reason recorded in this section by the owner.

## Non-Goals

*   No CIS text in the repository or in the tool's output: no recommendation titles, descriptions, rationales, audit or remediation procedures, default values or profile texts.
*   No claim that a target is compliant with a benchmark, and no claim of CIS certification. Output and documents say "checks mapped to" and the identifiers.
*   No exception for a whole fleet. An exception names one target and one check.
*   No SCAP or XCCDF results (core document, "Future Improvements").

## Open Questions

### Decided on 2026-12-18

The decision record is in [check_library.md](check_library.md), "Open Questions".

*   **Q4.** Identifiers only, in Seawall's own wording, and never "compliant". The owner asks CIS in writing before CIS coverage is published.
*   **Q8.** The finding stays a finding, with the exception attached.
*   **O5.** Until CIS agrees in writing, only STIG coverage is published. The CIS mapping files and the CIS columns of `docs/coverage.md` are generated only after the owner records CIS's answer.

### Assumptions

*   **PA1.** CIS publishes its Benchmark documents under a Creative Commons Attribution-NonCommercial-ShareAlike 4.0 license and its own terms of use. Not checked against the current terms. The letter of Q4 settles what applies.
*   **PA2.** DISA publishes a STIG for Ubuntu 24.04 LTS and none for Debian. STIGs are works of the US government and can be quoted. CL2 checks both on DISA's public list.
*   **PA3.** CIS publishes a benchmark for Ubuntu 24.04 LTS and one for Debian. If none exists for Debian 13, the Debian mapping uses the newest Debian benchmark and `docs/coverage.md` says so. CL2.

## Critical User Journeys (CUJs)

### CUJ 1: Accept a finding on one target

*   **Given**: A finding of `kmod-usb-storage-disabled` on a target that takes backups to USB disks.
*   **When**: An approver runs `seawall exception add backup1 kmod-usb-storage-disabled --reason "nightly backup to USB disk" --expires 2027-06-30`.
*   **Then**: The record has an `exception` line with the approver's user, the item keys of the current finding, the reason and the expiry date. Later `check` lines of that check on that target keep the state `finding` and carry `exception`, the `seq` of the exception line. `check`, `status` and `report` count the line as accepted while every item is covered. After the expiry date, it counts as a finding again. An operator who is not an approver gets `not_allowed`.

### CUJ 2: A new item under an exception

*   **Given**: An exception on `scans-unowned-files` for the two unowned files of a restored backup.
*   **When**: A third unowned file appears, and the next run finds it.
*   **Then**: The check line carries the exception and lists the third item as not covered. The line counts as a finding, and `report` shows the new item.

### CUJ 3: Compare Seawall with the STIG

*   **Given**: A defender whose auditor uses the DISA Ubuntu 24.04 STIG.
*   **When**: The defender reads `docs/coverage.md` and runs `seawall report --benchmark stig-ubuntu-24.04-<version>`.
*   **Then**: `docs/coverage.md` gives the count of each status for that STIG version, the covered share, and the range plant share, and lists each identifier with its status, its checks and, for `not-covered` and `not-applicable`, the reason. The report lists, per target, each identifier with the current states of its checks.

### CUJ 4: A custom profile

*   **Given**: A container host, where forwarding must stay on.
*   **When**: The operator writes `/etc/seawall/profiles/containers.toml` with `base = "strict"` and `remove = ["sysctl-ipv4-forwarding-off"]`, and sets `profile = "containers"` for the target in the scope file.
*   **Then**: The next run checks the `strict` checks without that one, and each line records `profile: "containers"`. A name that is not a check id makes the profile invalid: the run writes one `check` line per check of the target's last valid profile with `check_failed` and `profile_invalid`, or, without one, a `refusal` line with `profile_invalid` for the target.

## Technical Plan (Architecture)

### Custom profiles

*   **File.** `<profiles_dir>/<name>.toml` (`profiles_dir` in the gateway's configuration file, default `/etc/seawall/profiles`, which `docs/install.md` creates with `install -d -m 0755`). The name matches `^[a-z0-9][a-z0-9-]{0,31}$` and is not `baseline` or `strict`. Keys: `base` (`baseline` or `strict`), `add` and `remove`, each a list of at most 512 check ids. Unknown keys make it invalid.
*   **API.** `crates/checks/src/profile.rs`: `pub struct CustomProfile { pub name: String, pub base: BuiltIn, pub add: BTreeSet<String>, pub remove: BTreeSet<String> }`, `parse_profile(name: &str, text: &str, library: &Library) -> Result<CustomProfile, ProfileError>` and `Library::resolve(&self, profile: &CustomProfile) -> Vec<&Check>`. `crates/gateway/src/profiles.rs`: `load_profiles(dir: &Path) -> BTreeMap<String, Result<CustomProfile, ProfileError>>`.
*   **Reading.** The gateway reads the folder at the start of each run, as it reads the scope file. Only files whose name ends in `.toml` are read. A missing folder means no custom profile. Each case has its own reason, written as `profile_invalid` with a detail, or `profile_unknown`:

| Case | Result for the targets that name the profile |
| --- | --- |
| No file of that name | `profile_unknown` |
| File over 64 KiB, not a regular file, not owned by root, or writable by group or others | `profile_invalid`, detail `file` |
| Not TOML, an unknown key, a bad name | `profile_invalid`, detail `form` |
| An id that the library does not have | `profile_invalid`, detail `unknown_check` and the id |
| An id in both `add` and `remove` | `profile_invalid`, detail `add_and_remove` |

A target whose profile is invalid or unknown is not checked in that run: its `run` line lists it with the reason, it gets no `check` lines, and the run exits 1. There is no fallback to an earlier profile, so a broken file is seen at once. An `add` of a check already in the base, or a `remove` of one that is not, changes nothing. `crates/gateway/src/scope.rs` accepts a custom name in the `profile` key.
*   **Requirements.** A check that a profile check `requires` is read even when the profile leaves it out, as the core document's "Check format" says.

### Exceptions

New gateway operations:

| Operation | Role | Request | Record and answer |
| --- | --- | --- | --- |
| `exception_add` | Approver | `target`, `check`, `items` (1 to 200 item keys, each 1 to 256 printable ASCII characters, or absent for every item of the current finding), `reason` (1 to 600 characters), `expires` (`YYYY-MM-DD`, after today and at most 365 days ahead) | One `exception` line, `action` `add`, with the fields of the core document's "Record". The answer: `{"ok":true,"seq":<n>,"dependents":[<check id>]}` |
| `exception_remove` | Approver | `target`, `check`, `reason` | One `exception` line, `action` `remove`, naming the active exception's `seq`. The answer: `{"ok":true,"seq":<n>}` |
| `exception_list` | Operator or approver | Optional `target`, optional `all` (`true` adds expired and removed ones) | `{"ok":true,"exceptions":[{"seq":<n>,"target":..,"check":..,"items":[..],"reason":..,"expires":..,"by":..,"state":<"active", "expired", "removed" or "check_removed">,"dependents":[..]}]}` |

**Refusals**, each written as a `refusal` line like the first slice's approver refusals:

| Case | Reason |
| --- | --- |
| The target is not in the scope file | `not_in_scope` |
| The library has no such check | `unknown_check` |
| `items` absent while the check's current state is not `finding` | `exception_invalid`, detail `no_finding` |
| An item key outside the form, too many items, a reason too short or long, a date in the past, more than 365 days ahead or not a date | `exception_invalid`, detail `items`, `reason` or `expires` |
| `exception_remove` with no active exception for the pair | `exception_invalid`, detail `none_active` |
| An operator sends `exception_add` or `exception_remove` | `not_allowed` |

Explicit items are accepted even when the current finding does not hold them, so an approver can accept an item that a fix plan is about to bring. A second `exception_add` for the same pair replaces the first. An exception expires at the end of its date, in UTC, and no line marks the expiry.

**The module.** `crates/gateway/src/exceptions.rs`, in the gateway, which owns the operations and the clock:

```rust
pub struct Exception { pub seq: u64, pub target: String, pub check: String, pub items: ItemSet,
                       pub reason: String, pub expires: Date, pub by: String }
pub enum ItemSet { All, Keys(BTreeSet<String>) }
pub struct Exceptions { /* the latest add or remove per target and check */ }
impl Exceptions {
    pub fn rebuild<'a>(lines: impl Iterator<Item = &'a evidence::Line>) -> Exceptions;
    pub fn apply(&mut self, line: &evidence::Line);
    pub fn covers(&self, target: &str, today: Date, library: &checks::Library) -> checks::Covers;
    pub fn list(&self, target: Option<&str>, all: bool, today: Date, library: &checks::Library) -> Vec<ExceptionView>;
}
```

The gateway rebuilds the exceptions from the record at start and applies each new `exception` line. `Date` and the conversion from Unix days are in `crates/gateway/src/clock.rs`, without a new crate. An exception for a check id that the library no longer has stays in the record, is listed as `check_removed` and covers nothing. `dependents` are the checks of the target's current state that are `not_checked` with `requirement_not_met` on this check, computed when the answer is made.

**Effect.** `status`, `report` and `fix_plan` call `counts_as_accepted` with `Exceptions::covers` for the day of the answer (core document, "Exit codes"). So an exception counts from the moment it is added, and stops counting when it is removed or expires, without a new run. A `check` line written while an exception was active carries `exceptions` and `uncovered_items` as they were then. The state does not change (Q8). A check that counts as accepted through `requires` is shown in `report` as `accepted_through` and the check id. The plan selectors of CL7 leave covered items out. A plan for a covered item still works when asked for by its check and item, so an approver can change their mind.

**Operation lists.** `crates/gateway/src/main.rs` adds the three operations to `OPERATIONS`, the two that change the record to `APPROVER_ONLY`, and the cases to `roles_allow_their_operations`. `docs/designs/seawall.md` gets them in its closed role and operation lists.

### The test clock and the test-only switches

`crates/gateway/src/clock.rs`, created in CL5 with `now()`, holds `pub fn now() -> SystemTime`, `pub fn today_utc() -> Date` and `Date`. Every time that the gateway reads goes through `now()`: record times, plan expiry, exception dates, advisory staleness and the watch period. In a gateway built with the Cargo feature `test-faults` (off by default, never passed by packaging), `now()` returns the value of `SEAWALL_TEST_NOW` when it is set, in the form `YYYY-MM-DDTHH:MM:SSZ`, and refuses to start on another form. Without the feature, the code that reads the variable is not compiled. `cargo run --locked -p xtask -- release-check` builds the gateway as packaging builds it and fails when the binary holds any name that starts with `SEAWALL_TEST_`. `release.yml` runs it from this milestone. CL7 adds `SEAWALL_TEST_FAULT` and CL8 `SEAWALL_TEST_WATCH_INTERVAL_SECONDS` under the same feature.

### Mapping files

`checks-library/mapping/<file>.toml`, one per benchmark version, named `stig-<distribution>-<version and release>.toml`, such as `stig-ubuntu-24.04-v1r6.toml`, or `cis-<distribution>-<benchmark version>.toml`. The mapping task uses DISA's newest STIG release for Ubuntu 24.04 when it starts and names it in the file name. `crates/checks/src/mapping.rs` reads them with `deny_unknown_fields`:

```toml
benchmark = "Canonical Ubuntu 24.04 LTS STIG"
short = "stig-ubuntu-24.04-v1r6"
version = "V1R6"
distribution = "ubuntu 24.04"
source_url = "<DISA's download URL of the STIG archive>"
source_sha256 = "<SHA-256 of that archive>"

[[item]]
id = "UBTU-24-100010"
vuln_id = "V-<number>"
rule_id = "SV-<number>r<number>_rule"
severity = "CAT III"
cci = ["CCI-<number>"]
status = "detected-and-fixable"
checks = ["<check id>"]
note = "<Seawall's own words>"
```

*   `id`: the STIG id or the CIS recommendation number. For a STIG also `vuln_id`, `rule_id`, `severity` (`CAT I`, `CAT II` or `CAT III`) and `cci` (a list).
*   `level` and `assessment`: for CIS only, `"L1 server"` or `"L2 server"`, and `automated` or `manual`.
*   `status`: `detected-and-fixable` (every listed check is reversible with a step type in `IMPLEMENTED_STEPS`), `detected` (at least one is human-only or staged), `manual` (the benchmark marks it manual, or it needs a judgment no fact gives), `not-covered`, `not-applicable` (no desktop, GUI or smart card on a server), or `unreviewed`, which only the skeleton writes.
*   `checks`: the check ids, empty for `manual`, `not-covered`, `not-applicable` and `unreviewed`.
*   `note`: 1 to 400 characters in Seawall's own words, required for `manual`, `not-covered` and `not-applicable`, and for a `detected` item whose checks test only part of the rule. The notes appear in `docs/coverage.md`, so `scripts/check_docs.py` checks their wording.

**From XCCDF.** `seawall-library import-stig <xccdf file> --version <V1R6> --source-url <url> --source-sha256 <hex>` reads DISA's XCCDF with `quick-xml` (MIT) and writes a skeleton with every item `unreviewed`: `Group/@id` gives `vuln_id`, `Rule/@id` gives `rule_id`, `Rule/version` gives `id`, `Rule/@severity` `high`, `medium` and `low` give `CAT I`, `CAT II` and `CAT III`, and `Rule/ident` with `system="http://cyber.mil/cci"` gives `cci`. It copies no title, description, check or fix text.

**Status test.** `crates/checks/tests/mapping_tests.rs` computes each item's status from its checks' classes and `IMPLEMENTED_STEPS`, and requires it to equal the file's `detected-and-fixable` or `detected`, so a change of a check or a step type that changes a status updates the file in the same task (rule MC1 of the core document).

**Every check is traced.** A check appears in at least one mapping item, or carries `refs = "none"` and `refs_reason` (1 to 200 characters) when no benchmark has it, or `refs = "cis-pending"` while `checks-library/mapping/` holds no CIS file. `refs` and mapping items exclude each other: the test refuses `refs` on a check that a mapping item lists. `cis-pending` is allowed only on a check whose row in [check_library_catalogue.md](check_library_catalogue.md) names CIS numbers, which the test reads. The trace rule and the refusal of `unreviewed` apply once `protocol::MILESTONE` reaches 6, so the CL6 tasks can map the areas one at a time with green merges.

**What a mapping file can hold:**

| Source | Can reference | Can copy | Basis |
| --- | --- | --- | --- |
| DISA STIG | STIG id, vulnerability id, rule id, severity, CCI | Nothing, by choice: Seawall writes its own notes for both sources, so the library reads one way | PA2 |
| CIS Benchmark | Name and version, recommendation number, level, automated or manual | Nothing | PA1, and CIS's answer to Q4 |

A new benchmark version is a new mapping file. The old one stays while a supported distribution uses it.

### `report --benchmark`

`{"op":"report","benchmark":"<short name>","target":<optional name>}`, for operators and approvers, answers `{"ok":true,"benchmark":{"short":..,"version":..,"distribution":..},"targets":[{"target":..,"applicable":<bool>,"items":[{"id":..,"status":..,"checks":[{"check":..,"state":..,"accepted":<bool>,"exception":<seq or null>}]}]}],"exit":<0 or 1>}`. A target of another distribution has `applicable` `false` and no items. An unknown short name gives `{"ok":false,"error":"unknown_benchmark"}`. `exit` is 1 when any listed check of an applicable target does not count as accepted. The command line: `seawall report --benchmark <short name> [--target <name>] [--json]`. The gateway has the mapping files built in through `crates/checks`. The wording is "checks mapped to".

**Exception commands.** `seawall exception add --target <name> --check <id> [--item <key>]... --reason <text> --expires <YYYY-MM-DD>`, `seawall exception remove --target <name> --check <id> --reason <text>`, `seawall exception list [--target <name>] [--all]`, each with `--json`. An item key is written as `status --results` shows it: an account name, a path, `tcp/<port>` or `udp/<port>`, a package name or a unit name. `exception list` prints one line per exception: target, check, items, expires, by, state and dependents. Exit codes, in `docs/agents.md`: 0 when the gateway answered `ok`, 1 when it refused, with the reason on standard error, and the command line's usual code when the gateway cannot be reached.

### The coverage measure

`seawall-library coverage` reads the mapping files, the area files and `range/plants.toml`, and writes `docs/coverage.md`. A test in `crates/library-tool` fails when the committed page differs from a new one, and `SEAWALL_BLESS=1` rewrites it. For each benchmark that has a mapping file, the page gives:

*   The count of each status, of all recommendations and, for CIS, of the automated ones, per level for CIS and per severity for the STIG.
*   **Covered share**: covered recommendations over the denominator. For CIS at a level, the denominator is the automated recommendations of that level, Level 2 including Level 1 as CIS's profiles do, minus `not-applicable`. For a STIG, which does not mark automated rules, it is every rule minus `not-applicable`.
*   **Fixable share**: `detected-and-fixable` over the same denominator.
*   **Range plant share**: the covered recommendations whose checks all have a plant entry other than `not_on_range`. Such a check has been planted and checked on each of its distributions on every merge, because the `integration` job runs it on every heavy pull request and AGENTS.md rule 8 requires a passing run before a merge. The page says that this is what the column measures.
*   Every identifier with its status, checks and, for `not-covered` and `not-applicable`, the reason. Each check id links to its area file.

**Page template.** `# Benchmark coverage`, a sentence that the numbers are Seawall's reading and use the words "checks mapped to", then per benchmark a `##` section with the benchmark's name, version, distribution and source checksum, a table of status counts by severity (STIG) or by level (CIS), the three shares, and a table of every item: id, severity or level, status, checks (each a link to its area file) and note. `crates/library-tool/src/coverage.rs` writes it, and `crates/library-tool/tests/coverage_tests.rs` compares it.

The page says that the numbers are Seawall's reading of each recommendation. Until CIS's answer is recorded, there is no CIS mapping file, so the page has no CIS column.

### The CIS task

This task runs once CL6 has met its pass condition and the owner has recorded CIS's written answer in `docs/check-library-answers.md` (O5). It is outside the CL sequence and can run before, between or after CL7 to CL9.

**Pass when:** the CIS mapping files of the benchmarks that CIS's answer allows hold every recommendation, none `unreviewed`, every `not-covered` and `not-applicable` item with a note, and no `cis-pending` is left in `checks-library/`. `docs/coverage.md` has the CIS sections. The CIS coverage targets of "Coverage targets" count from this task on, and CL8's coverage condition covers them when this task has run.

**Files:** `checks-library/mapping/cis-ubuntu-24.04-1.0.0.toml` and `checks-library/mapping/cis-debian-<version>.toml` (Create, the Debian benchmark that Assumption A13 of the core document names), the area files of `checks-library/` (Modify: `cis-pending` removed), `crates/checks/tests/mapping_tests.rs` (Modify: `level` and `assessment` required in CIS files), `crates/library-tool/src/coverage.rs` (Modify: the CIS shares per level), `docs/coverage.md` (Modify), `README.md` (Modify: the CIS coverage link). If CIS's answer refuses, the owner records it, `cis-pending` becomes `refs = "none"` with the reason "CIS declined", and the CIS targets are withdrawn by the owner.

### Threat model

An approver can already approve any fix, so the exception operations add no power to that role. A compromised approver account can hide findings behind exceptions, at most for 365 days and only for the items it names. Each exception is a record line with the approver's user. A wrong mapping makes a coverage number wrong, not a target weaker.

### Testing

*   `crates/checks/tests/mapping_tests.rs`: every listed check exists, lists the benchmark's distribution and is in a profile. The status equality. Every check is traced, `refs` and mapping items exclude each other, `cis-pending` only where the catalogue names CIS numbers and never once a CIS file exists, no `unreviewed` item from `MILESTONE` 6. No mapping file holds a key outside the format, a guard against pasted text. Fixtures in `crates/checks/tests/fixtures/mapping/`.
*   `crates/checks/tests/profile_tests.rs`: custom files with `add` and `remove`, every row of the profile refusal table.
*   `crates/gateway/tests/exceptions_tests.rs`: rebuild, replace, remove, expiry at the end of the date, `check_removed`, items, `covers` for full cover, partial cover, expired, removed, added after the run, and `requirement_not_met` through an excepted requirement.
*   `crates/gateway/tests/gateway_tests.rs`: the roles of the three operations, every row of the exception refusal table, the `exceptions` and `uncovered_items` keys on check lines, dependents, `profile_invalid` and `profile_unknown`, `report` with a benchmark and `unknown_benchmark`, `SEAWALL_TEST_NOW` only under `test-faults`.
*   `crates/cli/tests/cli_tests.rs`: the new commands and their exit codes.
*   `crates/library-tool/tests/coverage_tests.rs`: `docs/coverage.md` is current. `crates/library-tool/tests/import_stig_tests.rs`: `import-stig` on `crates/library-tool/tests/fixtures/xccdf-small.xml`, a synthetic file of three rules.
*   `cargo run --locked -p xtask -- release-check`: a gateway built without the feature holds no `SEAWALL_TEST_` name.
*   Range, in `seawall-range-test`. Each case writes a scratch configuration with `profiles_dir = "<run>/profiles"` and a scratch scope file. The range gateway gives the operator and approver roles to one group, so the role refusals are tested in `gateway_tests.rs`, not on the range.
    *   `profile`: the custom profile `range-less` (base `strict`, `remove = ["ssh-x11-forwarding-off"]`) on `debian-planted` writes no line for the removed check, whose plant is a finding under `strict`. A profile with an unknown id gives `profile_invalid` and exit 1.
    *   `exception`: the custom profile `range-one` (base `baseline`, `remove` every check but `default-account-unlocked`) on `debian-planted`, whose planted item is the account `guest`. An exception for `guest` makes `seawall check --target debian-planted` exit 0. The variant `second-account` plants the account `test` unlocked, and the check counts as a finding again with `uncovered_items` `["test"]`. Then the case stops the range gateway, starts the `test-faults` gateway on the same record with `SEAWALL_TEST_NOW` one day after the exception's date, and `seawall status --target debian-planted` exits 1.
    *   `range/plants.toml` gets the variant `second-account`.

## Alternatives Considered

### CIS titles in the mapping files

*   **Pros**: Easier to read next to the benchmark.
*   **Cons**: A list of all titles is a substantial copy under a non-commercial, share-alike license.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q4 in the core document's "Open Questions").

### A CIS membership and certification

*   **Pros**: Licensed content and a recognised label.
*   **Cons**: Paid, and it binds the project's wording to CIS.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q4).

### A state `excepted`

*   **Pros**: The state alone says that a finding is accepted.
*   **Cons**: The record no longer says what the target showed, and the record's states change for every reader.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q8).

### Exceptions for a whole check

*   **Pros**: Simpler to write and to read.
*   **Cons**: A new item, such as a new unowned setuid file, stays hidden for up to a year.
*   **Reason for Rejection**: Rejected by author: exceptions name items.

### Committed profile files and a JSON coverage file

*   **Pros**: Easy to diff.
*   **Cons**: No program reads them. The checks' `profiles` keys and `docs/coverage.md` already show the same.
*   **Reason for Rejection**: Rejected by author.

## Non-Functional Requirements

*   **Licenses.** No CIS text anywhere. The mapping test refuses unknown keys.
*   **Record.** One `exception` line per change. The rebuild reads the record in one pass at gateway start.

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| CIS objects | Mapping files or the page must change | Identifiers only, the letter of Q4, O5 | Depends on CIS |
| A mapping overstates a check | The covered share is too high | The `note` names what a check does not test, review of each mapping line, the range plant share | Seawall's reading |
| Exceptions pile up or hide too much | Findings hidden for a year | Items, at most 365 days, the approver's name, the dependents in the answer and in `report`, `exception list` | Depends on the approvers |

## Additional Resources

*   [check_library.md](check_library.md) and [check_library_advisories.md](check_library_advisories.md).

## Future Improvements

*   Exceptions shared across targets with the same role, once roles exist.

## Detailed Implementation Plan

The milestone order, the task rules HS1, MC1, MS1, AN1, DOC1 and RT1, and the shared files are in [check_library.md](check_library.md), "Detailed Implementation Plan". `Cover`, `Covers`, `CheckLine` and `counts_as_accepted` exist from CL2, with every caller passing `Covers::default()`. Every path below belongs to one task of this plan.

### CL6 Custom profiles, exceptions, mappings and coverage

**Pass when:** in `scripts/check.sh`, the tests of "Testing" pass, `release-check` passes, and `docs/coverage.md` is current with the STIG mapping, with no `unreviewed` item. On the range, the `profile` and `exception` cases pass. The owner has sent CIS the written request of Q4, recorded in the answers document. The CIS mapping files are not part of this pass condition: "The CIS task" adds them after CIS's answer.

**Tasks.**

1.  **The test clock and `test-faults`.** Needs: CL5. Files: `crates/gateway/src/clock.rs` (Modify: CL5 created it with `now`. This task adds `today_utc`, `Date` and `SEAWALL_TEST_NOW` under the feature), `crates/gateway/Cargo.toml` (Modify: the feature `test-faults`), `crates/gateway/src/lib.rs`, `crates/gateway/src/main.rs`, `crates/gateway/src/advisories.rs`, `crates/gateway/src/check_flow.rs` (Modify: every time read goes through `clock::now`), `crates/gateway/tests/clock_tests.rs` (Create: the form of `SEAWALL_TEST_NOW`, built with the feature), `crates/gateway/README.md` (Modify).
2.  **`release-check`.** Needs: 1. Files: `xtask/src/main.rs` (Modify: `release-check` builds `seawall-gatewayd` with `--release --locked` and no feature, and searches the binary's bytes for `SEAWALL_TEST_`), `xtask/tests/release_check_tests.rs` (Create: a binary with the name fails, one without passes), `scripts/check.sh` (Modify: the step `release-check`), `.github/workflows/release.yml` (Modify: runs it before the build), `CONTRIBUTING.md` (Modify: test-only switches).
3.  **Custom profiles in `crates/checks`.** Needs: CL5. Files: `crates/checks/src/profile.rs` (Create), `crates/checks/src/lib.rs` (Modify: `Library::resolve`), `crates/checks/tests/profile_tests.rs` (Create), `crates/checks/README.md` (Modify).
4.  **Custom profiles in the gateway.** Needs: 3. Files: `crates/gateway/src/profiles.rs` (Create: `load_profiles`), `crates/gateway/src/scope.rs` (Modify: a custom name in `profile`), `crates/gateway/src/config.rs` (Modify: `profiles_dir`), `crates/gateway/src/check_flow.rs` (Modify: `profile_invalid` and `profile_unknown` per target), `crates/gateway/tests/gateway_tests.rs` (Modify), `packaging/config.toml` (Modify: `profiles_dir`), `scripts/tests/test_packaging.sh` (Modify: the key), `docs/install.md` (Modify: `install -d -m 0755 /etc/seawall/profiles`), `docs/agents.md` (Modify: custom profiles).
5.  **Exceptions in the gateway.** Needs: 1. Files: `crates/gateway/src/exceptions.rs` (Create), `crates/gateway/src/main.rs` (Modify: the three operations, `OPERATIONS`, `APPROVER_ONLY`, `roles_allow_their_operations`, the rebuild at start), `crates/gateway/src/check_flow.rs` (Modify: `exceptions` and `uncovered_items` on check lines, `Covers` from `Exceptions::covers` in `status`, `report` and `fix_plan`), `crates/gateway/tests/exceptions_tests.rs` (Create), `crates/gateway/tests/gateway_tests.rs` (Modify: every refusal row and the roles), `docs/designs/seawall.md` (Modify: the role and operation lists), `docs/evidence-schema.md` (Modify: the behavior of the CL1 `exception` fields).
6.  **The exception commands.** Needs: 5. Files: `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `exception add|remove|list`), `crates/cli/README.md`, `docs/agents.md` (Modify: the commands and their exit codes).
7.  **The mapping format.** Needs: CL5. Files: `crates/checks/src/mapping.rs` (Create), `crates/checks/build.rs` (Modify: embeds `checks-library/mapping/*.toml`), `crates/checks/src/format.rs` (Modify: `refs` and `refs_reason`), `crates/checks/src/lib.rs` (Modify), `crates/checks/tests/mapping_tests.rs` (Create, with the trace rule gated on `MILESTONE` 6), `crates/checks/tests/fixtures/mapping/` (Create), `checks-library/README.md` (Modify: mapping files and `refs`), `CONTRIBUTING.md` (Modify: no CIS text, how to map a check).
8.  **`import-stig`.** Needs: 7. Files: `crates/library-tool/Cargo.toml` (Modify: `quick-xml` at its newest release, rule 20), `Cargo.lock`, `crates/library-tool/src/import_stig.rs` (Create), `crates/library-tool/src/main.rs` (Modify), `crates/library-tool/tests/import_stig_tests.rs`, `crates/library-tool/tests/fixtures/xccdf-small.xml` (Create), `docs/dependencies.md` (Modify: `quick-xml`), `deny.toml` (Modify only for what `cargo deny` reports).
9.  **The STIG skeleton.** Needs: 8. Files: `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml` (Create, by `import-stig` from DISA's archive, every item `unreviewed`, with the archive's URL and checksum). The file name follows the release the task finds.
10. **STIG mapping, network and access areas.** Needs: 9. Files: `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml` (Modify: the items of the `ssh`, `firewall`, `accounts`, `sudo` and `pam` areas, from the STIG column of [check_library_catalogue.md](check_library_catalogue.md)), the five area files (Modify: `refs` where a check has no STIG and no CIS row).
11. **STIG mapping, system areas.** Needs: 10. Files: the mapping file (Modify: `services`, `sysctl`, `kmod`, `files`, `boot`, `time`), the six area files (Modify: `refs`).
12. **STIG mapping, the rest.** Needs: 11. Files: the mapping file (Modify: `logging`, `audit`, `cron`, `mounts`, `scans`, `packages`, and every remaining item as `manual`, `not-covered` or `not-applicable` with its note, as the catalogue's "Coverage before the mapping review" lists them), the six area files (Modify: `refs`). No `unreviewed` item is left.
13. **The coverage page.** Needs: 12. Files: `crates/library-tool/src/coverage.rs` (Create), `crates/library-tool/src/main.rs` (Modify: `coverage`), `crates/library-tool/tests/coverage_tests.rs` (Create), `docs/coverage.md` (Create, rewritten by `SEAWALL_BLESS=1`), `README.md` (Modify: a link and the wording rule), `llms.txt` (Modify: `docs/coverage.md`).
14. **`report --benchmark`.** Needs: 5, 12. Files: `crates/gateway/src/check_flow.rs` (Modify: `report` with `benchmark`), `crates/gateway/tests/gateway_tests.rs` (Modify), `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `report --benchmark`), `docs/agents.md` (Modify).
15. **Range cases.** Needs: 4, 6. Files: `crates/range-test/src/main.rs` (Modify: `profile` and `exception`, the `test-faults` gateway build and the scratch `profiles_dir`), `range/plants.toml` (Modify: `second-account`), `range/README.md` (Modify).
16. **The milestone's evidence.** Needs: 2, 13, 14, 15, and the owner's letter to CIS. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 6`, which turns on the trace rule), the area files (Modify: `refs = "cis-pending"` on the checks with CIS numbers and no STIG item), `docs/check-library-answers.md` (Modify: the letter's date, the coverage numbers, the range time).

### CL9 parts of this document

1.  **Ubuntu 26.04 STIG mapping.** Needs: the core document's CL9 task 3 and a DISA STIG for Ubuntu 26.04. Files: `checks-library/mapping/stig-ubuntu-26.04-<release>.toml` (Create, by `import-stig`, then mapped in the same area order, split into tasks of about 100 items as tasks 10 to 12 are), `docs/coverage.md` (Modify). Without a published STIG when CL9 starts, the answers document records it and the task waits for DISA's release.
2.  **Ubuntu 26.04 CIS mapping.** Needs: "The CIS task" and a CIS Benchmark for Ubuntu 26.04. Files: `checks-library/mapping/cis-ubuntu-26.04-<version>.toml` (Create), `docs/coverage.md` (Modify).

### Verification Plan

*   **`scripts/check.sh`**: the steps `test` (the tests of "Testing") and `release-check`.
*   **Range**: the `profile` and `exception` cases of `seawall-range-test`.
*   **Owner**: the letter of Q4, and CIS's answer before any CIS mapping file is committed.
