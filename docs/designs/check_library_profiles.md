# Check library: custom profiles, exceptions, mappings and coverage

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revision 3
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs how a defender builds a custom profile, how an approver accepts a finding on one target, how each check maps to DISA STIG and CIS Benchmark identifiers, and how Seawall publishes its coverage of each benchmark. It is one of the four documents of the check library of Seawall. The shared decisions are in [check_library.md](check_library.md) ("the core document" below): the check format, the built-in profiles `baseline` and `strict`, the exit codes, the record version and the range. `crates/checks` reads and resolves a custom profile ("Custom profiles"). It also has the form of a mapping file with its tests, and the marks `refs` and `refs_reason` of a check, with the list of the checks that wait for CIS ("Mapping files"). The library has one mapping file, `checks-library/mapping/stig-ubuntu-24.04-v1r7.toml`, which lists every rule of the DISA STIG of Ubuntu 24.04, V1R7. `seawall-library import-stig` wrote it, and every item is still `unreviewed` ("Mapping files", "From XCCDF"). The day and the clock of the gateway, with the test clock, are built as "The test clock and the test-only switches" says. The rest of this document is not built yet.

## Vocabulary

*   **Custom profile:** a named profile built from `baseline` or `strict` by adding and removing check ids.
*   **Exception:** an approver's record that given items of a finding of one check on one target are accepted, with a reason and an expiry date.
*   **Item key:** the `key` of a `FindingItem` (core document, "Check format"): the account, path, port, package or unit of one result. An item of `sudo_rules` has its whole line as the key, so an exception for one rule never covers another rule of the same file. The same holds for an item of `apt_sources` and another source of the same type. An item of `package_versions` has the key `<name>:<architecture>`, so an exception for one architecture of a package never covers another. Two rules that differ only in what the fact leaves out, such as the arguments of the command, print one line and share a key. So do two sources that differ only in what the fact hides, such as the path. A check with one value and no items has the item key `""`.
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

At least 75% of the applicable rules of the DISA Ubuntu 24.04 STIG covered. Once CIS has agreed: at least 90% of the automated recommendations of the CIS Ubuntu 24.04 LTS Benchmark at Level 1 Server covered, and at least 80% at Level 2 Server, with the same targets for the CIS Debian benchmark that Assumption PA3 names. At least half of what is covered is `detected-and-fixable`. These are owner decisions (A1 in the core document): fixes are added until the targets are met, and a target is lowered only where a fix cannot be made safe, with the reason recorded in this section by the owner.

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
*   **PA2.** DISA publishes a STIG for Ubuntu 24.04 LTS and none for Debian. STIGs are works of the US government and can be quoted.
*   **PA3.** CIS publishes a benchmark for Ubuntu 24.04 LTS and one for Debian. If none exists for Debian 13, the Debian mapping uses the newest Debian benchmark and `docs/coverage.md` says so.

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

*   **File.** `<profiles_dir>/<name>.toml` (`profiles_dir` in the gateway's configuration file, default `/etc/seawall/profiles`, which `docs/install.md` creates with `install -d -m 0755`). The name matches `^[a-z0-9][a-z0-9-]{0,31}$` and is not `baseline`, `strict` or `requirement`, the mark of a required check outside the profile on a check line. Keys: `base` (`baseline` or `strict`), which is required, and `add` and `remove`, each a list of at most 512 check ids, where a repeated id counts each time. Unknown keys make it invalid.
*   **API.** `crates/checks/src/profile.rs`: `pub struct CustomProfile { pub name: String, pub base: BuiltIn, pub add: BTreeSet<String>, pub remove: BTreeSet<String> }`, `parse_profile(name: &str, text: &str, library: &Library) -> Result<CustomProfile, ProfileError>` and `Library::resolve(&self, profile: &CustomProfile) -> Vec<&Check>`. `parse_profile` takes the text and reads no file. `resolve` gives the checks in id order: those of the base and of `add`, without those of `remove`. `ProfileError` has the variants `File`, `Form`, `UnknownCheck` and `AddAndRemove`. `ProfileError::detail` gives the detail of the table below, and its message says which rule the profile breaks. A message is short and holds no control character, because the text of a profile can hold a key of any length.
*   **Order.** `parse_profile` stops at the first fault, in this order: the size, the name, the TOML with its keys and types, `base`, the number of entries, the form of each id, an unknown id, and an id in both lists. It looks at `add` before `remove`.
*   **The gateway's part**, which is not built yet: `profiles_dir`, the reading of the folder with the file cases of the table, and the use of a custom profile in a run. `crates/gateway/src/profiles.rs`: `load_profiles(dir: &Path) -> BTreeMap<String, Result<CustomProfile, ProfileError>>`.
*   **Reading.** The gateway reads the folder at the start of each run, as it reads the scope file. Only files whose name ends in `.toml` are read. A missing folder means no custom profile. Each case has its own reason, written as `profile_invalid` with a detail, or `profile_unknown`:

| Case | Result for the targets that name the profile |
| --- | --- |
| No file of that name | `profile_unknown` |
| File over 64 KiB, not a regular file, not owned by root, or writable by group or others | `profile_invalid`, detail `file` |
| Not TOML, an unknown key, a bad or reserved name, a missing or wrong `base`, a value of the wrong type, more than 512 entries in a list, an entry without the form of a check id | `profile_invalid`, detail `form` |
| An id that the library does not have | `profile_invalid`, detail `unknown_check` and the id |
| An id in both `add` and `remove` | `profile_invalid`, detail `add_and_remove` |

A target whose profile is invalid or unknown is not checked in that run: its `run` line lists it with the reason, it gets no `check` lines, and the run exits 1. There is no fallback to an earlier profile, so a broken file is seen at once. An `add` of a check already in the base, or a `remove` of one that is not, changes nothing, and neither does an id repeated in one list. A profile that removes every check is valid and has no checks. `crates/gateway/src/scope.rs` accepts a custom name in the `profile` key.
*   **Requirements.** A check that a profile check `requires` is read even when the profile leaves it out, as the core document's "Check format" says.

### Exceptions

New gateway operations:

| Operation | Role | Request | Record and answer |
| --- | --- | --- | --- |
| `exception_add` | Approver | `target`, `check`, `items` (1 to 200 item keys, each 1 to 256 printable ASCII characters, or absent for every item of the current finding), `reason` (1 to 600 characters), `expires` (`YYYY-MM-DD`, after today and at most 365 days ahead) | One `exception` line, `action` `add`, with the fields of the core document's "Record". The answer: `{"ok":true,"seq":<n>,"dependents":[<check id>]}` |
| `exception_remove` | Approver | `target`, `check`, `reason` | One `exception` line, `action` `remove`, naming the active exception's `seq`. The answer: `{"ok":true,"seq":<n>}` |
| `exception_list` | Operator or approver | Optional `target`, optional `all` (`true` adds expired and removed ones) | `{"ok":true,"exceptions":[{"seq":<n>,"target":..,"check":..,"items":[..],"reason":..,"expires":..,"by":..,"state":<"active", "expired", "removed" or "check_removed">,"dependents":[..]}]}` |

**Refusals**, each written as a `refusal` line like the base design's approver refusals:

| Case | Reason |
| --- | --- |
| The target is not in the scope file | `not_in_scope` |
| The library has no such check | `unknown_check` |
| `items` absent while the check's current state is not `finding` | `exception_invalid`, detail `no_finding` |
| An item key outside the form, too many items, a reason too short or long, a date in the past, more than 365 days ahead or not a date | `exception_invalid`, detail `items`, `reason` or `expires` |
| `exception_remove` with no active exception for the pair | `exception_invalid`, detail `none_active` |
| An operator sends `exception_add` or `exception_remove` | `not_allowed` |

Explicit items are accepted even when the current finding does not hold them, so an approver can accept an item that a fix plan is about to bring. A second `exception_add` for the same pair replaces the first. An exception expires at the end of its date, in UTC, and no line marks the expiry. The line of a sudo rule can be longer than the 256 characters of an item key. `items` cannot name such a rule (`exception_invalid`, detail `items`), so only an exception for every item covers it, and that one also covers rules that come later.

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

**Effect.** `status`, `report` and `fix_plan` call `counts_as_accepted` with `Exceptions::covers` for the day of the answer (core document, "Exit codes"). So an exception counts from the moment it is added, and stops counting when it is removed or expires, without a new run. A `check` line written while an exception was active carries `exceptions` and `uncovered_items` as they were then. The state does not change (Q8). A check that counts as accepted through `requires` is shown in `report` as `accepted_through` and the check id. The plan selectors of the core document leave covered items out. A plan for a covered item still works when asked for by its check and item, so an approver can change their mind.

**Operation lists.** `crates/gateway/src/main.rs` adds the three operations to `OPERATIONS`, the two that change the record to `APPROVER_ONLY`, and the cases to `roles_allow_their_operations`. `docs/designs/seawall.md` gets them in its closed role and operation lists.

### The test clock and the test-only switches

`crates/gateway/src/clock.rs` holds `pub fn now() -> SystemTime`, `pub fn today_utc() -> Date` and `Date`. Every time that the gateway reads goes through `now()`: record times, plan expiry, exception dates, advisory staleness and the watch period. The module is built, with the record times, the plan expiry and the day of the release check `boot-os-supported`. In a gateway built with the Cargo feature `test-faults` (off by default, never passed by packaging), `now()` returns the value of `SEAWALL_TEST_NOW` when it is set, in the form `YYYY-MM-DDTHH:MM:SSZ`. The gateway reads the variable once at start, so the time stands still until it stops. A value of another form ends the start with code 1, before the gateway makes a file. Timeouts use a monotonic clock and do not follow the set time. Without the feature, the code that reads the variable is not compiled. The step `feature-leak` of `scripts/check.sh` fails when a manifest turns the feature on, and the step `test-faults` checks the gateway with it. `release-check`, `SEAWALL_TEST_FAULT` and `SEAWALL_TEST_WATCH_INTERVAL_SECONDS` are not built yet. `cargo run --locked -p xtask -- release-check` builds the gateway as packaging builds it and fails when the binary holds any name that starts with `SEAWALL_TEST_`. `release.yml` runs it. `SEAWALL_TEST_FAULT` and `SEAWALL_TEST_WATCH_INTERVAL_SECONDS` of the core document are under the same feature.

### Mapping files

A mapping is `checks-library/mapping/<short>.toml`, one per benchmark version. `short` is `stig-<distribution>-<version>` or `cis-<distribution>-<version>` in lower case, with `-` for the blank of the distribution, such as `stig-ubuntu-24.04-v1r7` and `cis-ubuntu-24.04-1.0.0`. Its prefix gives the kind of the file. The library has one, `checks-library/mapping/stig-ubuntu-24.04-v1r7.toml`, and every item of it is `unreviewed`. It uses DISA's newest release on the day that the file was made.

`build.rs` of `crates/checks` embeds the `.toml` files of the folder, and a missing folder gives an empty list. `crates/checks/src/mapping.rs` reads them with `deny_unknown_fields`. It refuses a file whose name or `short` is not the one that the kind, `distribution` and `version` give. The gateway does not read the mappings yet. An example of a STIG:

```toml
benchmark = "Canonical Ubuntu 24.04 LTS STIG"
short = "stig-ubuntu-24.04-v1r7"
version = "V1R7"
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

*   `benchmark`: the name, 1 to 100 characters on one line.
*   `version`: `V<n>R<n>` for a STIG and `<n>.<n>.<n>` for CIS.
*   `distribution`: one exact release, never a pattern.
*   `source_url` and `source_sha256`: required for a STIG and refused for CIS, because a CIS file holds only what the table "What a mapping file can hold" allows. The address starts with `https://` and has at most 300 characters and no blank. The checksum is 64 lower-case hexadecimal digits.
*   `id`: the STIG id, 2 to 8 capital letters, 2 digits and 6 digits with `-` between them, or the CIS recommendation number, two or more numbers with dots between them. An `id`, a `vuln_id` and a `rule_id` each occur once in a file.
*   `vuln_id`, `rule_id`, `severity` (`CAT I`, `CAT II` or `CAT III`) and `cci` (one or more distinct values): required for a STIG and refused for CIS.
*   `level` (`L1 server` or `L2 server`) and `assessment` (`automated` or `manual`): required for CIS and refused for a STIG.
*   `status`: `detected-and-fixable` (every listed check is reversible with a step type in `IMPLEMENTED_STEPS`), `detected` (at least one is human-only or staged), `manual` (the benchmark marks it manual, or it needs a judgment no fact gives), `not-covered`, `not-applicable` (no desktop, GUI or smart card on a server), or `unreviewed`, which only the skeleton writes.
*   `checks`: one or more distinct check ids for `detected-and-fixable` and `detected`. Every other status takes none, and the key can be left out.
*   `note`: 1 to 400 characters on one line, in Seawall's own words. It is required for `manual`, `not-covered` and `not-applicable`, optional for `detected-and-fixable` and `detected`, and refused for `unreviewed`. An item whose checks test only part of the rule needs a note too. No test can see that, so the review of the mapping checks it. The notes appear in `docs/coverage.md`, so `scripts/check_docs.py` checks their wording.

**No place for benchmark text.** Every key has a closed set of values or a strict form, except `benchmark`, `note` and the `refs_reason` of a check, which have a length limit. No test can tell whose words a note holds. "Map a check to a benchmark" of [CONTRIBUTING.md](../../CONTRIBUTING.md) gives the rule, and the review checks it.

**From XCCDF.** `seawall-library import-stig <xccdf file> --version <V1R6> --source-url <url> --source-sha256 <hex>` reads DISA's XCCDF and writes a skeleton with every item `unreviewed` to standard output: `Group/@id` gives `vuln_id`, `Rule/@id` gives `rule_id`, `Rule/version` gives `id`, `Rule/@severity` `high`, `medium` and `low` give `CAT I`, `CAT II` and `CAT III`, and `Rule/ident` with `system="http://cyber.mil/cci"` gives `cci`. It copies no title, description, check or fix text.

*   **The header.** The title of the benchmark must be `Canonical Ubuntu <release> LTS Security Technical Implementation Guide`. The command matches it and takes only the release from it, for `benchmark`, `short` and `distribution`. DISA has no STIG for Debian (PA2), so it refuses any other title. `--version` must be the version and release that the file gives, so a mapping never gets the name of another release. `source_sha256` is the checksum of DISA's archive. The command gets only the XML file, so it checks the form of this value and not the value. It checks `--source-url` and `--source-sha256` before it reads the file, so a refusal names the option.
*   **No rule is forgotten.** The command refuses a file with a part that it does not expect. A `Group`, a `Rule` or an `ident` can stand only at its one place, also with a prefix. Each group has one rule, and each rule has one id, one of the three severities and at least one CCI. An `ident` of the system `http://cyber.mil/legacy` holds an id of the rule in an older STIG, and the command skips it. An `ident` of any other system is refused, because it can hide a control number. DISA's profiles each select every group, so the command refuses a file whose groups differ from the selection of a profile, and a `select` whose `selected` is not `true` or `1`. It also refuses a file that ends inside an element, and a document type declaration, whose entities it does not expand.
*   **No value can add a key.** Each value from the file or an option is 1 to 300 printable ASCII characters without a blank, a quote and a backslash. An entity, a CDATA section or an element in a value is refused.
*   **One owner of the form.** The command reads its complete output with `Mapping::parse` of `crates/checks/src/mapping.rs` before it prints the first byte. So a refusal prints no mapping, and the forms of the ids, the address and the checksum have one definition.
*   **The dependency.** `quick-xml` is pure Rust under the MIT license. Without features it needs only `memchr`, which the workspace has already. Only `crates/library-tool` uses it, so it is in no program that ships.

**Status test.** `crates/checks/tests/mapping_tests.rs` computes the status of each item with checks: `detected-and-fixable` when `Check::step_is_performed` holds for every listed check, and `detected` otherwise. It requires the file to have that status. So a change of a check or a step type that changes a status updates the file in the same change, as "Map a check to a benchmark" of [CONTRIBUTING.md](../../CONTRIBUTING.md) says. The same test refuses a listed check that is not in the library or does not run on the benchmark's distribution.

**Every check is traced.** A check appears in at least one mapping item, or its area file gives it a mark:

*   `refs = "none"` with `refs_reason`, 1 to 200 characters on one line, when no benchmark has the check.
*   `refs = "cis-pending"` when a CIS benchmark has the check, no mapping item lists it and `checks-library/mapping/` holds no CIS file for a release that the check runs on. It takes no `refs_reason`.

`refs` and mapping items exclude each other: the tests refuse `refs` on a check that a mapping item lists. They also refuse `cis-pending` on a check that runs on the release of a CIS file. A pattern such as `ubuntu *` counts as each release that it stands for. A CIS file for another release changes nothing for the check. `[defaults]` cannot give a mark, so each check carries its own.

The trace rule says that each check is in a mapping item or has a mark, and that no item is `unreviewed`. It is written and tested on fixtures. It applies to the checks of the library once every area is mapped, so it is not on yet.

A check can run on two releases when only one of them has a CIS file. When no mapping item lists such a check, no mark fits it: the tests refuse `cis-pending`, and `refs = "none"` is false when the CIS benchmark of the other release has the check. So the check has no mark until the CIS file of the other release lists it. The trace rule reports such a check, so this case must be settled before the rule is turned on for the library.

**The checks that wait for CIS.** `checks-library/cis-pending.txt` lists the checks whose CIS mapping waits for CIS's answer: one check id per line, in ascending byte order, with a line end after each id and no CIS number or count. An id is that of a row of [check_library_catalogue.md](check_library_catalogue.md), also when no area file has the check yet. The list also names a check that has a STIG item. Such a check gets no mark, because `refs` and mapping items exclude each other, so only the list records that its CIS mapping waits. `mapping_tests.rs` compares the list with the area files, both ways: a check of an area file has the mark exactly when the list names it and no mapping item lists it. So a mark on a check outside the list fails, and so does a listed check of an area file with neither a mark nor a mapping item. The change that adds a listed check to its area file gives it the mark, unless a mapping item lists it. The test also refuses an id that no row of the catalogue has, an id that is in the list twice, an id out of order, a line that holds anything but an id, and a last line with no line end.

The rule of the release comes first. When a check of the library runs on the release of a CIS file, the test refuses its line in the list, also when a STIG item lists the check, and asks for no mark. So the change that adds a CIS file takes out the marks and the lines of the checks that run on its release. The change that takes out the last line deletes the list and its test.

**What a mapping file can hold:**

| Source | Can reference | Can copy | Basis |
| --- | --- | --- | --- |
| DISA STIG | STIG id, vulnerability id, rule id, severity, CCI | Nothing, by choice: Seawall writes its own notes for both sources, so the library reads one way | PA2 |
| CIS Benchmark | Name and version, recommendation number, level, automated or manual | Nothing | PA1, and CIS's answer to Q4 |

A new benchmark version is a new mapping file. The old one stays while a supported distribution uses it.

### `report --benchmark`

`{"op":"report","benchmark":"<short name>","target":<optional name>}`, for operators and approvers, answers `{"ok":true,"benchmark":{"short":..,"version":..,"distribution":..},"targets":[{"target":..,"applicable":<bool>,"items":[{"id":..,"status":..,"checks":[{"check":..,"state":..,"accepted":<bool>,"exception":<seq or null>}]}]}],"exit":<0 or 1>}`. A target of another distribution has `applicable` `false` and no items. An unknown short name gives `{"ok":false,"error":"unknown_benchmark"}`. `exit` is 1 when any listed check of an applicable target does not count as accepted. The command line: `seawall report --benchmark <short name> [--target <name>] [--json]`. The gateway has the mapping files built in through `crates/checks`. The wording is "checks mapped to".

**Exception commands.** `seawall exception add --target <name> --check <id> [--item <key>]... --reason <text> --expires <YYYY-MM-DD>`, `seawall exception remove --target <name> --check <id> --reason <text>`, `seawall exception list [--target <name>] [--all]`, each with `--json`. An item key is written as `status --results` shows it: an account name, a path, `tcp/<port>` or `udp/<port>`, a package name, a unit name, a firewall manager or the name of a Seawall table. `exception list` prints one line per exception: target, check, items, expires, by, state and dependents. Exit codes, in `docs/agents.md`: 0 when the gateway answered `ok`, 1 when it refused, with the reason on standard error, and the command line's usual code when the gateway cannot be reached.

### The coverage measure

`seawall-library coverage` reads the mapping files, the area files and `range/plants.toml`, and writes `docs/coverage.md`. A test in `crates/library-tool` fails when the committed page differs from a new one, and `SEAWALL_BLESS=1` rewrites it. For each benchmark that has a mapping file, the page gives:

*   The count of each status, of all recommendations and, for CIS, of the automated ones, per level for CIS and per severity for the STIG.
*   **Covered share**: covered recommendations over the denominator. For CIS at a level, the denominator is the automated recommendations of that level, Level 2 including Level 1 as CIS's profiles do, minus `not-applicable`. For a STIG, which does not mark automated rules, it is every rule minus `not-applicable`.
*   **Fixable share**: `detected-and-fixable` over the same denominator.
*   **Range plant share**: the covered recommendations whose checks all have a plant entry other than `not_on_range`. Such a check has been planted and checked on each of its distributions on every merge, because the `integration` job runs it on every heavy pull request and AGENTS.md rule 8 requires a passing run before a merge. The page says that this is what the column measures.
*   Every identifier with its status, checks and, for `not-covered` and `not-applicable`, the reason. Each check id links to its area file.

**Page template.** `# Benchmark coverage`, a sentence that the numbers are Seawall's reading and use the words "checks mapped to", then per benchmark a `##` section with the benchmark's name, version and distribution, for a STIG also the source checksum, a table of status counts by severity (STIG) or by level (CIS), the three shares, and a table of every item: id, severity or level, status, checks (each a link to its area file) and note. `crates/library-tool/src/coverage.rs` writes it, and `crates/library-tool/tests/coverage_tests.rs` compares it.

The page says that the numbers are Seawall's reading of each recommendation. Until CIS's answer is recorded, there is no CIS mapping file, so the page has no CIS column.

### The CIS mapping

Not built yet. CIS coverage is not published yet: until CIS has answered, no file of the repository holds a CIS recommendation number or a count of CIS coverage. `crates/protocol/tests/tables_tests.rs` refuses a CIS column in the area tables of [check_library_catalogue.md](check_library_catalogue.md). The CIS mapping exists only once the owner has recorded CIS's written answer (O5). Then the CIS mapping files of the benchmarks that CIS's answer allows hold every recommendation, none `unreviewed`, every `not-covered` and `not-applicable` item with a note. No check that runs on the release of a CIS file has the mark `cis-pending` or a line in `checks-library/cis-pending.txt`. The list and its test are deleted with its last line. `docs/coverage.md` has the CIS sections. The CIS coverage targets of "Coverage targets" count from then on.

**Files:** `checks-library/mapping/cis-ubuntu-24.04-1.0.0.toml` and `checks-library/mapping/cis-debian-<version>.toml` (Create, the Debian benchmark that Assumption A13 of the core document names), the area files of `checks-library/` (Modify: `cis-pending` removed from the checks that run on the release of a CIS file), `checks-library/cis-pending.txt` (Modify: the lines of these checks removed, or Delete with the last line), `crates/library-tool/src/coverage.rs` (Modify: the CIS shares per level), `docs/coverage.md` (Modify), `README.md` (Modify: the CIS coverage link). If CIS's answer refuses, the owner records it, `cis-pending` becomes `refs = "none"` with the reason "CIS declined", its list and the test of the list are deleted, and the CIS targets are withdrawn by the owner.

### Threat model

An approver can already approve any fix, so the exception operations add no power to that role. A compromised approver account can hide findings behind exceptions, at most for 365 days and only for the items it names. Each exception is a record line with the approver's user. A wrong mapping makes a coverage number wrong, not a target weaker.

### Testing

*   `crates/checks/tests/mapping_tests.rs`: the form of a mapping file and each refusal, a key outside the format among them, which guards against pasted text. Every listed check exists, runs on the benchmark's distribution and has no `refs`. The status equality. No `cis-pending` on a check that runs on the release of a CIS file. The mark `cis-pending` exactly on the checks of `checks-library/cis-pending.txt` that no mapping item lists, each refusal of that list, and no line for a check that runs on the release of a CIS file. These rules run on the embedded mapping files with the built-in library and on the fixtures in `crates/checks/tests/fixtures/mapping/`. The trace rule runs on the fixtures only, until every area is mapped. The STIG rule numbers in [check_library_catalogue.md](check_library_catalogue.md) are exactly those of the built-in Ubuntu 24.04 mapping of the version that the catalogue names under "How to read a row", so a mapping of another version beside it changes nothing. No test asks whether a listed check is in a profile, because the area format refuses a check outside `strict`.
*   `crates/checks/tests/format_tests.rs`: `refs` and `refs_reason`, with each refusal.
*   `crates/checks/tests/profile_tests.rs`: custom profiles with `add` and `remove`, the size limit and the content rows of the profile refusal table. The gateway's tests, not built yet, cover the file rows: a missing file, its kind, its owner and its mode.
*   `crates/gateway/tests/exceptions_tests.rs`: rebuild, replace, remove, expiry at the end of the date, `check_removed`, items, `covers` for full cover, partial cover, expired, removed, added after the run, and `requirement_not_met` through an excepted requirement.
*   `crates/gateway/tests/gateway_tests.rs`: the roles of the three operations, every row of the exception refusal table, the `exceptions` and `uncovered_items` keys on check lines, dependents, `profile_invalid` and `profile_unknown`, `report` with a benchmark and `unknown_benchmark`, `SEAWALL_TEST_NOW` only under `test-faults` (built).
*   `crates/cli/tests/cli_tests.rs`: the new commands and their exit codes.
*   `crates/library-tool/tests/coverage_tests.rs`: `docs/coverage.md` is current. `crates/library-tool/tests/import_stig_tests.rs`: `import-stig` on `crates/library-tool/tests/fixtures/xccdf-small.xml`, a synthetic file of three rules. The whole output, its form, no text of the file in it, and the refusals on copies of the file with one change each.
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

### Target Files

Not built yet, except `clock.rs` with its feature, `crates/checks/src/profile.rs`, `crates/checks/src/mapping.rs`, the STIG mapping of `checks-library/mapping/`, `checks-library/cis-pending.txt` and `crates/library-tool/src/import_stig.rs`. Paths are relative to the repository root.

*   `crates/gateway/src/clock.rs`: `now`, `today_utc`, `Date` and `SEAWALL_TEST_NOW` under the Cargo feature `test-faults` of `crates/gateway/Cargo.toml`.
*   `crates/xtask/src/main.rs`: `release-check`.
*   `crates/checks/src/profile.rs`: the form of a custom profile and its reasons.
*   `crates/gateway/src/profiles.rs`: the reading of the profile folder.
*   `crates/gateway/src/exceptions.rs`, and `exception add|remove|list` in `crates/cli/`: exceptions.
*   `crates/checks/src/mapping.rs`: the form of the mapping files. Built.
*   `checks-library/mapping/`: the mapping files. `stig-ubuntu-24.04-v1r7.toml` is built, with every item `unreviewed`.
*   `checks-library/cis-pending.txt`: the checks that wait for CIS. Built.
*   `crates/library-tool/src/import_stig.rs`: `import-stig`. Built.
*   `crates/library-tool/src/coverage.rs`: `coverage`, which writes `docs/coverage.md`.
*   `crates/gateway/src/check_flow.rs` and `crates/cli/`: `report --benchmark`.
*   `crates/range-test/src/main.rs`: the range cases `profile` and `exception`.

### Verification Plan

*   **`scripts/check.sh`**: the steps `test` (the tests of "Testing") and `release-check`.
*   **Range**: the `profile` and `exception` cases of `seawall-range-test`.
*   **Owner**: the letter of Q4, and CIS's answer before any CIS mapping file is committed.
