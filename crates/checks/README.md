# crates/checks

This crate holds the checks of Seawall: the check library of "Check format", "Profiles" and "Exit codes" in [docs/designs/check_library.md](../../docs/designs/check_library.md).
Its checks are `[[check]]` entries of area files, one file per area.
The area files are in [checks-library/](../../checks-library/README.md).
A check lists its reads, gives its state on a target from their outcomes, and builds the plan of a finding item.
A check with the key `evaluator` has code of this crate in place of its list of reads.

The crate also gives the checks of the built-in profiles `baseline` and `strict`.
A custom profile is a built-in one with some checks added and some removed.
`parse_profile` takes the name and the text of a custom profile, and gives the profile or the reason why it is not valid.
`Library::resolve` gives the checks of the profile.
No program uses custom profiles yet.
The crate also says whether a stored line counts as accepted for the exit code.

Outside check files are the second kind of check file.
Each one describes a weakness of a domain that is seen from outside a server.
`OutsideLibrary` loads them.
"Outside checks" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md#outside-checks) gives their format.
The files are in [checks-library/outside/](../../checks-library/README.md#outside-check-files), with the host labels and the DKIM selectors.
The gateway uses all of them in a run of `discover`.

`TemplateSet::parse` reads the nuclei template set and refuses one that breaks its form or a safety rule.
Only the maintainer tool `seawall-data` of [crates/data-tool](../data-tool/README.md) uses it.

## Files

*   [src/lib.rs](src/lib.rs): the class of a check and the re-exports of the library types.
    It also re-exports `Fact` and the closed lists `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS` with their types from [crates/protocol](../protocol/README.md).
    The argument forms and Debian version order come from there too.
*   [src/library.rs](src/library.rs): the library API: it loads the area files and gives the checks, their evaluation, their plans, the checks of built-in and custom profiles, and `counts_as_accepted`.
    "Check format", "Profiles" and "Exit codes" of the design define what each part does.
    `Check::explanation` gives the explanation of a check in plain words.
    `Library::built_in` refuses a check that has no explanation and no line in [checks-library/explanation-missing.txt](../../checks-library/explanation-missing.txt).
    The page of `seawall web` shows the explanations.
*   [src/left_out.rs](src/left_out.rs): `LeftOut`, the folders that the scan behind a clean line left out, their words for the command line and the page, and whether two clean results mean the same for a person.
*   [src/profile.rs](src/profile.rs): the form of a custom profile, and `ProfileError` with the reasons why one is not valid.
    "Custom profiles" of [docs/designs/check_library_profiles.md](../../docs/designs/check_library_profiles.md) gives the rules.
*   [src/format.rs](src/format.rs): the area-file format and its refusals, and `FormatError`.
    It also reads the keys `refs` and `refs_reason`, which say why no benchmark mapping lists a check.
    It checks the form of an explanation, the keys `problem`, `problem_one`, `means` and `why`.
*   [src/mapping.rs](src/mapping.rs): the form of a benchmark mapping and its refusals, and `built_in`, which loads the embedded mapping files.
    "Mapping files" of [docs/designs/check_library_profiles.md](../../docs/designs/check_library_profiles.md) defines the form.
    The gateway does not read the mappings yet.
*   [src/outside.rs](src/outside.rs): the format of an outside check file and its refusals, and the closed list of observations.
    `OutsideLibrary` holds the built-in files.
    The module also gives the state of one result and of a check line.
    The active observations and the port list are not built yet.
*   [src/tables.rs](src/tables.rs): the lists that `firewall.toml` repeats in its checks, the management ports and the expected listeners.
    Its table `SUPPORTED_RELEASES` has the end of the security support of each release that Seawall knows.
    `range_release` names the release of the test range that stands in for another one.
    The tests fail when an area file differs from a list, or when a release of the library has no row.
*   [src/evaluators.rs](src/evaluators.rs): the closed list of the key `evaluator`, with the reads and the item keys of each name.
*   [src/advisory_checks.rs](src/advisory_checks.rs): the evaluators that compare the installed packages with the security data, and the installed kernels with the running one.
    The caller gives the data of [crates/advisories](../advisories/README.md) as an `AdvisoryView`.
    "The index and the evaluators" and "The checks" of [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md) give the rules.
    No built-in check uses an evaluator yet.
*   [src/compare.rs](src/compare.rs): the comparisons of "Check format", and which of them fit the values of each fact and field.
    The loader refuses a comparison that can never match or never miss, so that a misspelled value cannot make a check always clean.
*   [src/plants.rs](src/plants.rs): the loader of [range/plants.toml](../../range/plants.toml), the plants of the test range, and the actions of each machine.
    "Range formats" of [docs/designs/check_library.md](../../docs/designs/check_library.md) gives the format.
    `seawall-library plants` of [crates/library-tool](../library-tool/README.md) writes the actions as a script.
*   [src/draft.rs](src/draft.rs): writes packages and their fixed versions as a draft check in an area file, and reads them back.
    It also says which of the values an advisory text holds.
    The rules are in "The draft form and its rendering" of [docs/designs/models_local_operation.md](../../docs/designs/models_local_operation.md).
*   [src/osv.rs](src/osv.rs): takes the packages and fixed versions from one OSV advisory record, and lists each entry that it skips with the reason.
    The rules are in "Structured import (OSV)" of the same design.
    The commands that use `draft.rs` and `osv.rs` are not built yet.
*   [src/nuclei.rs](src/nuclei.rs): the form of the nuclei template set, its safety rules, and the one text form in which the file is written.
    "Nuclei template set" of [checks-library/README.md](../../checks-library/README.md) gives the rules.
*   [src/areas.txt](src/areas.txt): the names of the areas, one per line.
*   [build.rs](build.rs): embeds `checks-library/<area>.toml` for each area of `src/areas.txt` whose file exists.
    It also embeds each `.toml` file of `checks-library/mapping/`, and none when that folder is missing.
    It skips the other files of both folders.
*   [tests/format_tests.rs](tests/format_tests.rs): the area format and its refusals, and the closed lists of `crates/protocol` against the design documents.
    The test reads "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md), and the Status cells of the fact, health type and step type tables of [docs/designs/check_library.md](../../docs/designs/check_library.md).
    So a new fact, health type or step type changes the code and the documents together.
*   [tests/advisory_checks_tests.rs](tests/advisory_checks_tests.rs): the evaluators on package lists, with synthetic advisory data.
*   [tests/library_tests.rs](tests/library_tests.rs): the checks of each profile, the plans, and each function of the library.
*   [tests/explanation_tests.rs](tests/explanation_tests.rs): the wording rules of the explanations, on every built-in text.
    It also refuses a new id in the list of the missing explanations.
    "Explain a check" of [CONTRIBUTING.md](../../CONTRIBUTING.md) gives the rules.
*   `tests/facts_*.rs`, one file for each area or group of facts: each check of the built-in library against its expected keys and values.
    [tests/common/](tests/common/) holds the functions that they share, and the fixed lists of the checks of an area.
    These lists grow with each new check, as "Add a check" of [CONTRIBUTING.md](../../CONTRIBUTING.md) says.
*   [tests/profile_tests.rs](tests/profile_tests.rs): the checks that custom profiles give, and each reason and limit of their form.
*   [tests/outside_format_tests.rs](tests/outside_format_tests.rs): each refusal of an outside check file and of a list of names.
    It also tests the states of a result and of a check line.
*   [tests/outside_library_tests.rs](tests/outside_library_tests.rs): the built-in outside files against the tables and lists of "Outside checks", and the rules of their guidance texts.
    A new outside check changes the design and the files together.
*   [tests/plant_tests.rs](tests/plant_tests.rs): each check of the built-in library on the planted and clean values of `range/plants.toml`, and the refusals of that format.
    A new check needs a plant and no new test, but its id goes into the fixed lists of this file, as "Add a check" of [CONTRIBUTING.md](../../CONTRIBUTING.md) says.
*   [tests/mapping_tests.rs](tests/mapping_tests.rs): the form of a mapping file, and the rules that compare the mapping files with the library.
    It compares [checks-library/cis-pending.txt](../../checks-library/cis-pending.txt), the list of the checks that wait for CIS, with the marks of the area files and the rows of [the catalogue](../../docs/designs/check_library_catalogue.md).
    It also compares the STIG rule numbers of the catalogue with the mapping of the version that the catalogue names.
    One rule says that every check has a mapping or a mark, and that a person has reviewed every item.
    It is not on yet for the library and runs only on the made-up files of [tests/fixtures/mapping/](tests/fixtures/mapping/).
*   [tests/draft_tests.rs](tests/draft_tests.rs): the exact bytes of a draft, its round trip, each refusal and the marks.
*   [tests/osv_tests.rs](tests/osv_tests.rs): each rule and each limit of the import.
    The records in [tests/fixtures/osv/](tests/fixtures/osv/) are synthetic.
*   [tests/comparison_tests.rs](tests/comparison_tests.rs): each comparison on values, and which comparisons fit which fact.
    [tests/fixtures/comparisons/](tests/fixtures/comparisons/) holds the comparisons that every fact is tried with in `common.txt`, and one file for each fact.
*   [tests/nuclei_templates.rs](tests/nuclei_templates.rs): the committed template set, and each rule and limit of the form.
    It also checks that the documents name the values of the rules.
*   [tests/generated_tests.rs](tests/generated_tests.rs): the import on generated records.
*   [tests/fixtures/range/](tests/fixtures/range/README.md): raw command outputs from the clean range machines of Debian 13 and Ubuntu 24.04, and the account and login files of the images of Debian 12 and Ubuntu 22.04.
    The parsers of the facts copy their fixtures from them.
    [crates/protocol/tests/tables_tests.rs](../protocol/tests/tables_tests.rs) reads the `stat-paths` and `stat-globs` files.
    `facts_accounts.rs` reads the account and login files of the four releases.
    No test reads the others.

## Distributions

Each check lists the values of `os_release` that it runs on, such as `debian 12` and `ubuntu 24.04`.
A release of RHEL, Rocky Linux or AlmaLinux has the major number only, such as `rocky 9` for the value `rocky 9.9`.
`boot-os-supported` lists the patterns `debian *` and `ubuntu *`, which match every release.
It also lists release 9 and 10 of RHEL, Rocky Linux and AlmaLinux.
On a target of another distribution, `Check::evaluate` gives `skipped`, and the gateway writes no line for the check.
`Library::without_rule` gives the number of such checks for a release.
When the distribution is not known, every check is `check_failed` with the reason `no_distribution`.
A read can give another comparison for one distribution in `finding_when_by_distribution`, and another meaning of an unset value in `unset_is_by_distribution`.
`package-below-fixed` uses it for the fixed versions of Debian 13, Ubuntu 22.04 and Ubuntu 24.04.

The gateway uses this crate in `crates/gateway/src/check_flow.rs`: it loads `Library::built_in` once at start, and evaluates each check with `Check::evaluate`.
Its `crates/gateway/src/read.rs` takes `Fact` and the argument forms from `crates/protocol`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p checks --locked
```
