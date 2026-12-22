# crates/checks

This crate holds the checks of Seawall: the check library of "Check format", "Profiles" and "Exit codes" in [docs/designs/check_library.md](../../docs/designs/check_library.md).
Its checks are `[[check]]` entries of area files, one file per area.
The area files are in [checks-library/](../../checks-library/README.md).
A check lists its reads, gives its state on a target from their outcomes, and builds the plan of a finding item.

The crate also gives the checks of the built-in profiles `baseline` and `strict`.
It says whether a stored line counts as accepted for the exit code.

## Files

*   [src/lib.rs](src/lib.rs): the class of a check and the re-exports of the library types.
    The closed lists `FACTS`, `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS` live in [crates/protocol](../protocol/README.md), with the types `Fact`, `StepType` and `Health`.
    This crate re-exports them.
    The argument forms and Debian version order also come from `crates/protocol`.
*   [src/library.rs](src/library.rs): the library API.
    `Library::built_in` loads the embedded area files, and `Library::parse_area` loads the text of one.
    `Library::profile` gives the checks of `baseline` or `strict`, and `Library::check` one check by id.
    `Check::needed_reads` lists the reads of a check.
    `Check::evaluate` gives its state from a `Context` of read outcomes, requirement states and the day, a `YYYY-MM-DD` text.
    `Check::runs_on` says whether a check runs on a distribution.
    `Check::names_exact_releases` is false for a check with a pattern.
    When the only failed reads are of facts that the helper does not know, a check that is not a finding is `not_checked` with `helper_too_old`.
    `Check::can_have_item` says whether a finding of the check can have an item with a given key.
    `Check::plan` gives the `PlanSpec` of a finding item: the step, its words, and the health checks of the step type.
    `Check::no_plan` says why no finding of a check gets a plan: the check is human-only, or the helper does not perform its step type yet.
    `Check::step_is_performed` says whether a finding of a check can get a plan.
    The key of an item of `listening_ports` is `<protocol>/<port>`, that of `unit` is the unit, and that of any other fact with fields except `sudo_rules` is the first field.
    An item of `sudo_rules` has the whole line as its key, because many rules can come from one file.
    An item of `duplicate_field` has the shared value as its key.
    For `pam_stack`, one item has the service as its key and each matching rule as a field.
    `counts_as_accepted` is the rule of "Exit codes".
    Its `State` has five states and is re-exported as `checks::State`.
*   [src/format.rs](src/format.rs): the area-file format and its refusals, and `FormatError`.
    A check inherits the keys of `[defaults]` that it does not set.
    The format refuses an unknown key at any level, so `evaluator`, `refs` and `refs_reason` are refused until their parts are built.
    It refuses a pattern in `distributions`, such as `debian *`, unless every read of the check is `os_release`.
    It also refuses a check in `requires` that does not run on each distribution of the check that requires it, and a step type that the helper does not perform yet, except `sshd_set`, `config_set`, `account_lock_empty`, `account_nologin`, `firewall_default_drop` and `service_disable`.
    It refuses a check that has more than 12 reads together with all its requirements.
    `sshd_set` needs a `setting` of the table `sshd_settings`, and the check must read the `sshd_option` of its keyword.
    The step `config_set` needs one of the table `config_settings`, and the check must read the `config_value` of its file and key.
    `service_disable` needs a `unit` of the table `units_disable`, and the check must read the fact `unit`.
*   [src/tables.rs](src/tables.rs): the lists that `firewall.toml` repeats in its checks, the management ports and the expected listeners, and `SUPPORTED_RELEASES`, the ends of the security support of each Debian and Ubuntu release.
    `RELEASES_READ_ON` is the day on which its dates were read.
    The tests fail when an area file differs from a list.
    They also fail when a release of the library has no row.
    A check that names exact releases must cover the four of the library.
    The list `LEFT_OUT` of the tests holds the exceptions, and it is empty today.
*   [src/compare.rs](src/compare.rs): the 20 comparisons of "Check format".
    `Comparison::fits` says whether a comparison fits the value form of a fact.
    On today's 27 facts, `equals`, `not_equals`, `in`, `not_in`, `has_line`, `lacks_line`, `not_empty` and `version_below` fit a fact.
    `int_below` and `int_above` fit `sshd_option`, `config_value` and `limits`, and `list_has_any` fits the first two.
    `mode_exceeds`, `word_missing` and `word_present` fit only `config_value`.
    `any_line` and `no_line` fit `sshd_match_keywords`, `listening_ports`, `firewall_input`, `seawall_tables`, `unit`, `active_units`, `pam_stack`, `accounts`, `groups`, `shells`, `root_path`, `shell_settings`, `sudo_defaults` and `sudo_rules`, whose lines have fields.
    A line of `sshd_match_keywords` or `shells` has one field.
    The field comparisons can be `equals`, `not_equals`, `in` and `not_in`.
    The port of `listening_ports`, the restart count of `active_units`, the numbers of `accounts` and `groups`, the value of `shell_settings` and the value of `sudo_defaults` also take `int_below` and `int_above`.
    The modes of `accounts` and `root_path` take `mode_exceeds`.
    The owner and the group of `root_path` take `owner_not` and `group_not_in`.
    The arguments of a `pam_stack` rule and the tags of a `sudo_rules` line also take `word_missing` and `word_present`.
    A word for the tags must be a tag, such as `NOPASSWD`.
    The loader refuses a field value that the fact cannot print, and a bound that finds every value of the field or none.
    `support_ended` fits only `os_release`, and it compares the day with `SUPPORTED_RELEASES`.
    `owner_not` and `group_not_in` fit no fact as a whole.
    `duplicate_field` fits `accounts` and `groups`.
    `has_line` and `lacks_line` do not fit `shell_settings`, whose value is always three lines.
    `file_meta` takes only `equals`, `not_equals`, `in` and `not_in`.
    `glob_meta` takes these four, `has_line` and `lacks_line`.
*   [src/plants.rs](src/plants.rs): the loader of [range/plants.toml](../../range/plants.toml), the plants of the test range.
    `Plants::parse` checks the file against a `Library`.
    Each plant names a check of the library and the distributions it plants.
    The plant of a check with a pattern must list `distributions`, each an exact release.
    A plant without a variant gives one planted and one clean value for each read of the check.
    A variant's plant has planted values only, and a read without one fails on the variant.
    The fact must be able to print each value.
    The loader refuses an unknown key at any level.
    Of the closed list of actions, it builds `write_file`, `append_line`, `chmod`, `set_field`, `systemctl` (`enable-now`, `try-reload-or-restart`, `mask-now` and `unmask`), `useradd` (password `empty`), `install_package` and `remove_package`.
    It refuses the other actions as not built yet.
    A plant without a variant or `not_on_range` needs one or more `planted` actions.
    The loader refuses `/` and any path that ends in `/` as the path of `write_file`, `append_line` and `chmod`.
    `set_field` changes one field, but not the name, of the entries of a name in `/etc/passwd`, `/etc/shadow` or `/etc/group`.
    `Plants::actions` gives the actions of a machine of the role `default`, `clean` or `planted`, with an optional variant.
    The plants of a variant come before the first plant that writes an entry of an account file.
    A `default` machine runs no action on any distribution.
    `seawall-library plants` of [crates/library-tool](../library-tool/README.md) writes them as a script.
*   [src/draft.rs](src/draft.rs): draft checks.
    `render` writes packages and their fixed versions as an area file `packages` with one human-only check.
    `triples` reads them back from a check.
    `marks` says which of the values an advisory text holds.
    The rules are in "The draft form and its rendering" of [docs/designs/models_local_operation.md](../../docs/designs/models_local_operation.md).
*   [src/osv.rs](src/osv.rs): `convert` takes the packages and fixed versions from one advisory record in the OSV format.
    It lists each entry that it skips with the reason, and refuses a record of an unknown form.
    The rules are in "Structured import (OSV)" of the same design.
    The commands that use `draft.rs` and `osv.rs` are not built yet.
*   [src/areas.txt](src/areas.txt): the names of the 17 areas, one per line.
*   [build.rs](build.rs): embeds `checks-library/<area>.toml` for each area of `src/areas.txt` whose file exists.
    It skips the other files of the folder.
*   [tests/format_tests.rs](tests/format_tests.rs): each refused form of the area format, and an area file with `[defaults]` and an override.
    A test checks the lists against "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).
    It also reads the "Status" cells of the fact, health type and step type tables of [docs/designs/check_library.md](../../docs/designs/check_library.md).
    Each fact or health type of a `built` row must be in `crates/protocol`, and none of a `not built yet` row is there.
    For step types, the `built` rows and the names in "Closed lists" must be those of `IMPLEMENTED_STEPS`, and all rows together those of `STEP_TYPES`.
    Each step type that the helper performs must have the health types of its row in "Health types".
*   [tests/library_tests.rs](tests/library_tests.rs): loads the built-in library.
    It holds each check to its area, class, profiles, distributions and exposure.
    The table `SSHD_CHECKS` gives the exposure, the profiles, the setting and the keywords of each check of the SSH options.
    `SERVICE_CHECKS` gives the exposure, the profiles, the `unit` of the fix and the reads of each check of `services`.
    The edge values of those checks and each weak algorithm have a test.
    `ACCOUNT_CHECKS` gives the exposure, the profiles, the step type with its setting and the reads of each check of the account and login files.
    A test gives those checks the files of each cloud image and compares their states with `checks-library/expected/`.
    It holds the checks of the base machines to what `range/README.md` and `range/machines.toml` plant.
    It evaluates the firewall checks on each kind of value.
    It checks the plan of each reversible check whose step the helper performs.
    It tests every comparison, `Check::evaluate`, `Check::plan`, the profiles and `counts_as_accepted`.
    It also checks that each `.toml` file of `checks-library/` is an area of `src/areas.txt`.
*   [tests/plant_tests.rs](tests/plant_tests.rs): loads `range/plants.toml` against the built-in library.
    Every check needs a plant, or a `not_on_range` entry, for each distribution it lists.
    A check with a pattern needs one for each release that the other checks list.
    The test names each check that has none.
    Each check is a finding on its planted values and clean on its clean values.
    A variant gives a finding, or `check_failed` when a read has no planted value.
    At most one check in twenty can have `not_on_range` and no variant that plants it.
    The plants of `package-below-fixed` install the versions of the images of `range/machines.toml`, and every plant of one package on one distribution installs the same version.
    No package install or service action can follow an odd account entry.
    The test also checks the actions of each role and each refusal of the format.
    A new check needs a plant and no new test.
    Its id goes into the fixed lists of this file and of `library_tests.rs`, as "Add a check" of [CONTRIBUTING.md](../../CONTRIBUTING.md) says.
*   [tests/draft_tests.rs](tests/draft_tests.rs): the exact bytes of a draft, the round trip of `checks-library/packages.toml`, each refusal and the marks.
*   [tests/osv_tests.rs](tests/osv_tests.rs): each rule of the import and each limit.
    The records in [tests/fixtures/osv/](tests/fixtures/osv/) are synthetic.
*   [tests/fixtures/range/](tests/fixtures/range/README.md): raw command outputs from the clean range machines of Debian 13 and Ubuntu 24.04, and the account and login files of the images of Debian 12 and Ubuntu 22.04.
    The parsers of the facts copy their fixtures from them.
    [crates/protocol/tests/tables_tests.rs](../protocol/tests/tables_tests.rs) reads the `stat-paths` and `stat-globs` files.
    `library_tests.rs` reads the account and login files of the four releases.
    No test reads the others.

## Distributions

Each check lists the values of `os_release` that it runs on, such as `debian 12` and `ubuntu 24.04`.
`boot-os-supported` lists the patterns `debian *` and `ubuntu *`, which match every release.
On a target of another distribution, `Check::evaluate` gives `skipped`, and the gateway writes no line for the check.
When the distribution is not known, every check is `check_failed` with the reason `no_distribution`.
A read can give another comparison for one distribution in `finding_when_by_distribution`.
`package-below-fixed` uses it for the fixed versions of Debian 13, Ubuntu 22.04 and Ubuntu 24.04.

The gateway uses this crate in `crates/gateway/src/check_flow.rs`: it loads `Library::built_in` once at start, and evaluates each check with `Check::evaluate`.
Its `crates/gateway/src/read.rs` takes `FACTS` and the argument forms from `crates/protocol`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p checks --locked
```