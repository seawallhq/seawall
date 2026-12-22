# crates/checks

This crate holds the checks of Seawall: the check library of "Check format", "Profiles" and "Exit codes" in [docs/designs/check_library.md](../../docs/designs/check_library.md). Its checks are `[[check]]` entries of area files, one file per area. The area files are in [checks-library/](../../checks-library/README.md). A check lists its reads, gives its state on a target from their outcomes, and builds the plan of a finding item.

The crate also gives the checks of the built-in profiles `baseline` and `strict`. It says whether a stored line counts as accepted for the exit code.

## Files

*   [src/lib.rs](src/lib.rs): the class of a check and the re-exports of the library types. The closed lists `FACTS`, `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS` live in [crates/protocol](../protocol/README.md), with the types `Fact`, `StepType` and `Health`. This crate re-exports them. The argument forms and Debian version order also come from `crates/protocol`.
*   [src/library.rs](src/library.rs): the library API. `Library::built_in` loads the embedded area files, and `Library::parse_area` loads the text of one. `Library::profile` gives the checks of `baseline` or `strict`, and `Library::check` one check by id. `Check::needed_reads` lists the reads of a check. `Check::evaluate` gives its state from a `Context` of read outcomes and requirement states. `Check::plan` gives the `PlanSpec` of a finding item: the step, its words, and the health checks of the step type. A step type that the helper does not perform yet gives no plan. `counts_as_accepted` is the rule of "Exit codes". Its `State` has five states and is re-exported as `checks::State`.
*   [src/format.rs](src/format.rs): the area-file format and its refusals, and `FormatError`. A check inherits the keys of `[defaults]` that it does not set. The format refuses an unknown key at any level, so `evaluator`, `refs` and `refs_reason` are refused until their parts are built. It also refuses a step type that the helper does not perform yet.
*   [src/compare.rs](src/compare.rs): the 19 comparisons of "Check format". `Comparison::fits` says whether a comparison fits the value form of a fact. On today's 8 facts, only `equals`, `not_equals`, `in`, `not_in`, `has_line`, `lacks_line`, `not_empty` and `version_below` fit a fact.
*   [src/plants.rs](src/plants.rs): the loader of [range/plants.toml](../../range/plants.toml), the plants of the test range. `Plants::parse` checks the file against a `Library`. Each plant names a check of the library and the distributions it plants. It gives one planted and one clean value for each read of the check, and the fact must be able to print each value. The loader refuses an unknown key at any level. Of the closed list of actions, it builds `write_file`, `append_line`, `systemctl` (`enable-now` and `try-reload-or-restart`), `useradd` (password `empty`) and `install_package`. It refuses the other actions as not built yet. A plant without a variant or `not_on_range` needs one or more `planted` actions. The loader refuses `/` and any path that ends in `/` as the path of `write_file` and `append_line`. `Plants::actions` gives the actions of a machine of the role `default`, `clean` or `planted`, with an optional variant. A `default` machine runs no action on any distribution. `seawall-library plants` of [crates/library-tool](../library-tool/README.md) writes them as a script.
*   [src/areas.txt](src/areas.txt): the names of the 17 areas, one per line.
*   [build.rs](build.rs): embeds `checks-library/<area>.toml` for each area of `src/areas.txt` whose file exists. It skips the other files of the folder.
*   [tests/format_tests.rs](tests/format_tests.rs): each refused form of the area format, and an area file with `[defaults]` and an override. A test checks the lists against "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md). It also reads the "Status" cells of the fact, health type and step type tables of [docs/designs/check_library.md](../../docs/designs/check_library.md). Each fact or health type of a `built` row must be in `crates/protocol`, and none of a `not built yet` row is there. For step types, the `built` rows and the names in "Closed lists" must be those of `IMPLEMENTED_STEPS`, and all rows together those of `STEP_TYPES`. Each step type that the helper performs must have the health types of its row in "Health types".
*   [tests/library_tests.rs](tests/library_tests.rs): loads the built-in library. It holds the four checks to their areas, class, profiles, distributions and reads, and to what `range/README.md` and `range/machines.toml` plant. It checks the plan of each reversible check. It tests every comparison, `Check::evaluate`, `Check::plan`, the profiles and `counts_as_accepted`. It also checks that each `.toml` file of `checks-library/` is an area of `src/areas.txt`.
*   [tests/plant_tests.rs](tests/plant_tests.rs): loads `range/plants.toml` against the built-in library. Every check needs a plant, or a `not_on_range` entry, for each distribution it lists. The test names each check that has none. Each check is a finding on its planted values and clean on its clean values. A variant gives a finding, or `check_failed` when a read has no planted value. The package plants install the versions of the images of `range/machines.toml`. The test also checks the actions of each role and each refusal of the format. A new check needs a plant and no new test code.
*   [tests/fixtures/range/](tests/fixtures/range/README.md): raw command outputs from the clean range machine of each distribution. The parsers of the facts copy their fixtures from them. No test reads them.

## Distributions

Each check lists the values of `os_release` that it runs on, such as `debian 13` and `ubuntu 24.04`. On a target of another distribution, `Check::evaluate` gives `skipped`, and the gateway writes no line for the check. When the distribution is not known, every check is `check_failed` with the reason `no_distribution`. A read can give another comparison for one distribution in `finding_when_by_distribution`. `package-below-fixed` uses it for the fixed version of Ubuntu 24.04.

The gateway uses this crate in `crates/gateway/src/check_flow.rs`: it loads `Library::built_in` once at start, and evaluates each check with `Check::evaluate`. Its `crates/gateway/src/read.rs` takes `FACTS` and the argument forms from `crates/protocol`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p checks --locked
```
