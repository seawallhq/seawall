# crates/checks

This crate holds the checks of Seawall. It has two APIs.

The gateway uses the first: the check files of the base design, one file per check. The crate loads a check file and refuses one that breaks the format. It turns the value of a fact into a state: `clean`, `finding` or `check_failed`. It builds the plan of a finding: the step type, its parameters and the health checks.

This API implements "Check files", "Closed lists" and "4. `crates/checks/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md). The format is in [Check files](../../docs/designs/seawall.md#check-files).

The second is the library API of the check library, in "Check format", "Profiles" and "Exit codes" of [docs/designs/check_library.md](../../docs/designs/check_library.md). Its checks are `[[check]]` entries of area files, one file per area. A check lists its reads, gives its state on a target from their outcomes, and builds the plan of a finding item.

The API also gives the checks of the built-in profiles `baseline` and `strict`. It says whether a stored line counts as accepted for the exit code. The gateway does not use this API yet, and [checks-library/](../../checks-library/README.md) holds no area file yet, so the built-in library is empty.

## Files

*   [src/lib.rs](src/lib.rs): the first API, `parse` and `load`, `CheckFile::state` and `CheckFile::plan`, and the re-exports of the second. The closed lists `FACTS`, `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS` live in [crates/protocol](../protocol/README.md), with the types `Fact`, `StepType` and `Health`. This crate re-exports them. The argument forms and Debian version order also come from `crates/protocol`.
*   [src/library.rs](src/library.rs): the library API. `Library::built_in` loads the embedded area files, and `Library::parse_area` loads the text of one. `Library::profile` gives the checks of `baseline` or `strict`, and `Library::check` one check by id. `Check::needed_reads` lists the reads of a check. `Check::evaluate` gives its state from a `Context` of read outcomes and requirement states. `Check::plan` gives the `PlanSpec` of a finding item. `counts_as_accepted` is the rule of "Exit codes". Its `State` has five states and stays at `checks::library::State`, because `checks::State` is the state of the first API.
*   [src/format.rs](src/format.rs): the area-file format and its refusals, and `FormatError`, which both APIs use. A check inherits the keys of `[defaults]` that it does not set. The format refuses an unknown key at any level, so `evaluator`, `refs` and `refs_reason` are refused until their parts are built.
*   [src/compare.rs](src/compare.rs): the 19 comparisons of "Check format". `Comparison::fits` says whether a comparison fits the value form of a fact. On today's 8 facts, only `equals`, `not_equals`, `in`, `not_in`, `has_line`, `lacks_line`, `not_empty` and `version_below` fit a fact.
*   [src/areas.txt](src/areas.txt): the names of the 17 areas, one per line.
*   [build.rs](build.rs): embeds `checks-library/<area>.toml` for each area of `src/areas.txt` whose file exists. It skips the other files of the folder.
*   [tests/format_tests.rs](tests/format_tests.rs): each refused form of both formats, and the states of the first API. It loads one valid file for each row of the table in "Check files", and an area file with `[defaults]` and an override. A test checks the lists against "Closed lists" of the design. It also reads the "Status" cells of the fact, health type and step type tables of [docs/designs/check_library.md](../../docs/designs/check_library.md). Each name of a `built` row must be in `crates/protocol`, and no name of a `not built yet` row is there.
*   [tests/library_tests.rs](tests/library_tests.rs): loads every check file of [checks-library/](../../checks-library/). Each file must match its row of the table in "Check files", and its lists must match what `range/README.md` and `range/machines.toml` plant. It tests every comparison, `Check::evaluate`, `Check::plan`, the profiles, the built-in library and `counts_as_accepted`. It also checks that each `.toml` file of `checks-library/` is an area file or a check file of the base design.
*   [tests/fixtures/range/](tests/fixtures/range/README.md): raw command outputs from the clean range machine of each distribution. The parsers of the facts copy their fixtures from them. No test reads them.

## Package checks

A `package_version` file holds a fixed version for each distribution, because one release's fixed version does not fit another. The key is the value of the fact `os_release`, such as `debian 13` or `ubuntu 24.04`. `CheckFile::state` takes the read of `os_release` on the same target. When that read is missing, failed or of another form, the state is `check_failed` with the reason `no_distribution`. When the file has no fixed version of the package for that distribution, the reason is `unknown_distribution`.

The gateway uses this crate in `crates/gateway/src/check_flow.rs` to parse its built-in check files and to give the state of each read with `CheckFile::state`. Its `crates/gateway/src/read.rs` takes `FACTS` and the argument forms from `crates/protocol`.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p checks --locked
```
