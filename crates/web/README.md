# crates/web

This crate is the library for the data of a later page. It reads the record itself, checks every line, and follows the record while the gateway writes. It folds the lines into the states of servers, runs and plans. It implements "11. `crates/web/`" and "Following the record" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

No program uses the crate yet. It has no screen and no command, it opens no socket, and it writes nothing.

## Use

1.  Make a `Source` with `Source::open` and the record folder.
2.  Call `Source::advance` with the current time. Each call reads a few files or looks once for new lines. If it gives `true`, call it again at once. If it gives `false`, wait for `POLL` first.
3.  Take the states from `Source::view`.
4.  To get the values that a server gave, read the lines again with `Source::lines`.

`Source::view` gives either the states or a trouble, never both:

| Trouble | Meaning | What ends it |
| --- | --- | --- |
| `Reading` | The first read, or a read of the whole record after something in it changed | The next calls of `Source::advance` |
| `Broken` | A line does not fit. The trouble names the file, the line and the reason | `Source::check_again`, after a person has looked at the record |
| `Lost` | The record is whole, but the last known line is not in it | `Source::check_again`, when the record that has the line is back. To accept another record, make a new `Source` |
| `Unreadable` | An I/O error. The source keeps what it has read | The next call of `Source::advance` that can read the record. If a file is gone, the source reads the whole record again |

A new `Source` accepts the record that is in the folder, for example after a damaged folder was moved aside. It cannot see a loss from before, so a person must decide this.

`Source::lines` can also give `Unreadable`. The view then stays open, and you can ask again.

The gateway takes back its newest line when the disk refuses it. The view then has a note in `taken_back`, and there is no trouble.

A person who removes the newest line causes the same note, so new lines do not end it. `Source::check_again` clears the note, even if nobody has seen it. To hide the note without a new read, remember the `seq` that you have shown.

While `whole` is false, the view has only the newest files. A server with no complete run in them has the answer `NotReadYet`.

A run counts as old after 36 hours. A run whose time is more than 5 minutes after now also counts as old, because its time cannot be right. A clean server with an old run is Not checked.

The record cannot say whether a started run still goes, whether a plan still waits, or what became of an approved plan. Ask the gateway, with `status` and `plan_show`.

## Files

*   [src/lib.rs](src/lib.rs): the public items.
*   [src/source.rs](src/source.rs): the first load, the look for new lines, and the troubles.
*   [src/fold.rs](src/fold.rs): the states of servers, their lanes and the runs. The rule for the current state is the one of `report` in [crates/gateway](../gateway/README.md).
*   [src/plans.rs](src/plans.rs): the plans of fixes and their states.
*   [tests/source_tests.rs](tests/source_tests.rs): a record that changes while a source follows it, and the first load.
*   [tests/fold_tests.rs](tests/fold_tests.rs): the states, the lanes and the plans.
*   [tests/by_hand.rs](tests/by_hand.rs): the checks of "Checks by hand".
*   [tests/support/mod.rs](tests/support/mod.rs): the record lines of the tests.

## Test

The build needs `helper/SHA256SUMS`. In a new clone, write it first with `cargo run --locked -p xtask -- helper-build`.

Run the tests of this crate from the repository root:

```sh
cargo test -p web --locked
```

## Checks by hand

The first check measures the time to read a record of 1 GB. Run it on a quiet machine, because a busy machine gives a longer time. The test prints the load before and after. The folder must be empty, and the test leaves the record in it:

```sh
SEAWALL_WEB_RECORD_OF_1_GB=<empty folder> cargo test --release --locked -p web --test by_hand -- --ignored --nocapture one_gigabyte
```

The second check compares the fold with the rule of `report` on a record of the test range. The artifact `fixes-record` of an `integration` run is such a record. The test prints the targets and the exit code in the form of `seawall report --json`:

```sh
SEAWALL_WEB_RANGE_RECORD=<record folder> cargo test --locked -p web --test by_hand -- --ignored --nocapture the_range_record
```
