# crates/web

This crate is the page of `seawall web`. It holds the server, which shows the page to the person who started it, and the library for its data. The library reads the record itself, checks every line, and follows the record while the gateway writes. It folds the lines into the states of servers, runs and plans. The crate implements "11. `crates/web/`" and "Following the record" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

The page shows the user and the role. No route gives the states of the record yet. [docs/page.md](../../docs/page.md) is the guide for the person, and [docs/threat-model.md](../../docs/threat-model.md) says what protects the page.

## The files of the page

The build script takes the page from `web/dist/` into the program. `web/dist/SHA256SUMS` lists the files, each as `<64 hex>  <name>`. Its last line has the name `sources` and is no file. The list must have `index.html`, and the other files are HTML, JavaScript, CSS, SVG or WOFF2. When a file does not fit its line, the build ends with the reason. Without the list, everything builds, and `seawall web` ends with `page_missing`. `cargo run --locked -p xtask -- web-build` writes this folder from the source in [web/](../../web/README.md).

## The contract between the page and the server

[web/src/session.ts](../../web/src/session.ts) is the page's half of this contract. A page must do this:

1.  Take the code from the part of the address after `#`, and remove it from the address at once with `history.replaceState`. Do the same at the event `hashchange`. The browser loads nothing when a person pastes a new address into the same tab.
2.  Send `POST /api/session` with the body `{"code":"<code>"}`, through `fetch` in its default mode. The answer is `{"key":"<key>"}`.
3.  Keep the key in `sessionStorage`, and send it as `Authorization: Bearer <key>`.
4.  Ask `GET /api/state` once at each load. The answer is `{"user":"<name>","role":"operator"}`, with `approver` or null as the other roles.
5.  End the session with `POST /api/end`, which answers 204.
6.  At a 403, forget the key and say that a new address comes from the terminal.
7.  Give up a request after 30 seconds. Then keep the key, and say that the session can still be open and how to end it in the terminal.
8.  Show no user and no "End this session" while a new address opens.

The content policy lets the page load only its own files. It refuses inline scripts, inline styles and `innerHTML` without a trusted type. The one trusted type policy that it allows has the name `seawall`.

## Use the record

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
*   [src/server.rs](src/server.rs): the server: the port, the places, the checks of each request, the routes and the headers.
*   [src/request.rs](src/request.rs): the reading of one request, with its limits and its deadline.
*   [src/session.rs](src/session.rs): the code and the session.
*   [src/caller.rs](src/caller.rs): the check of the user at the other end of a connection, on Linux.
*   [src/page.rs](src/page.rs), [src/page_list.rs](src/page_list.rs) and [build.rs](build.rs): the files of the page in the program.
*   [src/source.rs](src/source.rs): the first load, the look for new lines, and the troubles.
*   [src/fold.rs](src/fold.rs): the states of servers, their lanes and the runs. The rule for the current state is the one of `report` in [crates/gateway](../gateway/README.md).
*   [src/plans.rs](src/plans.rs): the plans of fixes and their states.
*   [src/server_tests.rs](src/server_tests.rs): the server on a real socket.
*   [tests/page/](tests/page/): the small page of these tests, which keeps the contract.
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

On Linux, three tests connect as the user `nobody`, with `sudo -n` and `python3`. Without a `sudo` that asks for nothing, they say that they did not run. With `CI=true`, they fail instead.

## Checks by hand

To try the page in a browser, build it and start the command:

```sh
cargo run --locked -p xtask -- web-build
cargo run --locked -p cli -- web
```

Paste the address into the browser and check these points:

*   The page says your user and your role.
*   The address line has no code any more.
*   The page still says your user after a reload.
*   A new address in the same tab opens the page again.
*   "End this session" ends it, also after a reload.
*   The console of the browser shows no refusal by the content policy.

The next check measures the time to read a record of 1 GB. Run it on a quiet machine, because a busy machine gives a longer time. The test prints the load before and after. The folder must be empty, and the test leaves the record in it:

```sh
SEAWALL_WEB_RECORD_OF_1_GB=<empty folder> cargo test --release --locked -p web --test by_hand -- --ignored --nocapture one_gigabyte
```

The last check compares the fold with the rule of `report` on a record of the test range. The artifact `fixes-record` of an `integration` run is such a record. The test prints the targets and the exit code in the form of `seawall report --json`:

```sh
SEAWALL_WEB_RANGE_RECORD=<record folder> cargo test --locked -p web --test by_hand -- --ignored --nocapture the_range_record
```
