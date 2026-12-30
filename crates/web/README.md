# crates/web

This crate is the page of `seawall web`. It holds the server, which shows the page to the person who started it, and the library for its data. The library reads the record itself, checks every line, and follows the record while the gateway writes. It folds the lines into the states of servers, runs and plans. The crate implements "11. `crates/web/`" and "Following the record" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

The page shows the servers of the scope file with their states. One server, one problem, the fixes, one fix and the lines of the record each have a screen. [docs/page.md](../../docs/page.md) is the guide for the person, and [docs/threat-model.md](../../docs/threat-model.md) says what protects the page.

## The files of the page

The build script takes the page from `web/dist/` into the program. `web/dist/SHA256SUMS` lists the files, each as `<64 hex>  <name>`. Its last line has the name `sources` and is no file. The list must have `index.html`, and the other files are HTML, JavaScript, CSS, SVG or WOFF2. When a file does not fit its line, the build ends with the reason. Without the list, everything builds, and `seawall web` ends with `page_missing`. `cargo run --locked -p xtask -- web-build` writes this folder from the source in [web/](../../web/README.md).

## The contract between the page and the server

[web/src/session.ts](../../web/src/session.ts) is the page's half of this contract. A page must do this:

1.  Take the code from the part of the address after `#`, and remove it from the address at once with `history.replaceState`. Do the same at the event `hashchange`. The browser loads nothing when a person pastes a new address into the same tab.
2.  Send `POST /api/session` with the body `{"code":"<code>"}`, through `fetch` in its default mode. The answer is `{"key":"<key>"}`.
3.  Keep the key in `sessionStorage`, and send it as `Authorization: Bearer <key>`.
4.  Ask `GET /api/state` once at each load. The answer has `user`, `role` (`operator`, `approver` or null), `version` and the whole list of "The answer about the servers".
5.  Then ask `GET /api/state?since=<version>` again and again, each time with the version of the last answer. The server answers when something changed, or after 25 seconds. The answer then has only the changed servers. A cut answer does not count, so keep the version and ask again.
6.  At a 503, wait 5 seconds and ask again. The server lets 4 requests wait at a time.
7.  End the session with `POST /api/end`, which answers 204.
8.  At a 403, forget the key and say that a new address comes from the terminal.
9.  Give up a request after 30 seconds. Then keep the key, and say that the session can still be open and how to end it in the terminal.
10. Show no user and no "End this session" while a new address opens.

To show one server, ask `GET /api/server/<name>`. To show one check on it too, ask `GET /api/server/<name>?check=<id>`. "The answer about one server" describes the answer. Ask again when `version` of the list moves, with one question at a time and 2 seconds between two. After an answer with `trouble`, ask again after 2 seconds. Also ask again 1 minute after the last answer, because a check gets old without a new line. The list can stay the same in both cases. A 404 means that the scope file has no such server, or that neither the library nor the record has the check. A 503 means that the thread that reads the record did not answer in 5 seconds, or that 8 questions wait already.

To show one fix, ask `GET /api/fix/<plan id>`. "The answer about one fix" describes the answer. The same rules hold as for one server. A 404 means that the record has no such plan.

To show the lines of the record, ask `GET /api/record` for the newest 100, or `GET /api/record?before=<seq>` for the 100 before that line. "The answer about the record" describes the answer. The same rules hold as for one server: one question at a time, 2 seconds between two, and a 503 means no answer now. New lines come also without a new `version`, so ask for the newest ones every 5 seconds. Remove the lines after two questions without an answer.

To read the whole record again, send `POST /api/record/check`. It answers 204 before the read is over, and the next answers say how far it is. A short read can end before the next question, so tell the person that it took place.

A request with `since`, for one server, for one fix or for lines of the record is no action of the person. So an open tab does not keep the session alive. A new check of the record is an action.

The content policy lets the page load only its own files. It refuses inline scripts, inline styles and `innerHTML` without a trusted type. The one trusted type policy that it allows has the name `seawall`.

## The answer about the servers

The program computes every state, and the page only draws. Each time is in Unix seconds.

*   `names` has every server, in the order of the scope file. The page drops a server that is not in it.
*   `servers` has the rows. With `all` true, these are all rows. Otherwise they are the ones that changed since the version of the question.
*   `now` is the time of the program.
*   `whole` says whether the older lines are read, and `percent` how much of the record is read.
*   `run` is the check that goes on, or null. It comes from `status` of the gateway, because a started run in the record does not prove that it still goes.
*   `silence` is there while the gateway does not answer. Its `since` is the time of the last connection that worked, or null when none worked since the start.
*   `fixes` has the fixes in `rows`, the newest first. They are always all there, also in an answer with only the changed servers. A fix that waits, runs or has no known end is always in it, and of the others the newest 100. `older` is the number of the rest. `answers` moves when the gateway says something new about a plan.
*   `taken_back` is the number of a line that the gateway took back, or null.
*   `trouble` stands in place of all of these except `names`. There is then no row, and the page must remove each state that it shows. Its `kind` is one of the four troubles in "Use the record", in lower case, or one of two more. `scope` means that the scope file cannot be read. `stopped` means that the thread that reads has not looked for 30 seconds.

A row has the `word` of the server, its problems in `parts`, and its `lane` with `marks`. The reverse of a kept fix can begin after the last check. A clean server then has the word `not_checked`, also when a line says `reversed`. The answer about one server keeps `clean` there. Both name the reverse in `left`. If one such fix was undone and the reverse of another did not end, both name the second one. A server without a complete check has `never` and nothing else. One whose lines are not read yet has `not_read_yet` and no word.

These fields of a row are times, or null when the time is not known:

*   `since` is the start of the word. For a failed check, it is the first line of the unbroken row of tries that failed for the same reason. A row of tries also ends where the server stops answering, or answers again.
*   `no_answer_since` is that start when the server sent nothing back at each of these tries. It is null when a newer line of the gateway about the server does not say the same. A line from an earlier gateway never says it.
*   `checked` is the last complete check. `looked` is the newest look, also a re-test.

A row has `without` when the scans of its clean checks left out folders. "The answer about one server" describes the field.

A lane has pieces of four kinds. `known` lies between two checks that said the same. `since` follows the last check, and `kept` follows a fix that was kept. In a `gap`, nobody knows the state. A mark comes only from an `outcome` line of the record.

### The answer about one server

The thread that owns the record makes this answer. It reads the lines of the values again, because the states hold no value beside the keys of the items and the left-out folders. [web/src/detail.ts](../../web/src/detail.ts) has the type of each field. These rules hold:

*   Each fact has the `line` that it comes from, which is a `seq` of the record. A count has the first `line` and `last_line`. A fact without a line has `from`: `scope`, `library`, `both` or `none`. With `run_end`, the line is the end of a complete run.
*   `problems` and `not_known` are apart. `not_known` has the checks that failed, those that were not done, and those that were not needed. A check is not needed only under an exception, and the page uses none yet. None of them is in the count `clean`.
*   With `check`, `problem` has the `standing` of the check on this server and on the others. Its `case` is `clean` only when a line of the last 36 hours says so. No fix of the check can have left after that line. Every other case says why the state is not known, or that the problem is there.
*   `without` stands beside a clean result whose scan left out folders. It is the finished text, such as `without /srv/data`, and the page must show it. In a full sentence, the page writes `left out` in place of `without`. The server, each of its `areas`, a `standing` and a clean part of `history` can have it. `others.clean.with_left_out` is the number of the other clean servers whose scan left out folders.
*   `values` has at most 20 values, each with at most 40 lines and 2,000 characters. `cut` and `more` say what is missing. With `unread`, the program cannot read the lines now.
*   `history` has the newest 20 parts, and the number of the older ones. A clean part ends where the reverse of a kept fix begins, as in the lane. It also ends where the left-out folders change, which the lane does not show. `LeftOut::means_the_same` in [crates/checks](../checks/README.md) decides that: the order does not count, nor do the mounts of running containers and of snap packages. The change between no left-out folder and some always starts a new part, also when the only folder is the mount of a container. So does the change between a full list of names and one with more mounts than names. An excluded path always counts, and so does a volume of a container. `without` of a part comes from its last look.
*   `trouble` stands in place of everything when a state cannot be shown, as in the list.

### The answer about one fix

The thread that owns the record makes this answer too. [web/src/detail.ts](../../web/src/detail.ts) has the type of each field. These rules hold:

*   `state` comes from the record. The gateway only confirms that a plan still waits or that a started fix still runs. A plan that it did not confirm has the state `maybe_waits`. A started fix has `maybe_runs` until an answer is sure, and `open` when the program asked and nobody knows.
*   An answer of the gateway counts only for the line of the record that it was asked about. After a new line, the program asks again at once. Only `running` still counts for the next step of the same fix.
*   With `missed`, the gateway knows an end that the record does not have. The answer says what a person can still do, and never which end it is. `kept` in it says that the record has the fix as kept and misses its undo.
*   `undo` says whether the gateway still takes `fix_reverse`: `held`, `lost` or `not_known`. It is null for a fix that nobody can undo that way now.
*   For a fix with the state `unknown`, `first` says what comes before a `fix_settle`: `undo`, `repair` or `nothing`. It is `nothing` only after an undo that a person asked for.
*   `by` in `ended` says who brought the last result: `person`, `seawall` or `found`. It comes from the line of that result. With `found`, Seawall looked for the end later, so an undo that began earlier can have changed nothing. Only `person` has a name in `who`.
*   `reason` in `ended` says why Seawall found no end when it looked for it later. For a run that failed, it is the error of the executor and its detail. It can hold text of a server.
*   `health` comes from the last run of the apply. A result that Seawall found later has no health checks.
*   `before` is the last earlier fix for the same check with a known end, on any server. It is null when that fix was not undone.
*   `asked`, `approved`, `declined`, `started`, `undo_started`, `ended` and each part of `health` have the `line` that they come from.
*   With `unread`, the program cannot read the lines now. The state still counts.
*   With `not_read_yet`, no line that was read has the plan, and older lines are still unread.

### The answer about the record

The thread that owns the record makes this answer too, and it needs no scope file. [web/src/record.ts](../../web/src/record.ts) has the type of each field.

*   `lines` has the newest line first. Each one has its `seq`, its `time`, a `text` and the first 16 characters of its `fingerprint`. `server`, `state` and the person `who` are null when the line does not have them. `mark` is the place of the line on the branch of a fix, and `fix` is the plan id of that fix. `lines` is null when no line can be shown now.
*   `last` is the last line that fits, with its whole fingerprint.
*   `first` is the first line that can be shown. While `whole` is false, older lines are still unread, and no line before `first` is in an answer.
*   `checked` is the time of the last read of everything. `taken_back` and `percent` are the ones of the list.
*   `trouble` is the one of the list. For a broken record it has three more fields. `last_fit` is the last line that fits, and `percent` is how much is read. `before` says what is known of the lines before the break: `reading`, `read`, `none_fits` or `not_read`. With `read`, the answer still has `lines`, but none of them has a `state` or a `mark`. Their `text` gives the id of a check, and not what the check found. They also do not say how a fix ended or whether a value was read.

The page must not call the line `last_fit` proven. An edited line fits the line before it, and only the line after it shows the edit.

Every text from a server, a reason or an error goes through [src/text.rs](src/text.rs) first. It replaces control characters and characters that change the direction of text, and cuts a long text. The page must still show it as text only.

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

A person who removes the newest line causes the same note, and nothing else shows that loss. So the note stays as long as the `Source`, also after new lines and after `Source::check_again`. To hide it, remember the `seq` that you have shown.

After `Broken`, go on with `Source::advance`: it reads the record from its first line to the first break, and the trouble then names that break. `Source::before` says how that read ended. With `Read`, `Source::record_lines` gives the lines before the break, while `Source::view` still gives no state.

`Source::check_again` does nothing while a read of everything goes on. So requests that come again and again cannot keep the read from its end.

While `whole` is false, the view has only the newest files. A server with no complete run in them has the answer `NotReadYet`.

A run counts as old after 36 hours. A run whose time is more than 5 minutes after now also counts as old, because its time cannot be right. A clean server with an old run is Not checked.

The record cannot say whether a started run still goes, whether a plan still waits, or what became of an approved plan. Ask the gateway, with `status` and `plan_show`. [src/gateway.rs](src/gateway.rs) does this for the page.

## Files

*   [src/lib.rs](src/lib.rs): the public items.
*   [src/server.rs](src/server.rs): the server: the port, the places, the checks of each request, the routes and the headers.
*   [src/request.rs](src/request.rs): the reading of one request, with its limits and its deadline.
*   [src/session.rs](src/session.rs): the code and the session.
*   [src/caller.rs](src/caller.rs): the check of the user at the other end of a connection, on Linux.
*   [src/follow.rs](src/follow.rs): the two threads that follow the record and ask the gateway, the current list, and the requests that wait for news. It also takes the questions about one server, about one fix and about the record.
*   [src/list.rs](src/list.rs): the answer about the servers, as a pure function of the states, the scope file and the time.
*   [src/detail.rs](src/detail.rs): the answer about one server and one check, also as a pure function. It says which lines must be read again for the values.
*   [src/fixes.rs](src/fixes.rs): the fixes of the list and the answer about one fix. `Shown::of` is the one place that brings the record and the gateway together.
*   [src/record.rs](src/record.rs): the answer with a part of the lines of the record, and whether the record is whole.
*   [src/sentence.rs](src/sentence.rs): one sentence for each line. A new kind of the record needs its sentence here.
*   [src/advice.rs](src/advice.rs): splits an advice of the library into lines. Only an order without a choice gets numbers.
*   [src/lane.rs](src/lane.rs): the lane of a server or of one check. Its function `joins` says when the time between two checks counts as known.
*   [src/gateway.rs](src/gateway.rs): whether the gateway answers, whether a check still runs, and what the gateway says about a plan.
*   [src/text.rs](src/text.rs): makes a text of a server safe to show.
*   [src/page.rs](src/page.rs), [src/page_list.rs](src/page_list.rs) and [build.rs](build.rs): the files of the page in the program.
*   [src/source.rs](src/source.rs): the first load, the look for new lines, the troubles, and the lines before a break.
*   [src/fold.rs](src/fold.rs): the states of servers, their lanes and the runs. The rule for the current state is the one of `report` in [crates/gateway](../gateway/README.md).
*   [src/plans.rs](src/plans.rs): the plans of fixes and their states.
*   [src/server_tests.rs](src/server_tests.rs): the server on a real socket.
*   [src/list_tests.rs](src/list_tests.rs): from record lines to the answer. It also compares the saved answers of [web/test/answers/](../../web/test/answers/fleet.json).
*   [src/detail_tests.rs](src/detail_tests.rs): each case of a check on a server, and the line of each fact.
*   [src/fixes_tests.rs](src/fixes_tests.rs): each state of a fix, with each answer of the gateway, and the line of each fact.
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

When you change an answer, write the saved answers again and look at the difference:

```sh
WRITE_ANSWERS=1 cargo test --locked -p web --lib the_saved_answers
```

On Linux, three tests connect as the user `nobody`, with `sudo -n` and `python3`. Without a `sudo` that asks for nothing, they say that they did not run. With `CI=true`, they fail instead.

## Checks by hand

To try the page in a browser, build it and start the command:

```sh
cargo run --locked -p xtask -- web-build
cargo run --locked -p cli -- web
```

Paste the address into the browser and check these points:

*   The page says your user and your role, and shows the servers of the scope file.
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
