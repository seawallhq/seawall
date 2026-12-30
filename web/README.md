# web

This folder holds the source of the page of Seawall. `seawall web` serves the page ([crates/web](../crates/web/README.md)). It shows the list of servers with their states and their lanes, one server, and one problem. It also shows the list of fixes, one fix, and the lines of the record. Each screen has a light and a dark mode. The place Add a server is still empty.

## Build

Install Node.js 22.12.0 or later, which includes `npm`. CI uses the version that [docs/dependencies.md](../docs/dependencies.md) gives. Run this command from the repository root:

```sh
cargo run --locked -p xtask -- web-build
```

The command installs the packages, checks the sources and writes the page to `web/dist/`. Git ignores that folder. The next build of `seawall` takes the page in. [crates/xtask/README.md](../crates/xtask/README.md), "web-build", gives each step.

Before you push, run the command with `--check`:

```sh
cargo run --locked -p xtask -- web-build --check
```

It also runs the tests and opens the page in the installed Google Chrome. Then it builds the page a second time in another folder. It fails when one byte differs. Without a Chrome, the test in the browser does not run, and `scripts/check.sh` stops before its first step. The step `web` of `scripts/check.sh` runs this command when a file of `web/` or `crates/web/src/server.rs` changed. Before a change gets to `main`, this command must pass on its exact files.

## What a build refuses

[build.mjs](build.mjs) makes three checks. When one fails, it writes no page.

*   **Words.** `index.html` and the files in `src/` never hold one of these words, not even in a comment. The words that write markup are `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `setHTMLUnsafe`, `parseHTMLUnsafe`, `createContextualFragment`, `srcdoc` and `document.write`. The words that run text as code are `eval` and `Function`, with or without `new`. A cast to a trusted type, such as `as TrustedHTML`, is refused too.
*   **Types.** TypeScript checks the code and the attributes of the markup.
*   **Sizes.** Each limit counts the bytes of the built files. 1 KB is 1,024 bytes.

| Files | Limit |
| --- | --- |
| The script `app.js` | 240 KB |
| The style `app.css` | 50 KB |
| The two fonts together | 140 KB |

Never write a `style` attribute in the source. The content policy of the page blocks it. Put a color into a class. Put a position into an SVG attribute, or set it from the script with `element.style`.

## Output

`web/dist/` holds `index.html`, `app.js`, `app.css`, `icon.svg`, `fonts/Geist.woff2`, `fonts/GeistMono.woff2` and `SHA256SUMS`.

The same sources give the same bytes in each folder, on macOS and on Linux.

`SHA256SUMS` has one line for each other file, sorted by name in byte order. The last line is for all sources together:

```text example
<64 lower-case hex>  app.css
<64 lower-case hex>  sources
```

The hash of `sources` is the SHA-256 of a text with one line `<hex>  <path>` for each source file. Each line ends in a newline. The paths are relative to `web/` and sorted in byte order. When this hash does not fit the sources, the page is older than they are. A build fails when a source changes while it runs.

A source is every file in `web/` except these:

*   `node_modules/`, `dist/`, `dist.new/`, `dist.old/` and `test/`
*   `README.md`
*   Files and folders whose name starts with a dot. `.npmrc` is a source, because it decides how npm installs the packages

## Update a package

[package.json](package.json) pins the exact version of each package, and `package-lock.json` pins the SHA-512 of each download.

1.  Choose the newest stable release that is at least 7 days old. A release that closes a weakness can be younger.
2.  Install it from `web/`:

    ```sh
    npm install <package>@<version>
    ```

3.  Update the tables in [docs/dependencies.md](../docs/dependencies.md).
4.  Open a pull request that changes nothing else. Say what changed in each package, and give the size of `app.js` before and after.

## Files

*   [index.html](index.html): the page that loads the script and the style.
*   [src/](src/main.tsx): the code of the page in SolidJS 2, and its style.
*   [src/session.ts](src/session.ts): the session. It keeps the contract that [crates/web](../crates/web/README.md) gives.
*   [src/state.ts](src/state.ts): what the program said last about each server and each fix. It waits for news. It computes no state, except that a waiting plan expires by the clock.
*   [src/detail.ts](src/detail.ts): what the program said last about the one server, problem or fix on the screen. It asks again when the list changes, when an answer has no state, and after a minute. It drops an answer that comes too late.
*   [src/record.ts](src/record.ts): what the program said last about the lines of the record on the screen. It also asks for a new check of all lines.
*   [src/places.ts](src/places.ts): the addresses of the screens, and the way back.
*   [src/list.ts](src/list.ts): what the person chose in the list, which stays while another screen is open.
*   [src/keys.ts](src/keys.ts): the keys of the page. The list of all keys on the page shows the same table.
*   [src/commands.ts](src/commands.ts): what the command menu offers and finds.
*   [src/layers.tsx](src/layers.tsx): the command menu, the filter and the list of all keys, as dialogs of the browser.
*   [src/peek.tsx](src/peek.tsx): the short look at the selected row.
*   [src/app.tsx](src/app.tsx): the frame: the side bar, the header, and the screen of the address.
*   [src/servers.tsx](src/servers.tsx): the list of servers, with its header, its groups, its rows and its legend.
*   [src/server.tsx](src/server.tsx) and [src/problem.tsx](src/problem.tsx): the screens of one server and of one problem. [src/facts.tsx](src/facts.tsx) has what both use, such as the line of a fact.
*   [src/fixes.tsx](src/fixes.tsx): the list of fixes, and the screen of one fix.
*   [src/panel.tsx](src/panel.tsx): the two panels of a fix, which say what an approver does in the terminal. No panel shows a command that approves.
*   [src/fixwords.ts](src/fixwords.ts): the words of the fixes.
*   [src/fixstage.ts](src/fixstage.ts): the pure function from the state of a fix to the shapes of its drawing.
*   [src/lines.tsx](src/lines.tsx): the screen of the record: its lines, whether it is whole, and what to do when it is broken.
*   [src/copy.tsx](src/copy.tsx): a command or a fingerprint with its button "Copy".
*   [src/stage.tsx](src/stage.tsx): the big lane at the top of these two screens, and the thin lanes below it.
*   [src/range.ts](src/range.ts): the time range of all lanes, and their axis.
*   [src/lane.ts](src/lane.ts): the pure function from the past of a server to shapes. [src/drawing.tsx](src/drawing.tsx) draws them.
*   [src/words.ts](src/words.ts): the sentences about a state, a trouble and a time.
*   [tokens.css](tokens.css): the colors of both modes, the sizes and the spaces, as CSS variables only.
*   [fonts/](fonts/OFL.txt): the fonts Geist and Geist Mono with their license.
*   [build.mjs](build.mjs): the checks and the bundle.
*   [test/build.test.mjs](test/build.test.mjs): the tests of the build. Each one plants a fault that the build must refuse, or checks the list and the colors.
*   [test/session.test.mjs](test/session.test.mjs): the tests of the session, with a stand-in for the browser and the server.
*   [test/state.test.mjs](test/state.test.mjs): the tests of the list and of one server, when servers change, leave, or lose their state.
*   [test/lane.test.mjs](test/lane.test.mjs): the tests of the lanes and of the drawing of a fix, from the saved answers to shapes.
*   [test/browser.test.mjs](test/browser.test.mjs): the tests of the built page in Chrome, which [test/chrome.mjs](test/chrome.mjs) finds.
*   [test/serve.mjs](test/serve.mjs): a stand-in for `seawall web`, with the content policy of the real server.
*   [test/bundle.mjs](test/bundle.mjs): bundles a module of `src/` for a test in Node.
*   [test/answers/](test/answers/fleet.json): saved answers of the program about made-up servers. A file `<name>-details.json` has the answers about one server, problem or fix that belong to the list `<name>.json`. `record.json` has the answers about the record, one for each state that it can have. A test of [crates/web](../crates/web/README.md) writes them and compares them.

## Test

`web-build --check` runs the tests. To run them alone after a build, use this command from `web/`:

```sh
node --test test/build.test.mjs test/lane.test.mjs test/session.test.mjs test/state.test.mjs
```

The test in the browser needs a build in `dist.new/`:

```sh
node build.mjs dist.new
node --test test/browser.test.mjs
```

It walks through the list with keys only. It also fails when one step of the selection changes more than two rows and their two links. So only the class of a row and the `tabindex` of its link depend on the selection.

To look at the page without a gateway and a record, serve a build with one of the saved answers. Open the address that the command prints:

```sh
node test/serve.mjs dist fleet
```

To open the screens of one server and of one problem, use `cases` in place of `fleet`. It has a server for each state. `reach` has servers that Seawall did not reach, and servers whose fix left after the last check. `fixes` has a fix for each state that a fix can have. `left-out` has servers whose scans left out folders.

The record is complete there. To see it in another state, add a name from `record.json`:

```sh
node test/serve.mjs dist cases broken
```

The name `many` gives 200 servers, and each other name is a file in `test/answers/`. Remove `dist.new/` before you build into it again.
