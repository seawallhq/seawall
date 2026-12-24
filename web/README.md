# web

This folder holds the source of the page of Seawall. `seawall web` serves the page ([crates/web](../crates/web/README.md)). Today it has the side bar, light and dark, the user and the role, and no data of a server.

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

It also runs the tests and builds the page a second time in another folder. It fails when one byte differs. The step `web` of `scripts/check.sh` runs this command.

## What a build refuses

[build.mjs](build.mjs) makes three checks. When one fails, it writes no page.

*   **Words.** `index.html` and the files in `src/` never hold one of these words, not even in a comment. The words that write markup are `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `setHTMLUnsafe`, `parseHTMLUnsafe`, `createContextualFragment`, `srcdoc` and `document.write`. The words that run text as code are `eval` and `Function`, with or without `new`. A cast to a trusted type, such as `as TrustedHTML`, is refused too.
*   **Types.** TypeScript checks the code and the attributes of the markup.
*   **Sizes.** Each limit counts the bytes of the built files. 1 KB is 1,024 bytes.

| Files | Limit |
| --- | --- |
| The script `app.js` | 160 KB |
| The style `app.css` | 50 KB |
| The two fonts together | 140 KB |

Never write a `style` attribute in the source. The content policy of the page blocks it. Put a color into a class, and a position into an SVG attribute.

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
*   [tokens.css](tokens.css): the colors of both modes, the sizes and the spaces, as CSS variables only.
*   [fonts/](fonts/OFL.txt): the fonts Geist and Geist Mono with their license.
*   [build.mjs](build.mjs): the checks and the bundle.
*   [test/build.test.mjs](test/build.test.mjs): the tests of the build. Each one plants a fault that the build must refuse, or checks the list and the colors.
*   [test/session.test.mjs](test/session.test.mjs): the tests of the session, with a stand-in for the browser and the server.

## Test

`web-build --check` runs the tests. To run them alone after a build, use this command from `web/`:

```sh
node --test test/build.test.mjs test/session.test.mjs
```
