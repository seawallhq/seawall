// The tests of build.mjs. Run them from web/, after npm ci: node --test test/build.test.mjs
//
// Each build runs in a copy of web/ in a temporary folder, with a link to the packages of web/.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { test } from "node:test";

const WEB = join(import.meta.dirname, "..");
const LEFT_OUT = new Set(["node_modules", "dist", "dist.new", "dist.old"]);

/** A copy of web/ that is removed after the test. */
function copyOfWeb(t) {
  const dir = mkdtempSync(join(tmpdir(), "seawall-web-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(WEB, dir, { recursive: true, filter: (from) => !LEFT_OUT.has(relative(WEB, from)) });
  symlinkSync(join(WEB, "node_modules"), join(dir, "node_modules"));
  return dir;
}

function build(dir, out = "dist") {
  const run = spawnSync(process.execPath, ["build.mjs", out], { cwd: dir, encoding: "utf8" });
  return { status: run.status, text: run.stdout + run.stderr };
}

test("a copy without a fault builds", (t) => {
  const dir = copyOfWeb(t);
  const { status, text } = build(dir);
  assert.equal(status, 0, text);
  assert.ok(existsSync(join(dir, "dist", "SHA256SUMS")));
});

// One planted fault each: the file, the text that goes to its end, and the reason that the build gives.
const MAIN = "src/main.tsx";
const FAULTS = [
  ["index.html", "<!-- innerHTML -->", /index\.html:\d+: forbidden word: innerHTML/],
  [MAIN, "// innerHTML", /src\/main\.tsx:\d+: forbidden word: innerHTML/],
  [MAIN, "// outerHTML", /src\/main\.tsx:\d+: forbidden word: outerHTML/],
  [MAIN, "// insertAdjacentHTML", /src\/main\.tsx:\d+: forbidden word: insertAdjacentHTML/],
  [MAIN, "// setHTMLUnsafe", /src\/main\.tsx:\d+: forbidden word: setHTMLUnsafe/],
  [MAIN, "// parseHTMLUnsafe", /src\/main\.tsx:\d+: forbidden word: parseHTMLUnsafe/],
  [MAIN, "// createContextualFragment", /src\/main\.tsx:\d+: forbidden word: createContextualFragment/],
  [MAIN, "// srcDoc", /src\/main\.tsx:\d+: forbidden word: srcDoc/],
  [MAIN, 'document.write("x");', /src\/main\.tsx:\d+: forbidden word: document\.write/],
  [MAIN, 'eval("1");', /src\/main\.tsx:\d+: forbidden word: eval/],
  [MAIN, 'Function("1")();', /src\/main\.tsx:\d+: forbidden word: Function/],
  [MAIN, "x as\n  TrustedHTML;", /src\/main\.tsx:\d+: forbidden word: as TrustedHTML/],
  [MAIN, "<TrustedHTML>x;", /src\/main\.tsx:\d+: forbidden word: <TrustedHTML/],
  [MAIN, 'export const planted: number = "x";', /TS2322/],
  [MAIN, 'export const planted = () => <svg widht="3" />;', /widht/],
  [MAIN, `console.log("${"x".repeat(160 * 1024)}");`, /the script app\.js: \d+ bytes, the limit is 163840/],
  ["src/style.css", `.x::after { content: "${"x".repeat(50 * 1024)}"; }`, /the style app\.css: \d+ bytes, the limit is 51200/],
  ["fonts/Geist.woff2", "x".repeat(4 * 1024), /the fonts: \d+ bytes, the limit is 143360/],
];

for (const [file, fault, reason] of FAULTS) {
  test(`refuses in ${file}: ${fault.slice(0, 50)}`, (t) => {
    const dir = copyOfWeb(t);
    appendFileSync(join(dir, file), `\n${fault}\n`);
    const { status, text } = build(dir);
    assert.notEqual(status, 0);
    assert.match(text, reason);
    assert.ok(!existsSync(join(dir, "dist")), "a refused build wrote its output folder");
  });
}

test("the line of the sources follows the sources, and nothing else", (t) => {
  const dir = copyOfWeb(t);
  const sources = (out) => {
    const { status, text } = build(dir, out);
    assert.equal(status, 0, text);
    const last = readFileSync(join(dir, out, "SHA256SUMS"), "utf8").trimEnd().split("\n").at(-1);
    rmSync(join(dir, out), { recursive: true });
    assert.match(last, /^[0-9a-f]{64} {2}sources$/);
    return last;
  };
  const before = sources("dist");
  appendFileSync(join(dir, "README.md"), "x");
  writeFileSync(join(dir, "test", "new.mjs"), "x");
  assert.equal(sources("dist.new"), before);
  appendFileSync(join(dir, "src", "style.css"), "\n");
  const changed = sources("dist");
  assert.notEqual(changed, before);
  writeFileSync(join(dir, "src", "new.ts"), "");
  assert.notEqual(sources("dist"), changed);
});

test("dark and light have the same colors", () => {
  const css = readFileSync(join(WEB, "tokens.css"), "utf8");
  const blocks = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(([, selector, body]) => ({
    selector,
    names: [...body.matchAll(/(--[\w-]+)\s*:/g)].map(([, name]) => name).sort(),
    hasColor: /#[0-9a-f]{3,8}\b|\b(rgb|hsl)a?\(/i.test(body),
  }));
  const dark = blocks.filter((block) => block.selector.includes('[data-theme="dark"]'));
  const light = blocks.filter((block) => block.selector.includes('[data-theme="light"]'));
  assert.equal(dark.length, 1);
  assert.equal(light.length, 1);
  assert.ok(dark[0].names.length > 0);
  assert.deepEqual(light[0].names, dark[0].names);
  // A color outside the two blocks would be the same in both modes.
  assert.deepEqual(blocks.filter((block) => block.hasColor).length, 2);
});
