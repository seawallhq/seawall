// Builds the page of Seawall into a new folder: node build.mjs <out>
//
// README.md describes the checks, the output and the form of SHA256SUMS. The output folder is made
// only after every check passed, so a refused build leaves nothing behind.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { transform } from "@solidjs/compiler";
import { build } from "esbuild";

const ROOT = import.meta.dirname;
const FONTS = ["fonts/Geist.woff2", "fonts/GeistMono.woff2"];

// The limits in bytes. 1 KB is 1,024 bytes.
const LIMITS = { script: 160 * 1024, style: 50 * 1024, fonts: 140 * 1024 };

// Words that write markup or run text as code. The policy of the page refuses most of them in the
// browser, and this check refuses them in the source, comments included.
const FORBIDDEN = [
  /innerHTML/g,
  /outerHTML/g,
  /insertAdjacentHTML/g,
  /(?:set|parse)HTMLUnsafe/g,
  /createContextualFragment/g,
  /srcdoc/gi,
  /document\s*\.\s*write/g,
  /\beval\b/g,
  /\bFunction\b/g,
  /\bas\s+Trusted\w*/g,
  /<\s*Trusted\w*/g,
];

// What is not a source of the page, at the top of web/. Names that start with a dot are left out too,
// except .npmrc, which decides how the packages are installed.
const NOT_SOURCES = new Set(["node_modules", "dist", "dist.new", "dist.old", "test", "README.md"]);

function fail(reason) {
  console.error(`build.mjs: ${reason}`);
  process.exit(1);
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const byBytes = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
const read = (path) => readFileSync(join(ROOT, path));

/** Every file below a folder of web/ that `keep` takes, as paths with / that are relative to web/. */
function filesBelow(folder, keep = () => true) {
  return readdirSync(join(ROOT, folder), { withFileTypes: true }).flatMap((entry) => {
    const path = folder === "" ? entry.name : `${folder}/${entry.name}`;
    if (!keep(path, entry.name)) return [];
    return entry.isDirectory() ? filesBelow(path, keep) : [path];
  });
}

function checkWords() {
  const found = [];
  for (const path of ["index.html", ...filesBelow("src")]) {
    const text = read(path).toString("utf8");
    for (const word of FORBIDDEN) {
      for (const match of text.matchAll(word)) {
        const line = text.slice(0, match.index).split("\n").length;
        found.push(`${path}:${line}: forbidden word: ${match[0].replace(/\s+/g, " ")}`);
      }
    }
  }
  if (found.length > 0) fail(found.join("\nbuild.mjs: "));
}

function checkTypes() {
  const run = spawnSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "."], {
    cwd: ROOT,
    stdio: "inherit",
  });
  if (run.status !== 0) fail(`the types are wrong: tsc ended with ${run.status ?? run.signal ?? run.error}`);
}

const solid = {
  name: "solid",
  setup(bundler) {
    bundler.onLoad({ filter: /\.tsx$/ }, (args) => {
      // A path relative to web/, so that the folder of the clone cannot reach the output.
      const filename = relative(ROOT, args.path);
      return { contents: transform(readFileSync(args.path, "utf8"), { filename }).code, loader: "ts" };
    });
  },
};

async function bundle() {
  const result = await build({
    absWorkingDir: ROOT,
    entryPoints: [
      { in: "src/main.tsx", out: "app" },
      { in: "src/style.css", out: "app" },
    ],
    outdir: "out",
    write: false,
    bundle: true,
    minify: true,
    format: "iife",
    target: "es2022",
    define: { "process.env.NODE_ENV": '"production"' },
    // The style names the fonts as they lie beside it in the output.
    external: ["fonts/*"],
    plugins: [solid],
  }).catch((error) => fail(`the bundle failed: ${error.message}`));
  const output = (end) => Buffer.from(result.outputFiles.find((file) => file.path.endsWith(end)).contents);
  return { script: output(".js"), style: output(".css") };
}

function checkSize(what, bytes, limit) {
  if (bytes > limit) fail(`${what}: ${bytes} bytes, the limit is ${limit}`);
}

/** One hash over all sources, so that a page that is older than its sources can be found. */
function sourcesHash() {
  const isSource = (path, name) => !NOT_SOURCES.has(path) && (name === ".npmrc" || !name.startsWith("."));
  const lines = filesBelow("", isSource)
    .sort(byBytes)
    .map((path) => `${sha256(read(path))}  ${path}\n`);
  return sha256(lines.join(""));
}

if (process.argv.length !== 3) {
  console.error("usage: node build.mjs <out>");
  process.exit(2);
}
const out = resolve(process.argv[2]);
if (existsSync(out)) fail(`${process.argv[2]} exists already`);

// Taken before the sources are read, and compared at the end: a source that is saved during the build
// must not give an old page with the hash of the new source.
const sources = sourcesHash();
checkWords();
checkTypes();
const { script, style } = await bundle();
const page = new Map([
  ["index.html", read("index.html")],
  ["app.js", script],
  ["app.css", style],
  ["icon.svg", read("icon.svg")],
  ...FONTS.map((path) => [path, read(path)]),
]);
checkSize("the script app.js", script.length, LIMITS.script);
checkSize("the style app.css", style.length, LIMITS.style);
checkSize("the fonts", FONTS.reduce((sum, path) => sum + page.get(path).length, 0), LIMITS.fonts);

if (sourcesHash() !== sources) fail("a source changed during the build: run it again");

const sums = [...page.keys()].sort(byBytes).map((name) => `${sha256(page.get(name))}  ${name}\n`);
page.set("SHA256SUMS", `${sums.join("")}${sources}  sources\n`);
for (const [name, bytes] of page) {
  const path = join(out, name);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
}
