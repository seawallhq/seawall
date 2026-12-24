// The tests of src/state.ts, which keeps what the program said last. Run them from web/, after npm ci:
// node --test test/state.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { bundle } from "./bundle.mjs";
import { saved } from "./serve.mjs";

const MODULE = await bundle(
  'export * from "./src/state"; export { session, start, onOpen } from "./src/session"; export { quiet, says } from "./src/words"; export { flush } from "solid-js";',
);
let loads = 0;

/** A page with an open session, and the questions that it sends. `answer` ends the oldest one. */
async function page(first) {
  const questions = [];
  let wake = () => {};
  globalThis.sessionStorage = { getItem: () => "made-up", setItem() {}, removeItem() {} };
  globalThis.location = { pathname: "/", hash: "" };
  globalThis.fetch = (path) => {
    if (path === "/api/state") return Promise.resolve(new Response(JSON.stringify({ ...first, version: "v-1" })));
    return new Promise((resolve) => {
      questions.push({ since: new URL(path, "http://page").searchParams.get("since"), resolve });
      wake();
    });
  };
  const module = await import(`${MODULE}#${loads++}`);
  const question = async () => {
    if (questions.length === 0) await new Promise((resolve) => (wake = resolve));
    module.flush();
    return questions[0];
  };
  module.onOpen((answer) => void module.follow(answer));
  await module.start();
  await question();
  return {
    ...module,
    question,
    /** Answers the question, and waits for the next one. It gives the version that the page then has. */
    async answer(body, status = 200) {
      questions.shift().resolve(new Response(typeof body === "string" ? body : JSON.stringify(body), { status }));
      return (await question()).since;
    },
    questions,
  };
}

const FLEET = saved("fleet");
const NAMES = ["app-01", "web-01", "db-01"];
const row = (name) => FLEET.servers.find((server) => server.name === name);
const LIST = { ...FLEET, names: NAMES, servers: NAMES.map(row) };
const shown = (page) => page.groups().map(({ group, names }) => [group, ...names]);

test("a change replaces its own server and no other one", async () => {
  const tab = await page(LIST);
  const others = [tab.row("app-01"), tab.row("db-01")];
  assert.deepEqual(shown(tab), [["problem", "web-01"], ["check_failed", "db-01"], ["clean", "app-01"]]);

  const clean = { ...row("app-01"), name: "web-01" };
  const since = await tab.answer({ ...LIST, version: "v-2", all: false, servers: [clean] });
  assert.equal(since, "v-2");
  assert.deepEqual(shown(tab), [["check_failed", "db-01"], ["clean", "app-01", "web-01"]]);
  assert.equal(tab.row("app-01"), others[0]);
  assert.equal(tab.row("db-01"), others[1]);

  // A server that left the scope file is in no group and has no row. The order comes from the list.
  await tab.answer({ ...LIST, version: "v-3", all: false, names: ["web-01", "app-01"], servers: [] });
  assert.deepEqual(shown(tab), [["clean", "web-01", "app-01"]]);
  assert.equal(tab.row("db-01"), undefined);
  await tab.answer({ ...LIST, version: "v-4", all: false, names: ["app-01", "web-01"], servers: [] });
  assert.deepEqual(shown(tab), [["clean", "app-01", "web-01"]]);
});

test("a trouble of the record leaves no state", async () => {
  for (const name of ["broken", "reading"]) {
    const tab = await page(LIST);
    // The program says that the list is not the whole one, because it knows the version of the page.
    await tab.answer({ ...saved(name), names: NAMES, version: "v-2", all: false });
    assert.deepEqual(shown(tab), [["hidden", ...NAMES]]);
    for (const name of NAMES) assert.equal(tab.row(name), undefined);
  }
});

test("an answer that is cut or refused does not move the version, and the second silence hides the states", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const tab = await page(LIST);
  /** Gives an answer that makes the page pause, and lets the pause go by. */
  const pause = async (body, status) => {
    const next = tab.answer(body, status);
    // The page reads the answer in a few steps before its pause begins.
    for (let i = 0; i < 20; i++) await new Promise((resolve) => setImmediate(resolve));
    t.mock.timers.tick(5000);
    return next;
  };
  const cut = JSON.stringify({ ...LIST, version: "v-2" }).slice(0, -20);
  assert.equal(await pause(cut), "v-1");
  assert.equal(tab.row("web-01").word, "problem");
  assert.equal(await tab.answer({ ...LIST, version: "v-2", all: false, servers: [] }), "v-2");

  assert.equal(await pause("", 503), "v-2");
  assert.equal(tab.row("web-01").word, "problem");

  assert.equal(await pause(cut), "v-2");
  assert.equal(await pause(cut), "none");
  assert.deepEqual([tab.shared(), tab.row("web-01"), tab.session().is], [undefined, undefined, "silent"]);
  // The program is back. It gives the whole list again.
  assert.equal(await tab.answer({ ...LIST, version: "w-1" }), "w-1");
  assert.deepEqual([tab.row("web-01").word, tab.session().is], ["problem", "open"]);
});

test("the text about a fix hides nothing else that is wrong", async () => {
  const { says } = await import(`${MODULE}#${loads++}`);
  const count = { problem: 0, check_failed: 0, not_checked: 0, clean: 9, all: 9 };
  const bad = { word: "problem", count: { ...count, problem: 1, clean: 8 } };
  const part = { title: "X", word: "problem", fix: null };
  const whole = { state: "check_failed", reason: "unreachable" };
  const failed = {
    word: "check_failed",
    count: { ...count, check_failed: 1, clean: 8 },
    parts: [{ ...part, word: "check_failed", fix: "undone" }],
  };
  const cases = [
    ["another check lost its fix", { ...bad, fix: "undone", parts: [part] }, "Not true: X. Fix undone, not checked since"],
    ["a server that nobody reached", { ...failed, fix: "undone", whole }, "Seawall could not connect. Fix undone, not checked since"],
    ["the only problem has the fix", { ...bad, fix: "kept", parts: [{ ...part, fix: "kept" }] }, "Fix kept, not checked since"],
    ["a check that passed only with the fix", { word: "clean", fix: "undone" }, "Fix undone, not checked since"],
  ];
  for (const [name, row, text] of cases) assert.equal(says({ name: "web-01", count, parts: [], whole: null, ...row }), text, name);
});

test("a reason says only what happened to the server", async () => {
  const { quiet, says } = await import(`${MODULE}#${loads++}`);
  const row = (word, reason) => ({ name: "web-01", word, fix: null, parts: [], since: 0, whole: { state: word, reason } });
  // A server with another host key did answer, and that can be an attack.
  const refused = row("check_failed", "host_key_mismatch");
  assert.equal(says(refused), "The server has another host key");
  assert.equal(quiet(refused, 0), "No change in 24 hours");
  for (const reason of ["unreachable", "deadline"]) assert.match(quiet(row("check_failed", reason), 0), /^No answer since /);
  assert.equal(says(row("not_checked", "no_checks_for_distribution")), "Seawall has no checks for this distribution");
});
