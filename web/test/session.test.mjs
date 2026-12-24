// The tests of src/session.ts, the page's half of the contract in crates/web/README.md. Run them from web/,
// after npm ci: node --test test/session.test.mjs
//
// The module runs as it is, with a stand-in for the browser and for the server. crates/web/src/server_tests.rs
// holds the real server to the same routes, fields and codes.

import assert from "node:assert/strict";
import { test } from "node:test";
import { bundle } from "./bundle.mjs";

const MODULE = await bundle('export * from "./src/session"; export { flush } from "solid-js";');

/** One tab with one server. `load` loads the page again, as a reload does. */
function tab() {
  const store = new Map();
  const seen = [];
  const server = { codes: new Map(), key: undefined, before: async () => {} };
  let loads = 0;
  globalThis.sessionStorage = {
    getItem: (name) => store.get(name) ?? null,
    setItem: (name, value) => void store.set(name, value),
    removeItem: (name) => void store.delete(name),
  };
  globalThis.location = { pathname: "/", hash: "" };
  globalThis.history = {
    replaceState: (_state, _title, path) => {
      assert.equal(path, "/");
      location.hash = "";
    },
  };
  globalThis.fetch = async (path, { method, headers, body }) => {
    seen.push({ request: `${method} ${path}`, hash: location.hash });
    const json = (value) => new Response(JSON.stringify(value));
    if (path === "/api/session" && method === "POST") {
      const { code } = JSON.parse(body);
      const key = server.codes.get(code);
      server.codes.delete(code);
      if (key !== undefined) server.key = key;
      await server.before(code);
      return key === undefined ? new Response(null, { status: 403 }) : json({ key });
    }
    if (headers.Authorization !== `Bearer ${server.key}`) return new Response(null, { status: 403 });
    if (path === "/api/state" && method === "GET") return json({ user: "anna", role: "approver" });
    assert.equal(`${method} ${path}`, "POST /api/end");
    server.key = undefined;
    return new Response(null, { status: 204 });
  };
  const load = async () => {
    const page = await import(`${MODULE}#${Math.random()}-${loads++}`);
    const session = () => {
      page.flush();
      return page.session();
    };
    return { ...page, session };
  };
  return { load, seen, server, store };
}

const OPEN = { is: "open", user: "anna", role: "approver" };

test("a code opens the session, a reload keeps it, and the end forgets the key", async () => {
  const { load, seen, server, store } = tab();
  server.codes.set("c1", "k1");
  location.hash = "#code=c1";
  let page = await load();
  await page.start();
  assert.deepEqual(page.session(), OPEN);
  // The address had no code any more when the first request left.
  assert.deepEqual(seen, [
    { request: "POST /api/session", hash: "" },
    { request: "GET /api/state", hash: "" },
  ]);

  page = await load();
  await page.start();
  assert.deepEqual(page.session(), OPEN);
  assert.equal(seen.length, 3);

  await page.end();
  assert.deepEqual(page.session(), { is: "closed" });
  assert.equal(server.key, undefined);
  assert.equal(store.size, 0);
});

test("a refused key is forgotten, and a server that is gone does not cost the key", async () => {
  const { load, server, store } = tab();
  server.codes.set("c1", "k1");
  location.hash = "#code=c1";
  const page = await load();
  await page.start();

  const answers = globalThis.fetch;
  globalThis.fetch = () => Promise.reject(new TypeError("no connection"));
  await page.start();
  assert.deepEqual(page.session(), { is: "silent" });
  assert.equal(store.size, 1);

  globalThis.fetch = answers;
  server.key = "another";
  await page.start();
  assert.deepEqual(page.session(), { is: "closed" });
  assert.equal(store.size, 0);
});

test("a server that never answers is given up after 30 seconds, and the key stays", async () => {
  const { load, server, store } = tab();
  server.codes.set("c1", "k1").set("c2", "k2");
  location.hash = "#code=c1";
  const page = await load();
  await page.start();

  const limits = [];
  const timeout = AbortSignal.timeout;
  AbortSignal.timeout = (ms) => {
    const limit = new AbortController();
    limits.push({ ms, end: () => limit.abort() });
    return limit.signal;
  };
  globalThis.fetch = (_path, { signal }) =>
    new Promise((_, reject) => signal?.addEventListener("abort", () => reject(signal.reason)));
  try {
    const ended = page.end();
    limits[0].end();
    await ended;
    assert.deepEqual(page.session(), { is: "silent" });
    assert.deepEqual([...store.values()], ["k1"]);

    // While a new address opens, no user and no button show.
    location.hash = "#code=c2";
    const started = page.start();
    assert.deepEqual(page.session(), { is: "starting" });
    limits[1].end();
    await started;
    assert.deepEqual(page.session(), { is: "silent" });
    assert.deepEqual(limits.map(({ ms }) => ms), [30_000, 30_000]);
  } finally {
    AbortSignal.timeout = timeout;
  }
});

test("a late answer to an old address does not replace the new session", async () => {
  const { load, server, store } = tab();
  server.codes.set("old", "k1").set("new", "k2");
  let release;
  const held = new Promise((resolve) => (release = resolve));
  server.before = (code) => (code === "old" ? held : undefined);
  const page = await load();
  location.hash = "#code=old";
  const first = page.start();
  location.hash = "#code=new";
  await page.start();
  release();
  await first;
  assert.deepEqual(page.session(), OPEN);
  assert.deepEqual([...store.values()], ["k2"]);
});

test("a question for news that begins while a new address opens does not end the new session", async () => {
  const { load, server, store } = tab();
  server.codes.set("new", "k2");
  const answers = globalThis.fetch;
  let release;
  const held = new Promise((resolve) => (release = resolve));
  globalThis.fetch = async (path, options) => {
    const answer = await answers(path, options);
    if (path.includes("?since=")) await held;
    return answer;
  };
  const page = await load();
  location.hash = "#code=new";
  const started = page.start();
  // The loop of the old session wakes from its pause before the new key is there.
  const asked = page.news("v-1");
  await started;
  release();
  assert.equal(await asked, "over");
  assert.deepEqual(page.session(), OPEN);
  assert.deepEqual([...store.values()], ["k2"]);
});
