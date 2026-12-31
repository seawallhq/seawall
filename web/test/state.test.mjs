// The tests of src/state.ts, which keeps what the program said last. Run them from web/, after npm ci:
// node --test test/state.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { bundle } from "./bundle.mjs";
import { details, saved } from "./serve.mjs";

const MODULE = await bundle(
  'export * from "./src/state"; export { session, start, onOpen } from "./src/session"; export { allCleanText, areaText, head, laneWords, looksText, moment, othersText, says, sinceText, standingText, standingWord, when } from "./src/words"; export { changed, look, seen, wanted } from "./src/detail"; export { flush } from "solid-js";',
);
let loads = 0;

/** A page with an open session, and the questions that it sends. `answer` ends the oldest one. */
async function page(first) {
  const questions = [];
  let wake = () => {};
  globalThis.sessionStorage = { getItem: () => "made-up", setItem() {}, removeItem() {} };
  globalThis.location = { pathname: "/", hash: "" };
  let moved = () => {};
  globalThis.addEventListener = (_, take) => (moved = take);
  /** The questions about one server that have no answer yet. */
  const asked = [];
  globalThis.fetch = (path, { signal }) => {
    if (path.startsWith("/api/server/")) {
      return new Promise((resolve, reject) => {
        asked.push({ path, give: (body, status = 200) => resolve(new Response(JSON.stringify(body), { status })) });
        signal.addEventListener("abort", () => reject(signal.reason));
      });
    }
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
    asked,
    /** Goes to an address, as the page does. */
    go(hash) {
      location.hash = hash;
      moved();
      module.flush();
      void module.look(module.wanted());
      module.flush();
    },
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

test("a screen of one server shows only what the program says about it now", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const cases = details("cases");
  const tab = await page(saved("cases"));
  const settle = async () => {
    for (let i = 0; i < 20; i++) await new Promise((resolve) => setImmediate(resolve));
    tab.flush();
  };
  /** Gives the oldest question an answer, and lets the pause after it go by. */
  const answer = async (body, status) => {
    tab.asked.shift().give(body, status);
    await settle();
    const seen = tab.seen();
    t.mock.timers.tick(2000);
    await settle();
    return seen;
  };

  // The person leaves before the answer comes. It never shows on the next screen.
  tab.go("#/server/web-01");
  tab.go("#/server/app-01");
  assert.deepEqual(tab.asked.map(({ path }) => path), ["/api/server/web-01", "/api/server/app-01"]);
  tab.asked.shift().give(cases["web-01"]);
  await settle();
  assert.equal(tab.seen().is, "waiting");
  assert.equal((await answer(cases["app-01"])).detail.name, "app-01");

  // No question without a change. After one, the detail can be newer than the list, and the screen shows it.
  assert.equal(tab.asked.length, 0);
  tab.changed();
  await settle();
  assert.equal(tab.row("app-01").word, "clean");
  assert.equal((await answer({ ...cases["app-01"], word: "problem" })).detail.word, "problem");

  // A check gets old by the clock alone, and the list can stay the same.
  t.mock.timers.tick(60_000);
  await settle();
  assert.equal(tab.asked.length, 1);
  assert.equal((await answer(cases["app-01"])).is, "shown");

  // One lost answer keeps the last detail, and the second one hides it. A 503 is a lost answer.
  tab.changed();
  await settle();
  assert.equal((await answer({}, 503)).is, "shown");
  assert.equal((await answer({}, 503)).is, "silent");
  assert.equal((await answer(cases["app-01"])).is, "shown");

  // The server left the scope file while its screen was open.
  tab.changed();
  await settle();
  assert.equal((await answer({}, 404)).is, "unknown");

  // A trouble in the answer, and one in the list, leave no detail.
  tab.go("#/problem/web-01/ssh-password-login");
  assert.equal(tab.asked[0].path, "/api/server/web-01?check=ssh-password-login");
  assert.equal((await answer(cases["web-01?check=ssh-password-login"])).is, "shown");
  tab.changed();
  await settle();
  assert.equal((await answer({ trouble: saved("reading").trouble })).is, "trouble");
  // The record can be whole again before the next list, which is then no news. So the page asks by itself.
  assert.equal(tab.asked.length, 1);
  assert.equal((await answer(cases["web-01?check=ssh-password-login"])).is, "shown");
  await tab.answer({ ...saved("broken"), version: "v-2", all: false });
  assert.equal(tab.seen().is, "hidden");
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
    ["another check lost its fix", { ...bad, fix: "undone", parts: [part] }, "Not as expected: X. Fix undone, not checked since"],
    ["a server that nobody reached", { ...failed, fix: "undone", whole }, "Seawall could not connect. Fix undone, not checked since"],
    ["the only problem has the fix", { ...bad, fix: "kept", parts: [{ ...part, fix: "kept" }] }, "Fix kept, not checked since"],
    ["a check that passed only with the fix", { word: "clean", fix: "undone" }, "Fix undone, not checked since"],
  ];
  for (const [name, row, text] of cases) assert.equal(says({ name: "web-01", count, parts: [], whole: null, ...row }), text, name);
});

test("a line for the whole server hides no problem in the title", async () => {
  const { head } = await import(`${MODULE}#${loads++}`);
  const of = details("cases")["web-01"];
  // On a distribution that is out of support, one check can run beside such a line.
  const whole_line = { line: 9, time: null, state: "not_checked", reason: "no_checks_for_distribution" };
  assert.deepEqual(head({ ...of, whole_line }), ["3 problems on web-01", "", of.count]);
});

test("only a clean check of every other server says that no other one has the problem", async () => {
  const { othersText } = await import(`${MODULE}#${loads++}`);
  const others = (all, problem, clean) => ({ all, problem: { count: problem }, clean: { count: clean, with_left_out: 0 } });
  const cases = [
    ["all are clean", others(3, 0, 3), "No other server has this problem."],
    // It is not known, or its profile does not have the check.
    ["one is not clean", others(3, 0, 2), "Seawall knows no other server with this problem."],
    ["there is no other one", others(0, 0, 0), "Seawall knows no other server."],
    ["one has it", others(3, 1, 2), undefined],
  ];
  for (const [name, of, text] of cases) assert.equal(othersText(of), text, name);
});

test("a clean result says which folders the scan left out", async () => {
  const tab = await page(saved("left-out"));
  const of = details("left-out");
  const [app, db, old] = ["app-01", "db-01", "old-01"].map((name) => of[name]);
  const { others } = of["web-01?check=files-journalctl"].problem;
  const { standing } = of["app-01?check=files-journalctl"].problem;
  const files = (server) => server.areas.find(({ area }) => area === "files");
  const row = (name, more) => tab.says({ ...tab.row(name), ...more });
  const app_out = "without /srv/data, /srv/old";
  const { count } = app;
  const cases = [
    ["a row", row("app-01"), `All ${count.all} checks passed, ${app_out}`],
    [
      "a row with a check that is not needed",
      row("app-01", { count: { ...count, all: 12, clean: 11 } }),
      `11 checks passed, 1 not needed here, ${app_out}`,
    ],
    ["a row whose check is old", row("old-01"), /^Clean on \d+ Dec\. Not checked since\. The scan left out \/srv\/data\.$/],
    ["a row with a kept fix", row("app-01", { fix: "kept" }), `Fix kept, not checked since. Clean at the last check, ${app_out}`],
    ["a clean server", tab.head(app)[1], `All ${count.all} checks passed, ${app_out}.`],
    ["some passed", tab.head({ ...app, count: { ...count, all: 12, clean: 11 } })[1], `11 of 12 checks passed, ${app_out}.`],
    ["the others passed", tab.head({ ...db, word: "check_failed" })[1], "Seawall found no problem in the others and left out /srv/data."],
    ["a server whose check is old", tab.head(old)[1], "The last check found no problem and left out /srv/data. It says nothing about now."],
    ["the big lane", tab.sinceText("clean", app, app.since.time), /^Clean, folders left out, since .+$/],
    ["the big lane of a failed check", tab.sinceText("check_failed", app, app.since.time), /^Check failed, since .+$/],
    ["an area", tab.areaText(files(app), true), `${files(app).clean} passed, ${app_out}`],
    ["a clean check", tab.standingText(standing), /^The last check, .+, \d\d:\d\d, did not find this problem\. It left out \/srv\/data, \/srv\/old\.$/],
    ["its word", tab.standingWord(standing).word, `Clean, ${app_out}`],
    [
      "an old clean check",
      tab.standingText(others.not_known.servers[0]),
      /^The check of .+ did not find this problem and left out \/srv\/data\. Not checked since\.$/,
    ],
    ["other servers", tab.othersText({ ...others, all: 2 }), "Seawall knows no other server with this problem."],
    ["the past", app.history.parts.map(tab.looksText).join("; "), `Clean, ${app_out}, 2 checks in a row; Clean, without /srv/data, 2 checks in a row`],
    [
      "a look after an old check",
      tab.looksText({ ...app.history.parts[1], clean_but_old: true, checks: 1 }),
      "Clean, without /srv/data, but the last complete check was old",
    ],
    ["the top of the list", tab.allCleanText([tab.row("app-01"), tab.row("web-01")]), /, some folders were left out$/],
    ["the top without such a scan", tab.allCleanText([tab.row("web-01")]), /^No problem found in the (last checks|checks of today)$/],
  ];
  for (const [name, text, want] of cases) {
    if (typeof want === "string") assert.equal(text, want, name);
    else assert.match(text, want, name);
  }
});

test("a server whose distribution has no checks shows a sentence and no code", async () => {
  const { says } = await import(`${MODULE}#${loads++}`);
  const whole = { state: "not_checked", reason: "no_checks_for_distribution" };
  assert.equal(says({ name: "web-01", word: "not_checked", fix: null, parts: [], whole }), "Seawall has no checks for this distribution");
});

test("a waiting fix expires by the clock of the page alone", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const start = performance.now();
  let passed = 0;
  t.mock.method(performance, "now", () => start + passed);
  const tab = await page(saved("fixes"));
  const pass = (minutes) => {
    passed += minutes * 60_000;
    t.mock.timers.tick(minutes * 60_000);
    tab.flush();
  };
  const waiting = () => tab.fixes().filter(({ group }) => group === "waits").map(({ server }) => server);
  assert.deepEqual(waiting(), ["vpn-02", "mail-01"]);
  // No answer comes. One plan has 30 minutes left, and the other one 35.
  pass(30.5);
  assert.deepEqual(waiting(), ["vpn-02"]);
  const ended = tab.fixes().find(({ id }) => id === "p0000000000000012");
  assert.deepEqual([ended.state, ended.group, ended.time], ["expired", "no_fix", ended.expires]);
  pass(5);
  assert.deepEqual(waiting(), []);
});

test("a time after the next midnight names its day", async () => {
  const { moment, now, when } = await page(LIST);
  const at = new Date(now() * 1000);
  /** Midnight, so many days after today, and so many seconds more. */
  const day = (days, seconds = 0) => new Date(at.getFullYear(), at.getMonth(), at.getDate() + days).getTime() / 1000 + seconds;
  const cases = [
    [day(-2), "22 Dec", "22 Dec, 00:00"],
    [day(0, -60), "yesterday", "yesterday, 23:59"],
    [day(0), "00:00", "today, 00:00"],
    [day(1, -60), "23:59", "today, 23:59"],
    [day(1), "tomorrow, 00:00", "tomorrow, 00:00"],
    [day(2, -60), "tomorrow, 23:59", "tomorrow, 23:59"],
    [day(2), "26 Dec, 00:00", "26 Dec, 00:00"],
    [day(7), "31 Dec, 00:00", "31 Dec, 00:00"],
  ];
  for (const [time, short, long] of cases) assert.deepEqual([when(time), moment(time)], [short, long]);
});

test("a server that refuses the sign-in shows a sentence and no code", async () => {
  const { says } = await import(`${MODULE}#${loads++}`);
  const whole = { state: "check_failed", reason: "auth_refused" };
  assert.equal(says({ name: "web-01", word: "check_failed", fix: null, count: {}, parts: [], whole }), "The server refused the sign-in");
});

test("the words on a lane say only what somebody looked at", async () => {
  const tab = await page(LIST);
  const now = tab.now();
  const ago = (hours) => (hours === null ? null : now - hours * 3600);
  const time = (hours) => new Date(ago(hours) * 1000).toTimeString().slice(0, 5);
  const change = (range) => `No change in ${range}`;
  // The hours since the newest look and since the start of "no answer", and the range.
  const cases = [
    ["a failure that is short", [1, 5, 0], [change("24 hours"), undefined]],
    ["one of more than 6 hours", [1, 7, 0], [change("24 hours"), `No answer since ${time(7)}`]],
    ["one of 5 days", [1, 120, 0], [change("24 hours"), "No answer since 19 Dec"]],
    ["a range of 7 days", [1, 7, 1], [change("7 days"), undefined]],
    ["a range of 30 days", [1, null, 2], [change("30 days"), undefined]],
    ["a last look one day ago", [47, null, 0], ["No change since the last check, 1 day ago", undefined]],
    ["one two days ago, also in 7 days", [48, null, 1], ["No change since the last check, 2 days ago", undefined]],
    ["nobody looked since the failure", [30, 40, 0], ["No change since the last check, 1 day ago", undefined]],
    ["no known time", [null, null, 0], [undefined, undefined]],
  ];
  for (const [name, [looked, since, range], [quiet, failed]] of cases) {
    // The last complete check is old in each row: a check of one problem is a look too.
    const words = tab.laneWords({ checked: ago(50), looked: ago(looked), no_answer_since: ago(since) }, range);
    assert.deepEqual([words.quiet, words.failed], [quiet, failed], name);
  }
});
