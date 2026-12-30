// The tests of the built page in Chrome. Run them from web/, after npm ci and a build:
//
//   node build.mjs dist.new && node --test test/browser.test.mjs
//
// The page gets saved answers of the program under the policy of the real server (test/serve.mjs). Without a
// Chrome the tests are skipped, and fail when CI is set.

import assert from "node:assert/strict";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";
import { chrome } from "./chrome.mjs";
import { details, many, records, saved, serve } from "./serve.mjs";

const DIST = join(import.meta.dirname, "..", "dist.new");
/** For each start and each wait. */
const LIMIT_MS = 30_000;
/** Of docs/designs/seawall.md, "11. `crates/web/`". */
const MOST_ELEMENTS = 4000;

const path = chrome();
const skip = path || process.env.CI ? false : "no Chrome is installed";
if (skip) console.log(`browser.test.mjs: skipped, ${skip}`);

let browser;
before(async () => {
  if (skip) return;
  assert.ok(path, "no Chrome is installed, and CI is set");
  browser = await chromium.launch({ executablePath: path, timeout: LIMIT_MS });
});
after(() => browser?.close());

/** Opens the page with an answer. Everything that the policy refuses and every fault of a script is in `faults`. */
async function open(t, answer, servers, lines) {
  const server = await serve(DIST, answer, servers, lines);
  t.after(() => server.close());
  // The page shows each time in the zone of the browser.
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce", timezoneId: "UTC" });
  t.after(() => context.close());
  context.setDefaultTimeout(LIMIT_MS);
  const page = await context.newPage();
  const faults = [];
  page.on("console", (message) => message.type() === "error" && faults.push(message.text()));
  page.on("pageerror", (error) => faults.push(String(error)));
  const asked = [];
  page.on("request", (request) => asked.push(request.url()));
  page.on("dialog", (dialog) => faults.push(`dialog: ${dialog.message()}`));
  await page.goto(server.url);
  await page.locator(".row").first().waitFor();
  return { page, server, faults, asked };
}

/** What has the focus: the text of its link or button, or the name of its element. */
const focused = (page) =>
  page.evaluate(() => {
    const { activeElement: element } = document;
    if (element.closest(".peek")) return "peek";
    return element.closest(".row, .chip, .problems li")?.querySelector("b, .chip-word, a, .problem-title")?.textContent ?? element.localName;
  });

/** Waits until `name` has the focus. A detail comes from a question, so its link comes later than the screen. */
async function focusOn(page, name, step) {
  let last;
  for (const end = Date.now() + LIMIT_MS / 6; Date.now() < end; ) {
    last = await focused(page);
    if (last.includes(name)) return;
    await page.evaluate(() => new Promise(requestAnimationFrame));
  }
  assert.fail(`the focus is on "${last}" and not on "${name}": ${step}`);
}

test("the list works with keys only", { skip }, async (t) => {
  const answer = saved("cases");
  const { page, server, faults } = await open(t, answer, details("cases"));
  const press = async (...keys) => {
    for (const key of keys) await page.keyboard.press(key);
  };
  const gone = (selector) => page.locator(selector).waitFor({ state: "detached" });
  const problems = answer.names.filter((name) => answer.servers.find((server) => server.name === name).word === "problem");
  const [first, second] = problems;
  const clean = page.locator("section", { has: page.locator("h2", { hasText: "Clean" }) });

  // Peek over the whole page stays at its server when another one becomes the first row, before a row was chosen.
  await page.setViewportSize({ width: 360, height: 800 });
  await press("Space");
  await focusOn(page, "peek", "Space on a narrow page");
  const firstRow = answer.servers.find(({ name }) => name === first);
  server.send({ ...answer, all: false, servers: [{ ...firstRow, word: "clean", parts: [] }] });
  await clean.locator(".name", { hasText: first }).waitFor();
  assert.equal(await page.locator(".peek h2").textContent(), first);
  server.send(answer);
  await clean.locator(".name", { hasText: first }).waitFor({ state: "detached" });
  await press("Escape");
  await page.setViewportSize({ width: 1440, height: 900 });
  await focusOn(page, first, "Esc in peek");

  // The way back ends on the same row and at the same place, also on a check below a server.
  await press("j");
  await focusOn(page, second, "J");
  await press("k", "k");
  await focusOn(page, first, "K at the first row");
  await page.setViewportSize({ width: 1440, height: 420 });
  for (let i = 0; i < 20 && (await focused(page)) !== "web-01"; i++) await press("j");
  await press("ArrowRight", "j", "j");
  const top = () => page.locator(".scroll").evaluate((scroll) => scroll.scrollTop);
  await focusOn(page, "primary group", "the second problem below web-01");
  const place = await top();
  assert.ok(place > 0, "the list is scrolled");
  await press("Enter");
  await page.locator(".answer, .two").first().waitFor();
  await press("Escape");
  await focusOn(page, "primary group", "back from a problem");
  assert.equal(await top(), place);
  await press("ArrowLeft");
  await focusOn(page, "web-01", "fold");
  await gone(".row.sub");
  await press("Enter");
  // On a server with three problems, the way back ends on the second one.
  await page.locator(".problems").waitFor();
  await press("j", "j");
  await focusOn(page, "primary group", "J on a server");
  // After the last problem, J goes on to the end of the screen.
  for (let i = 0; i < 40; i++) await press("j");
  const left = await page.locator(".screen").evaluate((screen) => screen.scrollHeight - screen.clientHeight - screen.scrollTop);
  assert.ok(left <= 1, `${left} pixels of the server stay below the edge`);
  await press("k");
  await focusOn(page, "primary group", "K on a server");
  await press("Enter");
  await page.locator(".problems").waitFor({ state: "detached" });
  await press("Escape");
  await focusOn(page, "primary group", "back to the server");
  await press("Escape");
  await focusOn(page, "web-01", "back from a server");
  await page.setViewportSize({ width: 1440, height: 900 });

  // Each layer gives the focus back to the row.
  for (const [key, layer] of [["Control+k", ".menu"], ["f", ".pop"], ["?", ".all-keys"]]) {
    await press(key);
    await page.locator(layer).waitFor();
    await press("Escape");
    await gone("dialog");
    await focusOn(page, "web-01", `Esc in ${layer}`);
  }
  await press("Control+k");
  await page.keyboard.type("db-01 seawall");
  await press("Enter");
  await page.locator("h1", { hasText: "db-01" }).waitFor();
  await press("Escape");
  await focusOn(page, "web-01", "back from a server of the menu");

  // A letter in the search is a letter. Esc goes back in its order: peek, then the search, then nothing.
  await press("/");
  await page.keyboard.type("jtf");
  assert.equal(await page.locator(".search input").inputValue(), "jtf");
  assert.equal(await page.locator("dialog").count(), 0);
  await page.getByText("No server fits this filter.").waitFor();
  await press("Escape");
  await focusOn(page, "web-01", "Esc in the search");
  await press("/");
  await page.keyboard.type("web-");
  await press("Enter");
  await focusOn(page, "web-01", "Enter in the search");
  assert.deepEqual(await page.locator(".row .name").allTextContents(), ["web-01", "web-02"]);
  await press("Space");
  await page.locator(".peek").waitFor();
  await press("Escape");
  await gone(".peek");
  assert.equal(await page.locator(".row").count(), 2);
  await press("Escape");
  await page.waitForFunction((n) => document.querySelectorAll(".row").length === n, answer.names.length);
  await press("Escape");
  await focusOn(page, "web-01", "Esc on the plain list");

  // The filter chooses with a key.
  await press("f", "j", "Enter", "f");
  await gone("dialog");
  assert.deepEqual(await page.locator(".row .name").allTextContents(), ["db-01"]);
  await focusOn(page, "db-01", "a filter that takes the row away");
  await press("Escape");

  // Other keys, and what the page shows after them.
  await press("2");
  await page.locator('.seg [aria-pressed="true"]', { hasText: "7 d" }).waitFor();
  const theme = () => page.evaluate(() => document.documentElement.dataset.theme);
  const before = await theme();
  await press("t");
  assert.notEqual(await theme(), before);
  await press("g", "f");
  await page.waitForFunction(() => location.hash === "#/fixes");
  assert.equal(await page.locator("dialog").count(), 0);
  await press("g", "s");
  await focusOn(page, "db-01", "back from the fixes");

  // A server changes its group while its row has the focus.
  for (let i = 0; i < 20 && (await focused(page)) !== "log-01"; i++) await press("k");
  const log = answer.servers.find(({ name }) => name === "log-01");
  server.send({ ...answer, all: false, servers: [{ ...log, word: "clean", parts: [] }] });
  await clean.locator(".name", { hasText: "log-01" }).waitFor();
  await focusOn(page, "log-01", "another group");

  // A control of the header that goes gives the focus on.
  await page.locator("button.count", { hasText: "not known" }).focus();
  await press("Enter");
  await focusOn(page, "db-01", "a count");
  await page.locator(".chip").first().focus();
  await press("Enter");
  await focusOn(page, "Not checked", "the first chip");
  await press("Enter");
  await focusOn(page, "db-01", "the last chip");

  // With peek beside the list, Tab goes in and out, past the pinned heads. Over the whole page, peek has the focus.
  await page.setViewportSize({ width: 1440, height: 300 });
  await press("k");
  await page.locator(".head.below").first().waitFor();
  await press("Space", "Tab");
  await focusOn(page, "peek", "Tab");
  await press("Shift+Tab");
  await focusOn(page, problems.at(-1), "Shift+Tab");
  await press("Space", "j");
  await gone(".peek");
  await page.setViewportSize({ width: 360, height: 800 });
  await press("Space");
  await focusOn(page, "peek", "a narrow page");
  assert.equal(await page.locator("main").evaluate((main) => main.inert), true);
  await press("j", "Escape");
  const [, next] = await page.locator(".row .name").allTextContents().then((all) => all.slice(all.indexOf("db-01")));
  await focusOn(page, next, "Esc in peek of a narrow page");
  await press("Space", "/");
  await focusOn(page, "input", "the search with peek over the page");
  await gone(".peek");
  assert.deepEqual(faults, []);
});

test("a text of a server stays text", { skip }, async (t) => {
  const answer = saved("hostile");
  const [server] = answer.servers;
  const { items } = server.parts[0];
  assert.equal(items.length, 5);
  const { hostile } = records();
  const { page, faults, asked } = await open(t, answer, details("hostile"), hostile);
  await page.locator("button.turn").click();
  await page.locator(".item").nth(4).waitFor();

  assert.deepEqual(await page.locator(".item").allTextContents(), items);
  assert.equal(await page.locator(".person bdi").textContent(), answer.user);
  // No text made an element, a link, a request or another title, and none turns the text beside it.
  const check = async (title) => {
    assert.equal(await page.locator("img, script:not([src]), iframe, [onerror], .item *, .text *, .person bdi *").count(), 0);
    assert.deepEqual(await page.locator("main a:not([href^='#/'])").count(), 0);
    assert.equal(await page.title(), title);
    assert.doesNotMatch(await page.locator("#app").textContent(), /[\u202a-\u202e\u2066-\u2069]/);
    // The longest text does not push the lanes or the header out of the window.
    const wide = () => [document.documentElement, document.querySelector(".screen")].some((e) => e && e.scrollWidth > e.clientWidth);
    assert.equal(await page.evaluate(wide), false, title);
  };
  await check("Servers, Seawall");
  // Peek and the command menu show the same server.
  await page.locator(".row .name").focus();
  await page.keyboard.press("Space");
  await page.locator(".peek dl bdi").nth(1).waitFor();
  assert.equal(await page.locator(".peek dl bdi").nth(1).textContent(), details("hostile")["kiosk-01"].system.text);
  await check("Servers, Seawall");
  await page.keyboard.press("Control+k");
  await page.keyboard.type("cron.d");
  await page.locator(".menu .option").nth(1).waitFor();
  await check("Servers, Seawall");
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await page.locator(".row .name").click();
  await page.getByText("1 problem on kiosk-01").waitFor();
  await check("kiosk-01, Seawall");
  // The value that was read on the server stands on the screen of the problem.
  await page.locator(".problems a").click();
  await page.locator(".answer").waitFor();
  const { values } = details("hostile")["kiosk-01?check=cron-d-perms"].problem;
  assert.deepEqual(await page.locator(".text").allTextContents(), [...values.all[0].text, ...items]);
  await check("cron-d-perms on kiosk-01, Seawall");
  // The lines of the record carry the texts too.
  await page.keyboard.press("g");
  await page.keyboard.press("r");
  await page.locator(".rec").first().waitFor();
  const { lines } = hostile[""];
  assert.deepEqual(await page.locator(".rec .what > bdi").allTextContents(), lines.map(({ text }) => text));
  assert.deepEqual(await page.locator(".rec b bdi").allTextContents(), lines.flatMap(({ who }) => (who === null ? [] : [who])));
  assert.equal(await page.locator(".rec bdi *").count(), 0);
  await check("Record, Seawall");
  const own = new URL(page.url()).origin;
  assert.deepEqual(asked.filter((url) => new URL(url).origin !== own), []);
  assert.deepEqual(faults, []);
});

test("200 servers stay in the limit, and a change draws one row", { skip }, async (t) => {
  const answer = many();
  assert.equal(answer.servers.length, 200);
  const { page, server, faults } = await open(t, answer);
  await page.waitForFunction(() => document.querySelectorAll(".row").length === 200);
  const all = page.locator("*");
  for (const range of ["24 h", "7 d", "30 d"]) {
    const button = page.locator(".seg button", { hasText: range });
    await button.click();
    await page.locator('.seg [aria-pressed="true"]', { hasText: range }).waitFor();
    await page.locator(".lane-place path").first().waitFor({ state: "attached" });
    // In the middle there are rows with a lane above and below the part that is seen.
    for (const place of [0, 0.5]) {
      await page.locator(".scroll").evaluate((scroll, place) => void (scroll.scrollTop = place * scroll.scrollHeight), place);
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
      const count = await all.count();
      assert.ok(count <= MOST_ELEMENTS, `${count} elements in ${range}`);
    }
  }

  // The first row says something else, and stays in its group.
  await page.locator(".scroll").evaluate((scroll) => void (scroll.scrollTop = 0));
  const first = answer.servers.find(({ word }) => word === "problem");
  const row = page.locator(".row", { hasText: first.name });
  await row.locator(".lane-place path").first().waitFor({ state: "attached" });
  await page.evaluate(() => {
    window.changed = new Set();
    new MutationObserver((changes) => {
      for (const { target } of changes) {
        const element = target.nodeType === Node.ELEMENT_NODE ? target : target.parentElement;
        const row = element.closest(".row");
        if (element.closest(".scroll")) window.changed.add(row?.querySelector("b").textContent ?? element.className);
      }
    }).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
  });
  // One step in view touches two rows and two links.
  await page.locator(".row .name").first().focus();
  await page.evaluate(() => {
    window.touched = new Set();
    new MutationObserver((changes) => changes.forEach(({ target }) => window.touched.add(target))).observe(document.body, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
    });
  });
  await page.keyboard.press("j");
  assert.equal(await page.evaluate(() => window.touched.size), 4);
  await page.evaluate(() => window.changed.clear());
  const parts = [...first.parts, { ...first.parts[0], check: "another" }];
  server.send({ ...answer, all: false, servers: [{ ...first, fix: null, parts, count: { ...first.count, problem: 2 } }] });
  await row.getByText("and 1 more").waitFor();
  assert.deepEqual(await page.evaluate(() => [...window.changed]), [first.name]);

  // No head at the edges hides the row that has the focus.
  const free = () =>
    page.evaluate(() => {
      const row = document.activeElement.closest(".row").getBoundingClientRect();
      const { top, bottom } = document.querySelector(".scroll").getBoundingClientRect();
      const heads = [...document.querySelectorAll(".head")].map((head) => head.getBoundingClientRect());
      return row.top >= top && row.bottom <= bottom && heads.every((head) => head.bottom <= row.top + 1 || head.top >= row.bottom - 1);
    });
  for (const key of ["j", "k"]) {
    for (let i = 0; i < 60; i++) {
      await page.keyboard.press(key);
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
      assert.ok(await free(), `a head hides the row after ${i + 1} times ${key}`);
    }
  }
  assert.deepEqual(faults, []);
});

test("a broken record takes every state off the page", { skip }, async (t) => {
  const answer = { ...saved("cases"), fixes: saved("fixes").fixes };
  const servers = { ...details("cases"), ...details("fixes") };
  // After a kept fix, a problem can begin at the end line of a run.
  servers["web-01"].problems[0].since.run_end = true;
  const { complete, broken: lines, broken_not_now, lost } = records();
  const { page, server, faults } = await open(t, answer, servers, complete);
  // Not the whole list, because the program knows the version of the page.
  const broken = { ...saved("broken"), names: answer.names, all: false };
  await page.locator(".lane-place path").first().waitFor({ state: "attached" });
  // The screens of one server and of one problem lose their state too, and get it back.
  const states = /\bclean\b|not as expected|not checked|check failed|problem|passed|accepts|kept|undone|\d\d:\d\d/i;
  // Before that, a title that says the good state has a word before it, and each time has its own line.
  const screens = {
    "#/server/web-01": [
      "Could not check: The cron.d folder is closed to others",
      "Not checked: SSH uses PAM for account and session checks",
      /since \d+ Dec\s+run that ended at line 797, to line 3,829/,
    ],
    "#/problem/web-01/ssh-password-login": [/log-01 Since \d+ Dec, \d\d:41\. lines 38 to 3,172/],
    "#/fixes": [],
    "#/fix/p0000000000000001": [],
  };
  const screen = page.locator(".two, .fixes .row").first();
  for (const [place, said] of Object.entries(screens)) {
    await page.evaluate((place) => void (location.hash = place), place);
    await screen.waitFor();
    const text = said.length > 0 ? await page.locator(".col").innerText() : "";
    for (const words of said) assert.ok(typeof words === "string" ? text.includes(words) : words.test(text), `${words} in ${text}`);
    server.send(broken);
    await page.locator(".strip.bad").waitFor();
    assert.doesNotMatch(await page.locator("main").innerText(), states, place);
    assert.equal(await page.locator(".stage, .two, .seg, .fixes .row").count(), 0, place);
    server.send(answer);
    await screen.waitFor();
  }
  // The record itself shows the lines before the break, and none of them says how a server is.
  await page.evaluate(() => void (location.hash = "#/record"));
  await page.locator(".state-word", { hasText: "Complete" }).waitFor();
  assert.ok((await page.locator(".rec .on-server .sign").count()) > 0);
  server.lines(lines);
  server.send(broken);
  await page.locator(".state-word", { hasText: "Broken" }).waitFor();
  await page.locator(".cut-row").waitFor();
  const { last_fit } = lines[""].trouble;
  assert.equal(await page.locator(".rec .no").first().textContent(), String(last_fit));
  // The break has the number of a line in its file. Beside the rows, it would name another line.
  assert.equal(await page.locator(".foot .word").textContent(), "Record broken");
  assert.match(await page.locator(".cut-row").innerText(), /it can still be the changed one/);
  assert.equal(await page.locator(".rec .on-server .sign, .drawn .proof, .drawn [class^=b-]").count(), 0);
  assert.doesNotMatch(await page.locator("main").innerText(), /complete\b|all \d+ lines fit/i);
  // K at the first line scrolls to the words above it.
  await page.locator(".rec").first().focus();
  await page.locator(".scroll").evaluate((scroll) => void (scroll.scrollTop = 50));
  await page.keyboard.press("k");
  assert.equal(await page.locator(".scroll").evaluate((scroll) => scroll.scrollTop), 0);
  // The steps stay when the person moves the folder away, as they say, and also for a record that lost a line.
  // Without a line, J scrolls the steps, also on a phone, where the whole screen scrolls.
  const without = [
    [broken_not_now, "record-damaged", 1440, ".props"],
    [lost, "evidence verify", 390, ".record"],
  ];
  for (const [next, step, width, area] of without) {
    server.lines(next);
    server.send(broken);
    await page.locator(".rec").first().waitFor({ state: "detached" });
    await page.locator(".cmd", { hasText: step }).waitFor();
    assert.equal(await page.locator(".rec").count(), 0);
    await page.setViewportSize({ width, height: 400 });
    await page.keyboard.press("j");
    assert.ok((await page.locator(area).evaluate((area) => area.scrollTop)) > 0, `J in ${area}`);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  server.lines(complete);
  server.send(answer);
  await page.locator(".state-word", { hasText: "Complete" }).waitFor();
  await page.evaluate(() => void (location.hash = "#/servers"));
  await page.locator(".lane-place path").first().waitFor({ state: "attached" });
  // The filter, its menu and peek are open when the record breaks.
  await page.keyboard.press("Space");
  for (const key of ["f", "Enter"]) await page.keyboard.press(key);
  await page.locator(".chip").waitFor();
  server.send(broken);
  await page.locator(".strip.bad").waitFor();
  await page.locator(".peek", { hasText: "State hidden" }).waitFor();
  assert.equal(await page.locator("dialog, .chip, .tb.filter, .peek svg.lz").count(), 0);
  const row = page.locator(".row.on .name");
  assert.equal(await row.evaluate((link) => link === document.activeElement), true, "the row has the focus");
  assert.doesNotMatch(await page.locator(".peek").innerText(), states);
  await page.keyboard.press("Control+k");
  await page.keyboard.type("-01");
  const menu = await page.locator(".menu").innerText();
  assert.match(menu, /web-01/);
  assert.doesNotMatch(menu, states);
  await page.keyboard.press("Escape");

  const text = await page.locator("main").innerText();
  assert.match(text, /The record is broken at line 4,182 of evidence-\d+\.jsonl\./);
  assert.doesNotMatch(text, /\bclean\b|not as expected|not checked|check failed|with a problem|passed|\d\d:\d\d/i);
  assert.equal(await page.locator(".lane-place svg *, .now-line, .count, .seg").count(), 0);
  assert.deepEqual(await page.locator(".row b").count(), answer.names.length);
  assert.equal(await page.locator(".row time").allTextContents().then((times) => times.join("")), "");
  assert.deepEqual(faults, []);
});

/** Goes to an address of the page, as a link does. */
const goTo = (page, hash) => page.evaluate((hash) => void (location.hash = hash), hash);

test("each fix says what a person can do, and never how to approve", { skip }, async (t) => {
  const answer = saved("fixes");
  const all = details("fixes");
  // Nobody knows about the undo of the first one yet. The gateway knows another end of the next two, and an undo
  // of the last three, which the record has as kept.
  const more = [
    { ...all.p0000000000000001, id: "p-not-known", undo: "not_known" },
    { ...all.p000000000000000e, id: "p-missed-kept", missed: { kept: false, undo: true, settle: false } },
    { ...all.p000000000000000e, id: "p-missed-gone", missed: { kept: false, undo: false, settle: false } },
    ...[[false, false], [true, false], [true, true]].map(([undo, settle]) => ({
      ...all.p0000000000000001, id: `p-undo-${undo}-${settle}`, state: "missed", group: "no_end", undo: null, missed: { kept: true, undo, settle },
    })),
  ];
  for (const fix of more) all[fix.id] = fix;
  const rows = [...answer.fixes.rows, ...more];
  const { page, server, faults } = await open(t, { ...answer, fixes: { rows, older: 12 } }, all);
  const press = async (...keys) => {
    for (const key of keys) await page.keyboard.press(key);
  };
  const commands = () => page.locator(".fix .cmd pre").allTextContents();
  const pending = "sudo /usr/local/sbin/seawall-helper inspect pending";
  /** The commands on the screen, the key of the panel, and its commands. */
  const expected = ({ id, server, state, in_scope, undo, missed }) => {
    const reverse = `seawall fix reverse ${id}`;
    const settle = `seawall fix settle ${server}`;
    if (state === "unknown" || state === "open") return [in_scope ? [pending, reverse, settle] : [pending]];
    const restart = "sudo systemctl restart seawall-gatewayd.service";
    if (missed?.kept && !missed.undo) return [[`seawall check --target ${server}`]];
    if (state === "missed") return [missed.settle ? [reverse, settle] : [missed.undo ? reverse : restart]];
    if (state === "waiting") return [[], "a", []];
    if (state === "undo_failed") return [[pending, reverse, restart], "u", [reverse]];
    if (state !== "kept") return [[]];
    const root = `sudo /usr/local/sbin/seawall-helper reverse ${id}`;
    return [[], "u", { held: [reverse], lost: [root], not_known: [] }[undo]];
  };
  for (const { id } of rows) {
    const of = all[id];
    const name = `${id}, ${of.state}`;
    await goTo(page, `#/fix/${id}`);
    await page.locator(".fix .mono", { hasText: id }).first().waitFor();
    const [own, key, inside] = expected(of);
    assert.deepEqual(await commands(), own, name);
    // The condition comes before each restart, and a person who repairs the record reads it too.
    const text = await page.locator(".fix .col").innerText();
    const condition = text.indexOf("Never restart the gateway while the record is missing or incomplete.");
    const restart = text.indexOf("systemctl restart");
    assert.equal(condition >= 0, restart >= 0 || of.state === "missed", name);
    assert.ok(restart < 0 || condition < restart, name);
    // A page never says that a fix stays when the gateway undid it, and never that a restart finds that undo.
    if (of.missed?.kept) {
      assert.match(text, /The record misses the undo[^]*A restart of the gateway does not write the undo/, name);
      assert.doesNotMatch(await page.locator(".fix, .stage").allInnerTexts().then((all) => all.join()), /so it stays|It started/, name);
    }
    if (of.state === "undo_failed" || id === "p000000000000000d") assert.ok(text.includes(`Reason: ${of.ended.reason}`), name);
    await press("a", "u");
    assert.equal(await page.locator(".panel").count(), key ? 1 : 0, name);
    if (key) {
      const title = key === "a" ? "Approve in the terminal" : "Undo in the terminal";
      assert.equal(await focused(page), "h2", name);
      assert.equal(await page.locator(".panel h2").textContent(), title, name);
      assert.deepEqual(await commands(), [...own, ...inside], name);
    }
    assert.doesNotMatch(await page.locator("body").innerText(), /fix approve/, name);
    if (key) {
      await press("Escape");
      assert.equal(await page.locator(".panel").count(), 0, name);
      assert.equal(await page.evaluate(() => document.activeElement.matches(".opens")), true, name);
    }
  }
  const { reason } = all["p0000000000000005"].declined;
  await goTo(page, "#/fix/p0000000000000005");
  await page.locator(".col bdi", { hasText: reason }).waitFor();
  assert.equal(await page.locator("main bdi *, main img, main script").count(), 0);

  // The way back ends on the same row, and J goes on from there.
  await press("Escape");
  const inFocus = () => page.evaluate(() => document.activeElement.hash);
  await page.waitForFunction(() => document.activeElement.matches(".fix-row"));
  assert.equal(await inFocus(), "#/fix/p0000000000000005");
  const links = await page.locator(".fix-row").evaluateAll((links) => links.map(({ hash }) => hash));
  await press("j");
  assert.equal(await inFocus(), links[links.indexOf("#/fix/p0000000000000005") + 1]);
  // At the last fix, J scrolls to the words below it, and at the first one, K scrolls to the title above it.
  await page.setViewportSize({ width: 1440, height: 400 });
  const list = page.locator(".fixes");
  for (const [key, place, by] of [["j", "last", -30], ["k", "first", 30]]) {
    await page.locator(".fix-row")[place]().focus();
    const before = await list.evaluate((list, by) => (list.scrollTop += by), by);
    await press(key);
    assert.equal((await list.evaluate((list) => list.scrollTop)) - before, -by, `${key} at the ${place} fix`);
  }
  await page.setViewportSize({ width: 1440, height: 900 });

  // Without a role, the gateway is not asked, and the page does not say that it is.
  server.send({ ...answer, role: null });
  await goTo(page, "#/fix/p0000000000000016");
  await page.locator(".col", { hasText: "Without a role, the page cannot ask the gateway." }).waitFor();
  assert.doesNotMatch(await page.locator("main").innerText(), /page asks the gateway/);

  // An operator reads who can undo a fix, and only when somebody can.
  const kept = { ...all.p0000000000000001 };
  all[kept.id] = kept;
  const says = [
    [{ undo: "held" }, "An approver can undo it in the terminal."],
    [{ undo: "lost" }, "only root on log-01 can undo it"],
    [{ undo: "not_known" }, "Nobody knows yet whether the undo command can work."],
    [{ undo: "held", in_scope: false }, "is not in the scope file, so the gateway takes no command for it"],
  ];
  // On a narrow page, the text stands between what a person can do and the facts.
  await page.setViewportSize({ width: 390, height: 844 });
  for (const [changed, text] of says) {
    Object.assign(kept, changed);
    server.send({ ...answer, role: "operator", fixes: { rows: [kept], older: 0 } });
    await goTo(page, `#/fix/${kept.id}`);
    await page.locator(".decide", { hasText: text }).waitFor();
    const tops = await page.locator(".decide, .fix .col, .fix dl").evaluateAll((parts) => parts.map((part) => part.getBoundingClientRect().top));
    const [col, decide, facts] = tops;
    assert.ok(decide < col && col < facts, `${tops}`);
    await goTo(page, "#/fixes");
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  server.send(answer);

  // News about an open panel: it stays with its button, and goes with it.
  const fix = { ...kept, undo: "held", in_scope: true };
  all[fix.id] = fix;
  const news = (changed) => {
    Object.assign(fix, changed);
    server.send({ ...answer, fixes: { rows: answer.fixes.rows.map((row) => (row.id === fix.id ? { ...row, ...changed } : row)), older: 0 } });
  };
  await goTo(page, `#/fix/${fix.id}`);
  await page.locator(".opens").waitFor();
  await press("u", "Tab");
  assert.equal(await page.evaluate(() => document.activeElement.ariaLabel), "Close");
  news({ undo: "lost" });
  await page.locator(".panel .cmd", { hasText: "seawall-helper reverse" }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.ariaLabel), "Close");
  news({ state: "undone", group: "undone", undo: null });
  await page.locator('.state-word[role="status"]', { hasText: "Undone" }).waitFor();
  assert.deepEqual([await page.locator(".panel").count(), await focused(page)], [0, "h1"]);
  assert.deepEqual(faults, []);
});

test("another program on the port gets no old state on the page", { skip }, async (t) => {
  const answer = saved("fixes");
  // It refuses the key, or it answers with a page of its own.
  for (const [status, text] of [[403, "This session is over."], [200, "Seawall gives no answer"]]) {
    for (const hash of ["#/fixes", "#/fix/p0000000000000001"]) {
      const { page, server } = await open(t, answer, details("fixes"));
      await goTo(page, hash);
      if (hash === "#/fixes") await page.locator(".fix-row").first().waitFor();
      else {
        await page.locator(".opens").waitFor();
        await page.keyboard.press("u");
        await page.locator(".panel .cmd").waitFor();
      }
      server.takeOver(status);
      await page.locator("main .empty", { hasText: text }).waitFor();
      const name = `${status} on ${hash}`;
      assert.equal(await page.locator(".row, .stage, .two, .panel, .cmd, .state-word").count(), 0, name);
      assert.doesNotMatch(await page.locator("body").innerText(), /log-01|kept|undone|another program/i, name);
    }
  }
});

test("each server that Seawall cannot judge says why, and is not counted as clean", { skip }, async (t) => {
  const { page, faults } = await open(t, saved("reach"));
  const row = (name) => page.locator(".row", { hasText: name });
  const says = {
    "db-01": "Seawall could not connect",
    "web-01": "The server refused the sign-in",
    "cache-01": "The server has another host key",
    "mail-01": "The fix was undone after the last check. Not checked since.",
    "mail-02": "The undo of a fix did not finish. Not checked since.",
    "mail-03": "The undo of a fix did not finish. Not checked since.",
  };
  for (const [name, text] of Object.entries(says)) {
    assert.equal(await row(name).locator(".what bdi").first().textContent(), text, name);
  }
  const group = page.locator("section", { has: page.locator("h2", { hasText: "Not checked" }) });
  assert.deepEqual(await group.locator(".name").allTextContents(), ["mail-01", "mail-02", "mail-03"]);
  assert.match(await page.locator(".lead").textContent(), /1 with a problem.*6 not known.*1 clean/);
  // The words on the lanes, in the time of the test.
  await row("db-01").locator(".lz text").waitFor();
  const words = async (name) => (await row(name).locator(".lz text").allTextContents()).join();
  assert.deepEqual(await Promise.all(["db-01", "web-01", "cache-01", "old-01"].map(words)), [
    "No answer since 18:41",
    "",
    "",
    "No change since the last check, 2 days ago",
  ]);
  assert.deepEqual(faults, []);
});

test("the record", { skip }, async (t) => {
  const answer = saved("cases");
  const { complete, newer, note, older } = records();
  const { page, server, faults } = await open(t, answer, details("cases"), complete);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  const press = async (...keys) => {
    for (const key of keys) await page.keyboard.press(key);
  };
  const numbers = () => page.locator(".rec .no").allTextContents().then((all) => all.map(Number));
  const inFocus = () => page.evaluate(() => document.activeElement.querySelector(".no")?.textContent ?? document.activeElement.textContent);
  const top = page.locator(".rec .no").first();
  const { last, lines } = complete[""];
  await press("g", "r");
  await top.waitFor();
  assert.deepEqual(await numbers(), lines.map(({ seq }) => seq));
  assert.match(await page.locator(".state-word").textContent(), /Complete/);

  // K at the first line stays there, and Enter opens the server of a line. The way back ends at the lines.
  await press("k");
  assert.equal(await inFocus(), String(last.seq));
  await press("j");
  assert.equal(await inFocus(), String(last.seq - 1));
  await press("Enter");
  await page.locator("h1", { hasText: lines[1].server }).waitFor();
  await page.goBack();
  await top.waitFor();

  // A new line comes on top, and the line in focus keeps the focus.
  await press("j", "j");
  const held = await inFocus();
  server.lines(newer);
  server.send(answer);
  await page.locator(".rec .no", { hasText: String(newer[""].last.seq) }).waitFor();
  assert.equal(await inFocus(), held);
  server.lines(complete);
  server.send(answer);
  await page.locator(".rec .no", { hasText: String(newer[""].last.seq) }).waitFor({ state: "detached" });

  // The keys go past the last line to the older ones, and Esc goes back.
  for (let i = 0; i < lines.length && (await inFocus()) !== "Older lines"; i++) await press("j");
  await press("Enter");
  const oldest = lines.at(-1).seq;
  await page.locator(".lead", { hasText: `Lines 1 to ${oldest - 1} of ${last.seq}` }).waitFor();
  const old = complete[`?before=${oldest}`].lines.map(({ seq }) => seq);
  assert.deepEqual(await numbers(), old);
  // A new line does not move an older part.
  const asked = page.waitForResponse((response) => response.url().includes("/api/record?"));
  server.send(answer);
  await asked;
  assert.deepEqual(await numbers(), old);
  assert.equal(await page.locator(".side [aria-current]").textContent(), "Record");
  await press("Escape");
  await page.locator(".rec .no", { hasText: String(last.seq) }).waitFor();

  // "Copied" comes only with the text in the clipboard.
  const copy = page.getByRole("button", { name: "Copy: Last fingerprint" });
  await copy.click();
  await page.getByText("Copied").waitFor();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), last.fingerprint);
  await page.evaluate(() => {
    navigator.clipboard.writeText = () => Promise.reject(new Error("refused"));
  });
  await copy.click();
  await page.getByText("Select the text and copy it").waitFor();

  // A short record is read again before the page asks, so only a text can say that the press did something.
  await page.getByRole("button", { name: "Check the whole record again" }).click();
  await page.getByText("Seawall read the record again.").waitFor();
  // The note about a line that is gone stands beside "Complete".
  server.lines(note);
  server.send(answer);
  await page.locator(".strip.note", { hasText: `Line ${note[""].taken_back} was the newest one` }).waitFor();
  assert.equal(server.checks(), 1);
  assert.match(await page.locator(".state-word").textContent(), /Complete/);

  // The scope file says nothing about the record.
  server.send(saved("scope"));
  await page.locator(".foot", { hasText: "Scope file not read" }).waitFor();
  assert.match(await page.locator(".state-word").textContent(), /Complete/);

  // The newest lines are no complete record, and a line that is not read yet is not a line that is not there.
  server.lines(older);
  server.send(answer);
  await page.locator(".big", { hasText: "The newest lines fit" }).waitFor();
  const word = page.locator(".state-word", { hasText: "Not known" });
  await word.waitFor();
  assert.equal(await page.locator(".rec").count(), lines.length);
  await page.evaluate((first) => void (location.hash = `#/record/${first}`), older[""].first);
  await page.locator(".no-lines", { hasText: "Older lines are still being read" }).waitFor();
  await press("Escape");
  server.lines(complete);
  await page.locator(".state-word", { hasText: "Complete" }).waitFor();
  await top.waitFor();
  assert.deepEqual(faults, []);

  // The clock of Seawall can go back over midnight, and a time can be missing. The lines keep the order of the record.
  const stepped = [...lines];
  stepped[1] = { ...lines[1], time: lines[1].time - 86_400 };
  stepped[3] = { ...lines[3], time: null };
  server.lines({ "": { ...complete[""], lines: stepped } });
  server.send(answer);
  await page.locator(".day", { hasText: "Time not known" }).waitFor();
  assert.deepEqual(await numbers(), lines.map(({ seq }) => seq));
  assert.deepEqual(faults, []);

  // Without an answer about the record, nobody knows whether the lines still fit. The browser reports each refusal.
  server.lines(undefined);
  await word.waitFor();
  assert.equal(await page.locator(".rec").count(), 0);
  assert.deepEqual(faults.filter((fault) => !/status of 503/.test(fault)), []);
});
