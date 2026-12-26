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
import { details, many, saved, serve } from "./serve.mjs";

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
async function open(t, answer, servers) {
  const server = await serve(DIST, answer, servers);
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

test("a text of a server stays text", { skip }, async (t) => {
  const answer = saved("hostile");
  const [server] = answer.servers;
  const { items } = server.parts[0];
  assert.equal(items.length, 5);
  const { page, faults, asked } = await open(t, answer, details("hostile"));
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
  await page.locator(".row .name").click();
  await page.getByText("1 problem on kiosk-01").waitFor();
  await check("kiosk-01, Seawall");
  // The value that was read on the server stands on the screen of the problem.
  await page.locator(".problems a").click();
  await page.locator(".answer").waitFor();
  const { values } = details("hostile")["kiosk-01?check=cron-d-perms"].problem;
  assert.deepEqual(await page.locator(".text").allTextContents(), [...values.all[0].text, ...items]);
  await check("cron-d-perms on kiosk-01, Seawall");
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
  const parts = [...first.parts, { ...first.parts[0], check: "another" }];
  server.send({ ...answer, all: false, servers: [{ ...first, fix: null, parts, count: { ...first.count, problem: 2 } }] });
  await row.getByText("and 1 more").waitFor();
  assert.deepEqual(await page.evaluate(() => [...window.changed]), [first.name]);
  assert.deepEqual(faults, []);
});

test("a broken record takes every state off the page", { skip }, async (t) => {
  const answer = saved("cases");
  const servers = details("cases");
  // After a kept fix, a problem can begin at the end line of a run.
  servers["web-01"].problems[0].since.run_end = true;
  const { page, server, faults } = await open(t, answer, servers);
  // Not the whole list, because the program knows the version of the page.
  const broken = { ...saved("broken"), names: answer.names, all: false };
  await page.locator(".lane-place path").first().waitFor({ state: "attached" });
  // The screens of one server and of one problem lose their state too, and get it back.
  const states = /\bclean\b|not as expected|not checked|check failed|problem|passed|accepts|\d\d:\d\d/i;
  // Before that, a title that says the good state has a word before it, and each time has its own line.
  const screens = {
    "#/server/web-01": [
      "Could not check: The cron.d folder is closed to others",
      "Not checked: SSH uses PAM for account and session checks",
      /since \d+ Dec\s+run that ended at line 729, to line 3,191/,
    ],
    "#/problem/web-01/ssh-password-login": [/log-01 Since \d+ Dec, \d\d:41\. lines 38 to 2,670/],
  };
  for (const [place, said] of Object.entries(screens)) {
    await page.evaluate((place) => void (location.hash = place), place);
    await page.locator(".two").waitFor();
    const text = await page.locator(".col").innerText();
    for (const words of said) assert.ok(typeof words === "string" ? text.includes(words) : words.test(text), `${words} in ${text}`);
    server.send(broken);
    await page.locator(".strip.bad").waitFor();
    assert.doesNotMatch(await page.locator("main").innerText(), states, place);
    assert.equal(await page.locator(".stage, .two, .seg").count(), 0, place);
    server.send(answer);
    await page.locator(".two").waitFor();
  }
  await page.evaluate(() => void (location.hash = "#/servers"));
  await page.locator(".lane-place path").first().waitFor({ state: "attached" });
  server.send(broken);
  await page.locator(".strip.bad").waitFor();

  const text = await page.locator("main").innerText();
  assert.match(text, /The record is broken at line 4,182 of evidence-\d+\.jsonl\./);
  assert.doesNotMatch(text, /\bclean\b|not as expected|not checked|check failed|with a problem|passed|\d\d:\d\d/i);
  assert.equal(await page.locator(".lane-place svg *, .now-line, .count, .seg").count(), 0);
  assert.deepEqual(await page.locator(".row b").count(), answer.names.length);
  assert.equal(await page.locator(".row time").allTextContents().then((times) => times.join("")), "");
  assert.deepEqual(faults, []);
});

test("each server that Seawall cannot judge says why, and is not counted as clean", { skip }, async (t) => {
  const { page, faults } = await open(t, saved("reach"));
  const row = (name) => page.locator(".row", { hasText: name });
  const says = {
    "db-01": "Seawall could not connect",
    "web-01": "The server refused the sign-in",
    "cache-01": "The server has another host key",
    "mail-01": "The fix was undone after the last check. Not checked since.",
    "mail-02": "Undoing the fix began after the last check, and no line says that it is undone. Not checked since.",
    "mail-03": "Undoing the fix began after the last check, and no line says that it is undone. Not checked since.",
  };
  for (const [name, text] of Object.entries(says)) {
    assert.equal(await row(name).locator(".what bdi").first().textContent(), text, name);
  }
  const group = page.locator("section", { has: page.locator("h2", { hasText: "Not checked" }) });
  assert.deepEqual(await group.locator(".name").allTextContents(), ["mail-02", "mail-03"]);
  assert.match(await page.locator(".lead").textContent(), /1 with a problem.*5 not known.*2 clean/);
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
