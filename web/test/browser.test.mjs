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
import { many, saved, serve } from "./serve.mjs";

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
async function open(t, answer) {
  const server = await serve(DIST, answer);
  t.after(() => server.close());
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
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
  const { page, faults, asked } = await open(t, answer);
  await page.locator("button.turn").click();
  await page.locator(".item").nth(4).waitFor();

  assert.deepEqual(await page.locator(".item").allTextContents(), items);
  assert.equal(await page.locator(".person bdi").textContent(), answer.user);
  // No text made an element, a link, a request or another title, and none turns the text beside it.
  assert.equal(await page.locator("img, script:not([src]), iframe, main a, [onerror], .item *, .person bdi *").count(), 0);
  assert.equal(await page.title(), "Servers, Seawall");
  const own = new URL(page.url()).origin;
  assert.deepEqual(asked.filter((url) => new URL(url).origin !== own), []);
  assert.doesNotMatch(await page.locator("#app").textContent(), /[\u202a-\u202e\u2066-\u2069]/);
  // The longest text does not push the lanes or the header out of the window.
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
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
  const answer = saved("fleet");
  const { page, server, faults } = await open(t, answer);
  await page.locator(".lane-place path").first().waitFor({ state: "attached" });
  // Not the whole list, because the program knows the version of the page.
  server.send({ ...saved("broken"), all: false });
  await page.locator(".strip.bad").waitFor();

  const text = await page.locator("main").innerText();
  assert.match(text, /The record is broken at line 4,182 of evidence-\d+\.jsonl\./);
  assert.doesNotMatch(text, /\bclean\b|not true|not checked|check failed|with a problem|passed|\d\d:\d\d/i);
  assert.equal(await page.locator(".lane-place svg *, .now-line, .count, .seg").count(), 0);
  assert.deepEqual(await page.locator(".row b").count(), answer.names.length);
  assert.equal(await page.locator(".row time").allTextContents().then((times) => times.join("")), "");
  assert.deepEqual(faults, []);
});
