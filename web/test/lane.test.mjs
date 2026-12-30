// The tests of the drawings, src/lane.ts and src/fixstage.ts. Run them from web/, after npm ci:
// node --test test/lane.test.mjs
//
// The lanes and the fixes come from the answers of the program in test/answers/, so the test begins at the record.

import assert from "node:assert/strict";
import { test } from "node:test";
import { bundle } from "./bundle.mjs";
import { details, saved } from "./serve.mjs";

const { fixStage, lane, RANGES, undoneBy, windowOf } = await import(
  await bundle('export * from "./src/lane"; export * from "./src/fixstage"; export { undoneBy } from "./src/fixwords";'),
);

const HOUR = 3600;
const RANGE = Object.fromEntries(RANGES.map(({ label }, range) => [label, range]));

/** Draws a lane, and gives its shapes and the place of a time. */
function draw(data, now, range, more = {}) {
  const window = windowOf(range, now);
  const w = 634;
  const shapes = lane(data, { w, now, ...window, before: "Not known before the first check", ...more });
  return { shapes, x: (time) => (((time ?? now) - window.t0) / (window.t1 - window.t0)) * w };
}

/** The parts of the axis that look clean: the green lines, also the dashed ones, and the dots. */
function clean(shapes) {
  const parts = [];
  for (const { is, c, d } of shapes) {
    if (is !== "path" || !/l-clean|l-maybe|dot/.test(c)) continue;
    for (const [, from, to] of d.matchAll(/M(\S+) \S+?H([\d.-]+)/g)) parts.push([Number(from), Number(to)]);
    for (const [, from, , r] of d.matchAll(/M(\S+) (\S+?)a([\d.]+) /g)) parts.push([Number(from), Number(from) + 2 * r]);
  }
  return parts;
}

const switches = (shapes) => shapes.filter(({ c }) => c === "switch").length;
const lanesOf = (answer) => answer.servers.filter((server) => server.lane).map((server) => ({ ...server, data: { pieces: server.lane, marks: server.marks } }));

test("a time that nobody knows is never drawn as clean", () => {
  const fleet = saved("fleet");
  let seen = 0;
  // The rows of the list, and the big lane of one server, which is 160 pixels high with its axis. The dot of
  // the last clean check goes over the edge of the gap, and a short state after it needs its least width.
  const sizes = [["row", { dot: 4, state: 11, height: 32 }], ["big", { dot: 6, state: 23, height: 160 }]];
  const all = lanesOf(fleet).flatMap((lane) => sizes.flatMap((size) => Object.entries(RANGE).map((range) => [lane, size, range])));
  for (const [lane, [size, { dot, state, height }], [label, range]] of all) {
    const { data } = lane;
    const name = `${lane.name}, ${size}`;
    const { shapes, x } = draw(data, fleet.now, range, { size });
    for (const { y, h } of shapes) assert.ok(h === undefined || (y >= 0 && y + h <= height), `${name} in ${label} is too high`);
    for (const gap of data.pieces.filter(({ kind }) => kind === "gap")) {
      const [from, to] = [Math.max(x(gap.from) + dot, 0), x(gap.to) - state];
      if (to - from < 2 || to < 0) continue;
      seen += 1;
      const over = clean(shapes).filter(([a, b]) => a < to && b > from);
      assert.deepEqual(over, [], `${name} in ${label}`);
      const hatched = shapes.some(({ c, x: a, w }) => c === "void between" && a <= from && a + w >= to);
      assert.ok(hatched, `${name} in ${label} has no hatch`);
    }
  }
  assert.ok(seen >= 5, `only ${seen} gaps were seen`);
});

test("only a mark of the record draws a fix", () => {
  const fleet = saved("fleet");
  let seen = 0;
  for (const { name, data } of lanesOf(fleet)) {
    const { shapes } = draw(data, fleet.now, RANGE["30 d"]);
    assert.equal(switches(shapes), data.marks.length, name);
    seen += data.marks.length;
  }
  assert.ok(seen >= 3, `only ${seen} marks were seen`);
});

test("a short state is at least 5 pixels wide", () => {
  const now = saved("fleet").now;
  const at = (hours) => now - hours * HOUR;
  const known = (word, from, to) => ({ kind: "known", word, from: at(from), to: at(to), checks: [at(from)] });
  const cases = {
    "between two clean times": [known("clean", 600, 100), known("problem", 99.9, 99.8), known("clean", 99.7, 1)],
    "one minute ago": [known("clean", 600, 1), known("problem", 0.02, 0.02), { kind: "since", word: "problem", from: at(0.02), to: null }],
    "two after each other": [known("clean", 600, 3), known("problem", 2, 2), known("not_checked", 1, 1)],
    "found by a check whose time has no place": [
      known("clean", 600, 10),
      { kind: "gap", from: at(10), to: null },
      { kind: "since", word: "problem", from: null, to: null },
    ],
  };
  for (const [name, pieces] of Object.entries(cases)) {
    for (const size of ["row", "sub", "big"]) {
      const { shapes } = draw({ pieces, marks: [] }, now, RANGE["30 d"], { size });
      const words = pieces.filter(({ word }) => word && word !== "clean").map(({ word }) => word);
      for (const word of words) {
        const css = { problem: "b-problem", not_checked: "b-unchecked" }[word];
        const bar = shapes.find(({ c }) => c === css);
        // The line around the bar adds half a pixel on each side.
        assert.ok(bar && bar.w + 1 >= 5, `${name}: ${word} is ${bar?.w} wide`);
      }
    }
  }
});

test("while Seawall does not answer, no lane goes on", () => {
  // Each saved answer, and the time after which nothing is known: the last answer of the gateway, or the last
  // check when the program had no answer at all.
  for (const [name, silent] of [
    ["silent", (answer) => answer.silence.since],
    ["silent-from-start", (_, server) => server.checked],
  ]) {
    const answer = saved(name);
    assert.ok(answer.silence, name);
    const server = lanesOf(answer).find(({ word }) => word === "clean");
    const { shapes, x } = draw(server.data, answer.now, RANGE["24 h"], { silence: answer.silence });
    const from = x(silent(answer, server));
    const over = clean(shapes).filter(([, b]) => b > from + 4);
    assert.deepEqual(over, [], `${name}: the lane goes on`);
    const box = shapes.find(({ c, x: a, w }) => c === "void" && a >= from - 1 && a + w >= x(null) - 1);
    assert.ok(box, `${name}: no box`);
  }
  // No end that cuts a bar short gives a shape that no browser draws.
  const fleet = saved("fleet");
  for (const { name, data } of lanesOf(fleet)) {
    for (const range of Object.values(RANGE)) {
      const { shapes } = draw(data, fleet.now, range, { silence: { since: fleet.now - 45 * 60 } });
      for (const { c, w } of shapes) assert.ok(w === undefined || w >= 0, `${name}: ${c} is ${w} wide`);
    }
  }
  // A lane that knows no time, as after a clock that was set back, and a program that knows none either.
  const { now } = saved("silent-from-start");
  const pieces = [{ kind: "gap", from: 0, to: null }, { kind: "since", word: "problem", from: null, to: null }];
  const { shapes, x } = draw({ pieces, marks: [] }, now, RANGE["24 h"], { silence: { since: null } });
  assert.deepEqual(shapes.map(({ c, x: a, w }) => [c, a, Math.round(w)]), [["void", 0, Math.round(x(null))]]);
});

test("the words of a failure stand beside its bar, or nowhere", () => {
  const reach = saved("reach");
  const texts = (data, more) => {
    const window = windowOf(RANGE["24 h"], reach.now);
    const options = { w: 634, now: reach.now, ...window, before: "", failed: "No answer since 18:41", ...more };
    return lane(data, options).filter(({ is, c }) => is === "text" && c === "lt");
  };
  const failed = lanesOf(reach).filter(({ word }) => word === "check_failed");
  assert.equal(failed.length, 3);
  const { data } = failed.find(({ no_answer_since }) => no_answer_since !== null);
  const [text] = texts(data);
  const { shapes } = draw(data, reach.now, RANGE["24 h"]);
  const bar = shapes.find(({ c }) => c === "b-gap");
  assert.ok(text.x > bar.x && text.x < bar.x + 12, `${text.x} is not at ${bar.x}`);
  // The place before now is too small, a fix was undone there, or nobody knows how it is now.
  const undone = { pieces: data.pieces, marks: [{ kind: "undone", at: reach.now - 8 * HOUR }] };
  assert.deepEqual(texts(data, { w: 200 }), []);
  assert.deepEqual(texts(undone), []);
  assert.deepEqual(texts(data, { silence: { since: reach.now - 60 } }), []);
  // A lane that ends in another word has no such bar.
  for (const { name, data } of lanesOf(reach).filter(({ word }) => word !== "check_failed")) {
    assert.deepEqual(texts(data), [], name);
  }
});

test("an undone fix has the words and the turn of its last line, and not of an earlier undo", () => {
  const all = details("fixes");
  const [bySeawall, byPerson] = [all.p0000000000000003, all.p0000000000000004];
  const found = (fix) => ({ ...fix, ended: { ...fix.ended, by: "found", who: null } });
  const turn = (fix) => fixStage(fix, 1160).find(({ c }) => c?.startsWith("turn-point")).d;
  assert.equal(undoneBy(bySeawall), "A health check did not pass, so Seawall undid the change.");
  assert.equal(undoneBy(byPerson), "ben undid the change in the terminal.");
  // Both undos began, and Seawall found later that the change was gone.
  for (const fix of [bySeawall, byPerson]) {
    assert.equal(undoneBy(found(fix)), "Seawall found later that the change is undone.");
    assert.equal(turn(found(fix)), turn(byPerson));
  }
  assert.notEqual(turn(bySeawall), turn(byPerson));
});

test("the stage of a fix draws no way that the record does not prove", () => {
  /** What each state can show: the clean color, a way up that was used, and the hatch for "nobody knows". */
  const PROVEN = { kept: ["clean"], undone: ["used"], undoing: ["used"], undo_failed: ["used", "not known"] };
  for (const state of ["unknown", "open", "maybe_runs", "missed", "maybe_waits", "not_applied"]) PROVEN[state] = ["not known"];
  const seen = new Set();
  for (const fix of Object.values(details("fixes"))) {
    seen.add(fix.state);
    for (const width of [340, 1160]) {
      const has = (c) => fixStage(fix, width).some((shape) => shape.is === "path" && c.test(shape.c));
      const shown = [
        ["clean", has(/^(f[ei] ok|sure|knob ok|arrow ok)/)],
        ["used", has(/^f[ei] try/)],
        ["not known", has(/^void/)],
      ];
      const names = shown.filter(([, there]) => there).map(([name]) => name);
      assert.deepEqual(names, PROVEN[fix.state] ?? [], `${fix.state}, ${width} pixels`);
    }
  }
  assert.equal(seen.size, 16);
});
