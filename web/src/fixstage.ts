// The stage of one fix: from its state to shapes in pixels.
//
// A pure function, as `lane.ts`. The low way is the server without the fix, and the high way is the server with
// it. The clean color stands on the high way only for a fix that the record calls kept. Ink means "not proven",
// and a hatch means that nobody knows. The record has no line for a step, so no step is drawn, and no clock.

import type { FixDetail } from "./detail";
import { NARROW, type Shape } from "./lane";
import type { FixState } from "./state";

export const FIX_STAGE_HEIGHT = 280;

/** A delay as a clock shows it: "5:00". */
export const delayText = (seconds: number) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;

/** What the drawing needs of a fix. */
export type StageOf = Pick<FixDetail, "state" | "guard_delay" | "approved" | "started" | "undo_started" | "ended">;

/** The drawings. The states where nothing ran look the same, and so do those whose end nobody knows. */
type Drawing = "waiting" | "maybe" | "running" | "undoing" | "kept" | "undone" | "declined" | "not_applied" | "unknown" | "undo_failed";
const DRAWINGS: Record<FixState, Drawing> = {
  waiting: "waiting",
  maybe_waits: "maybe",
  running: "running",
  undoing: "undoing",
  kept: "kept",
  undone: "undone",
  declined: "declined",
  expired: "declined",
  forgotten: "declined",
  not_made: "declined",
  not_applied: "not_applied",
  unknown: "unknown",
  maybe_runs: "unknown",
  open: "unknown",
  missed: "unknown",
  undo_failed: "undo_failed",
};

const circle = (x: number, y: number, r: number) => `M${x - r} ${y}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
const cross = (x: number, y: number, r: number) => `m${x - r} ${y - r} ${2 * r} ${2 * r}m0 ${-2 * r}-${2 * r} ${2 * r}`;

export function fixStage(of: StageOf, width: number): readonly Shape[] {
  const small = width < NARROW;
  const drawing = DRAWINGS[of.state];
  // The two levels, the place of the signature, and the one where the switch turns the way back.
  const rise = small ? 56 : 88;
  const high = small ? 164 : 134;
  const low = high + rise;
  const signed = small ? 30 : 196;
  const turn = width - (small ? 96 : 242);
  const top = signed + rise;
  const end = width + 20;
  const wide = small ? 10 : 12;
  const delay = of.guard_delay;

  const zones: Shape[] = [];
  const ways: Shape[] = [];
  const fills: Shape[] = [];
  const over: Shape[] = [];
  const path = (to: Shape[], c: string, d: string) => void to.push({ is: "path", c, d });
  const text = (c: string, x: number, y: number, text: string) => void over.push({ is: "text", c, x, y, text });
  /** An empty way, and one that is filled. */
  const empty = (c: "ok" | "no", d: string) => {
    path(ways, `ge ${c} w${wide}`, d);
    path(ways, `gi ${c} w${wide - 3}`, d);
    path(ways, `gb ${c} w${small ? 4 : 5}`, d);
  };
  const full = (c: "ok" | "no" | "try", d: string) => {
    path(fills, `fe ${c} w${wide}`, d);
    path(fills, `fi ${c} w${wide - 2}`, d);
  };
  const up = (to: number) => `M${signed} ${low}L${top} ${high}H${to}`;
  const flat = (from: number, to: number) => `M${from} ${low}H${to}`;
  const down = (from: number) => `M${from} ${high}l${rise} ${rise}`;
  /** Its left edge follows the way up, or it stands upright. */
  const hatch = (from: number, to: number, slope = rise - 12) =>
    path(zones, "void between", `M${from + slope} ${high + 6}H${to}V${low - 6}H${from}z`);
  /** The old state is the ground below the low way. */
  const under = low + wide / 2 + 4;
  const deep = FIX_STAGE_HEIGHT - under;
  const ground = (from: number, to: number, cut: "left" | "right" | "") => {
    if (small) return;
    const [left, right] = [cut === "left" ? deep : 0, cut === "right" ? deep : 0];
    path(zones, "ground", `M${from} ${under}H${to}l${-right} ${deep}H${from + left}z`);
  };
  /** The place of a line on the high way, by the seconds after the start. */
  const placeOf = (line: { readonly time: number | null } | undefined) => {
    const [from, to] = [of.started?.time, line?.time];
    if (!delay || from === undefined || from === null || to === undefined || to === null) return top + 40;
    return Math.round(top + Math.min(Math.max((to - from) / delay, 0), 1) * (turn - top));
  };

  // Seawall undoes an unproven fix at once. Any other undo turns where the timer turns, also one that Seawall
  // found later: nobody knows what ended that fix, and when.
  const at = drawing === "undone" && of.ended?.by === "seawall" && of.undo_started ? placeOf(of.undo_started) : turn;
  const timer = delay !== null && !["declined", "not_applied", "maybe"].includes(drawing);

  if (drawing === "declined") {
    full("no", flat(-20, end));
    path(over, "not-taken", `M${signed + 14} ${low - 14}L${top} ${high}H${end}`);
    ground(-20, end, "");
  } else {
    full("no", flat(-20, signed));
    ground(-20, signed - 6, "right");
  }
  switch (drawing) {
    case "waiting":
    case "running":
    case "unknown":
      empty("ok", up(end));
      empty("no", flat(signed, end));
      if (timer) empty("no", down(turn));
      if (drawing === "running" && timer) path(over, "route", up(turn));
      if (drawing === "running" && timer) path(over, "route dashed", `${down(turn)}H${end}`);
      if (drawing === "unknown") hatch(signed + 14, end);
      break;
    case "maybe":
      empty("ok", up(end));
      empty("no", flat(signed, end));
      hatch(signed + 14, end);
      break;
    case "kept":
      empty("no", flat(signed, end));
      if (timer) empty("no", down(turn));
      full("ok", up(end));
      path(zones, "sure", `M${signed} ${low}L${top} ${high}H${end}V${low}z`);
      break;
    case "undoing":
    case "undo_failed":
      empty("ok", up(end));
      empty("no", flat(signed, end));
      empty("no", down(turn));
      full("try", up(turn));
      if (drawing === "undo_failed") hatch(turn + 14, end, 0);
      break;
    case "undone":
      empty("ok", up(at));
      empty("no", flat(signed, end));
      full("no", flat(at + rise, end));
      full("try", `${up(at)}l${rise} ${rise}`);
      ground(at + rise - 2, end, "left");
      break;
    case "not_applied":
      empty("no", flat(signed, turn));
      full("no", flat(turn, end));
      path(over, "not-taken", `M${signed + 14} ${low - 14}L${top} ${high}H${end}`);
      hatch(signed + 14, turn);
      ground(turn, end, "left");
      break;
  }

  // One tick for ten seconds and a long one for a minute, or only the minutes of a long delay.
  if (timer && delay && at === turn) {
    let ticks = "";
    for (let second = delay > 900 ? 60 : 10; second <= delay; second += delay > 900 ? 60 : 10) {
      const x = Math.round(top + (second / delay) * (turn - top));
      ticks += `M${x} ${high - 14}v${second % 60 ? -5 : -10}`;
      if (!small && second % 60 === 0 && second < delay && delay <= 600) text("t-time mid", x, high - 32, delayText(second));
    }
    path(over, "ticks", ticks);
  }
  if (timer) {
    const r = small ? 10 : 18;
    const tone = drawing === "kept" ? " ok" : drawing === "waiting" || drawing === "unknown" ? " idle" : "";
    const [x, y, arm] = [at, high, r - 5];
    path(over, `turn-point${tone}`, circle(x, y, r));
    // The proof turns it flat, and without one it points down.
    const slant = Math.round(arm * 0.7);
    const flatArrow = `M${x - arm} ${y}h${2 * arm}m-5-5 5 5-5 5`;
    const downArrow = `M${x - slant} ${y - slant}l${2 * slant} ${2 * slant}m0-7v7h-7`;
    path(over, `arrow${tone}`, drawing === "kept" ? flatArrow : downArrow);
    if (at === turn) text("t-time now mid", x, high - 32, delayText(delay));
  }
  const began = ["kept", "undone", "undoing", "undo_failed"].includes(drawing);
  if (began) {
    path(over, "signed", circle(signed, low, small ? 5 : 7.5));
    if (!small && of.approved) text("t-small", signed + 16, low + 26, "signed");
  }

  // Where the two ways lead. Each word says only what the record says.
  const right = width - 20;
  if (!["declined", "undone", "not_applied"].includes(drawing)) text("t-end at-end", right, high - (small ? 30 : 34), "Kept");
  if (drawing !== "kept") {
    const [word, more] =
      drawing === "declined"
        ? ["No change", "nothing was done"]
        : drawing === "not_applied"
          ? ["Not applied", ""]
          : ["Undone", drawing === "undone" ? "as it was before" : ""];
    const on = !small && ["declined", "undone", "not_applied"].includes(drawing) ? " on-ground" : "";
    text(`t-end at-end${on}`, right, low + 27, word);
    if (!small && more) text(`t-small at-end${on}`, right, low + 43, more);
  }
  text(`t-end${small ? "" : " on-ground"}`, small ? 16 : 24, low + 27, "Before");

  // The head: a point, a tick for the proof, or a square where nobody knows more.
  const r = small ? 7.5 : 10;
  const [x, y] =
    drawing === "kept"
      ? [placeOf(of.ended), high]
      : drawing === "undone"
        ? [at + rise + (small ? 14 : 34), low]
        : drawing === "undoing" || drawing === "undo_failed"
          ? [turn, high]
          : drawing === "not_applied"
            ? [turn, low]
            : [signed, low];
  if (["unknown", "maybe", "undo_failed"].includes(drawing)) {
    path(over, "knob", `M${x - r} ${y - r}h${2 * r}v${2 * r}h${-2 * r}z`);
    path(over, "knob-line", cross(x, y, 4));
  } else {
    path(over, drawing === "kept" ? "knob ok" : "knob", circle(x, y, r));
    if (drawing === "kept") path(over, "knob-line ok", `m${x - 4.4} ${y + 0.4} 3.1 3.2 5.6-6.6`);
    if (drawing === "declined" || drawing === "not_applied") path(over, "knob-line", cross(x, y, 3.4));
    if (drawing === "waiting") path(over, "ring", circle(x, y, small ? 12 : 16));
  }
  return [...zones, ...ways, ...fills, ...over];
}
