// The lane of a server: from the pieces of time that the program sends to shapes in pixels.
//
// A pure function. It reads no clock and no page, so a lane is drawn again only when its own data, the
// range, the width or the minute changes. It decides nothing about a state: a piece says what the checks at
// its ends said, or that nobody knows.

/** A stage below this width has less in it. */
export const NARROW = 620;

export type Word = "problem" | "check_failed" | "not_checked" | "clean";

export interface Piece {
  /** `known`: the checks at both ends agree. `since`: nobody looked after the last check. `kept`: a fix was
   * kept and nobody looked since. `gap`: not known. */
  readonly kind: "known" | "since" | "kept" | "gap";
  readonly word?: Word;
  /** Unix seconds. `null` is now. */
  readonly from: number | null;
  readonly to: number | null;
  readonly checks?: readonly number[];
}

export interface Mark {
  readonly kind: "kept" | "back" | "part" | "undone";
  readonly at: number;
}

export interface LaneData {
  readonly pieces: readonly Piece[];
  readonly marks: readonly Mark[];
  /** The words of a lane without a piece. */
  readonly empty?: string;
}

export interface Window {
  /** The width in pixels, and the first and the last second of it. */
  readonly w: number;
  readonly t0: number;
  readonly t1: number;
  readonly now: number;
}

export interface LaneOptions extends Window {
  /** `row`: the lane of a server in the list. `sub`: a thinner one below it. `peek`: the one in peek. `big`: the
   * one on the screen of a server. The rules are the same for all. */
  readonly size?: keyof typeof SIZES;
  /** Shows one check of each day. */
  readonly daily?: boolean;
  /** The words for the time before the first check. */
  readonly before: string;
  /** The words for a lane without a change in the window. */
  readonly quiet?: string;
  /** The words beside the last failed check, where they fit before now. They come before `quiet`. */
  readonly failed?: string;
  /** The gateway does not answer, since this time or for as long as the program runs. */
  readonly silence?: { readonly since: number | null };
}

export type Shape =
  | { readonly is: "path"; readonly c: string; readonly d: string }
  | { readonly is: "rect"; readonly c: string; readonly x: number; readonly y: number; readonly w: number; readonly h: number }
  | { readonly is: "text"; readonly c: string; readonly x: number; readonly y: number; readonly text: string };

const CSS: Record<Word, string> = {
  problem: "problem",
  check_failed: "failed",
  not_checked: "unchecked",
  clean: "clean",
};
/** In pixels: the place of the high and of the low line, the height of a bar, the radius of the dot of a check
 * and of a switch, and the level part of a fix. */
const SIZES = {
  row: { yH: 9, yL: 22, bar: 10, spot: 3.4, knob: 3.5, flat: 8 },
  sub: { yH: 8, yL: 19, bar: 8, spot: 3.4, knob: 3.5, flat: 8 },
  peek: { yH: 26, yL: 60, bar: 18, spot: 3.4, knob: 3.5, flat: 14 },
  big: { yH: 62, yL: 108, bar: 22, spot: 5.5, knob: 7, flat: 26 },
} as const;
const DAY = 86_400;
/** The least width of a state, so that a short one can be seen. */
const LEAST = 5;
/** What a letter on a lane takes at most, on average. It says whether words fit. */
const LETTER = 6;

const round = (n: number) => Math.round(n * 100) / 100;
const clamp = (n: number, low: number, high: number) => Math.min(Math.max(n, low), high);
const dot = (x: number, y: number, r: number) =>
  `M${round(x - r)} ${y}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;

/** The last thing that the lane knows, in seconds, or `undefined` for a lane that knows nothing. */
function lastKnown({ pieces, marks }: LaneData): number | undefined {
  const times = marks.map((mark) => mark.at);
  for (const piece of pieces) if (piece.kind === "known" && piece.to !== null) times.push(piece.to);
  return times.length > 0 ? Math.max(...times) : undefined;
}

export function lane(data: LaneData, o: LaneOptions): Shape[] {
  const { yH, yL, bar, spot, knob, flat } = SIZES[o.size ?? "row"];
  const sub = o.size === "sub";
  const rise = yL - yH;
  const out: Shape[] = [];
  const x = (t: number) => ((t - o.t0) / (o.t1 - o.t0)) * o.w;
  const nowX = x(o.now);
  const path = (c: string, d: string) => void out.push({ is: "path", c, d });
  const rect = (c: string, a: number, b: number, y: number, h: number) =>
    void out.push({ is: "rect", c, x: round(a), y, w: round(b - a), h });
  const words = (c: string, at: number, y: number, text: string) =>
    void out.push({ is: "text", c, x: round(at), y, text });
  const box = (c: string, a: number, b: number) => rect(c, a, b, yH - 5, yL + bar / 2 - yH + 8);
  const middle = yH + rise / 2 + 4;

  if (data.pieces.length === 0) {
    if (data.empty !== undefined) {
      box("void", 0, nowX);
      words("lt halo", 10, middle, data.empty);
    }
    return out;
  }

  // Nobody looked after the gateway went silent, so the lane ends there.
  const last = lastKnown(data);
  const cut = o.silence ? Math.min(Math.max(o.silence.since ?? 0, last ?? 0), o.now) : o.now;
  if (cut <= 0) {
    // Neither the lane nor the program knows a time.
    box("void", 0, nowX);
    return out;
  }
  const end = x(cut);
  // A piece that begins at now is a check whose time has no place. It stays while Seawall answers.
  const stays = ({ kind, from }: Piece) => (from === null ? !o.silence : from < cut) || kind === "known";
  const pieces = data.pieces
    .filter((piece) => stays(piece) || data.pieces.length === 1)
    .map((piece) => ({ ...piece, from: piece.from ?? o.now, to: Math.min(piece.to ?? cut, cut) }));
  const isBar = (word?: Word) => word !== undefined && word !== "clean";

  // The places of the known pieces, from the last one back. A short state gets its least width and moves
  // the ones before it, so a change never hides behind the one after it.
  const places = new Map<number, { a: number; b: number }>();
  let limit = end;
  for (let i = pieces.length - 1; i >= 0; i--) {
    const piece = pieces[i]!;
    if (piece.kind === "kept") limit = Math.min(limit, end) - rise - LEAST;
    if (piece.kind !== "known") continue;
    const least = piece.word === "check_failed" && !sub ? bar : LEAST;
    const a = Math.min(x(piece.from), limit - least);
    const grown = isBar(piece.word) ? Math.max(x(piece.to), a + least) : x(piece.to);
    places.set(i, { a, b: clamp(grown, a, limit) });
    limit = a - 1;
  }

  const lines: [string, string][] = [];
  const top: [string, string][] = [];
  let dots = "";
  const ticks = { problem: "", unchecked: "" };
  let squares = "";
  let crosses = "";
  const cross = (cx: number, q: number) => {
    crosses += `M${round(cx - q)} ${round(yL - q)}l${2 * q} ${2 * q}m0 ${-2 * q}l${-2 * q} ${2 * q}`;
  };
  const bars = (c: string, a: number, b: number) => {
    if (b - a > 1) rect(c, a + 0.5, b - 0.5, yL - bar / 2 + 0.5, bar - 1);
  };
  const shown = (checks: readonly number[]) => (o.daily ? daily(checks) : checks);

  const starts = pieces[0]!;
  const first = places.get(0)?.a ?? x(starts.from);
  if (first > 2) {
    box(o.before.startsWith("Older") ? "void between" : "void", 0, first - 2);
    if (first > 200) words("lt halo", 10, middle, o.before);
  }

  /** The right end of what is drawn so far. */
  let at = first;
  pieces.forEach((piece, i) => {
    const next = i + 1 < pieces.length ? (places.get(i + 1)?.a ?? undefined) : undefined;
    const place = places.get(i);
    if (place && piece.word) {
      const { a, b } = place;
      const from = Math.max(a, -12);
      const checks = shown(piece.checks ?? []);
      at = b;
      if (b < 0) return;
      if (piece.word === "clean") {
        if (b > from) lines.push(["l-clean", `M${round(from)} ${yH}H${round(b)}`]);
        for (const t of checks) if (x(t) > -spot) dots += dot(clamp(x(t), a, b), yH, spot);
        return;
      }
      if (piece.word === "check_failed" && !sub) {
        bars("b-gap", from, b);
        const half = bar / 2;
        let before = -Infinity;
        for (const t of [piece.from, ...checks]) {
          const cx = clamp(t === piece.from ? a + half : x(t), a + half, Math.max(b - half - 1, a + half));
          if (cx < 0 || cx < before + bar + 3) continue;
          before = cx;
          squares += `M${round(cx - half + 0.5)} ${yL - half + 0.5}h${bar - 1}v${bar - 1}h${1 - bar}z`;
          cross(cx, bar * 0.23);
        }
        return;
      }
      bars(`b-${CSS[piece.word]}`, from, b);
      if (piece.word === "check_failed") {
        for (let cx = Math.max(from, 0) + bar * 0.8; cx < b - bar / 2; cx += bar * 1.6) cross(cx, bar / 5);
        return;
      }
      const kind = piece.word === "problem" ? "problem" : "unchecked";
      for (const t of checks) {
        const p = x(t);
        if (t > piece.from && p > a + 3 && p < b - 2 && p > 0) {
          ticks[kind] += `M${round(p)} ${yL - bar / 2}v${bar}`;
        }
      }
      return;
    }
    const to = clamp(next ?? x(piece.to), at, end);
    const from = Math.max(at, -12);
    if (piece.kind === "gap") {
      if (to - from > 1.5) rect("void between", from, to, yH - 2, yL + bar / 2 - yH + 2);
    } else if (piece.kind === "kept") {
      const up = at + rise;
      lines.push(["l-clean", `M${round(at)} ${yL}l${rise} ${-rise}`]);
      if (to > up) lines.push(["l-maybe", `M${round(up)} ${yH}H${round(to)}`]);
      top.push(["switch", dot(at, yL, knob)]);
      at = Math.max(to, up);
      return;
    } else if (piece.word === "clean") {
      if (to - from > 1) lines.push(["l-maybe", `M${round(from)} ${yH}H${round(to)}`]);
    } else if (piece.word) {
      // A bar at now, for a check whose time has no place.
      if (piece.from >= cut && to - from < LEAST) bars(`b-${CSS[piece.word]}`, end - LEAST - 1, end);
      else bars(`b-maybe m-${CSS[piece.word]}`, from, to);
    }
    at = Math.max(at, to);
  });

  const foot = yL - bar / 2;
  const high = yH - 3;
  const slope = foot - high;
  for (const mark of data.marks) {
    if (mark.kind === "kept") continue;
    const length = mark.kind === "undone" ? 2 * slope + flat : rise + flat;
    const p = mark.kind === "back" ? x(mark.at) : Math.min(x(mark.at), end - length - 8);
    if (p < -length || p > o.w) continue;
    if (mark.kind === "undone") {
      top.push(["l-try", `M${round(p)} ${foot}l${slope} ${-slope}h${flat}l${slope} ${slope}`]);
      top.push(["switch", dot(p + slope + flat, high, knob)]);
    } else if (mark.kind === "back") {
      const from = Math.min(p, end - rise);
      top.push(["l-try", `M${round(from)} ${yH}l${rise} ${rise}`]);
      top.push(["switch", dot(from, yH, knob)]);
    } else {
      const short = rise - bar / 2;
      top.push(["l-clean", `M${round(p)} ${foot}l${short} ${-short}h${flat}`]);
      top.push(["switch", dot(p, yL, knob)]);
    }
  }

  for (const [c, d] of lines) path(c, d);
  if (dots) path("dot", dots);
  if (ticks.problem) path("tick tick-problem", ticks.problem);
  if (ticks.unchecked) path("tick tick-unchecked", ticks.unchecked);
  if (squares) path("b-failed", squares);
  if (crosses) path("b-cross", crosses);
  for (const [c, d] of top) path(c, d);

  // A new problem is so short that only a sign above it is seen.
  const [newest = -1] = places.keys();
  const place = places.get(newest);
  const afterwards = pieces[newest + 1];
  if (place && pieces[newest]!.word === "problem" && afterwards?.kind !== "kept" && end - place.a < 16) {
    path("s-problem", `M${round(end - 7.5)} ${foot - 13.5}l5.5 9.9h-11z`);
  }

  if (o.silence) {
    if (nowX - end > 1.5) box("void", end, nowX);
    return out;
  }
  if (o.failed !== undefined && place && pieces[newest]!.word === "check_failed") {
    const from = Math.max(place.a + 8, 10);
    const free = data.marks.every((mark) => x(mark.at) + 2 * slope + flat < from);
    if (free && from + o.failed.length * LETTER < nowX) {
      words("lt", from, yH + 3.5, o.failed);
      return out;
    }
  }
  if (o.quiet !== undefined && data.marks.every((mark) => mark.at < o.t0)) {
    const only = pieces.filter((piece) => x(piece.to) > 0 || piece.to >= o.now);
    const still = only.every((piece) => piece.word === only[0]!.word && piece.kind !== "gap" && piece.kind !== "kept");
    if (still && x(only[0]!.from) <= 0) words("lt", 10, isBar(only[0]!.word) ? yH + 3.5 : yL + 4, o.quiet);
  }
  return out;
}

/** One check of each day, counted back from the newest one. */
function daily(checks: readonly number[]): number[] {
  const out: number[] = [];
  let next = Infinity;
  for (let i = checks.length - 1; i >= 0; i--) {
    const time = checks[i]!;
    if (time > next) continue;
    out.unshift(time);
    // Checks of one hour of the day come a little earlier or later.
    next = time - DAY + 1800;
  }
  return out;
}

/** The ranges of the page. Now stands at 6/7 of the width, and a fix that waits or runs needs the rest. */
export const RANGES = [
  { label: "24 h", long: "24 hours", span: DAY },
  { label: "7 d", long: "7 days", span: 7 * DAY },
  { label: "30 d", long: "30 days", span: 30 * DAY },
] as const;

/** The window of a range at `now`. Between two ranges, as during a zoom, the span lies between theirs. */
export function windowOf(range: number, now: number): { t0: number; t1: number } {
  const low = Math.floor(clamp(range, 0, RANGES.length - 1));
  const from = RANGES[low]!.span;
  const to = RANGES[Math.min(low + 1, RANGES.length - 1)]!.span;
  const span = from * (to / from) ** (range - low);
  return { t0: now - span, t1: now + span / 6 };
}
