import { createEffect, createSignal, untrack } from "solid-js";
import { type LaneOptions, windowOf } from "./lane";
import { now, shared } from "./state";
import { clockTime, day } from "./words";

// The time range of the lanes. All screens have the same one.

const DAY = 86_400;
/** How long the change of the range takes. */
const ZOOM_MS = 280;

const [range, setRange] = createSignal(0);
/** The range that is drawn. During a change it lies between two ranges. */
const [zoom, setZoom] = createSignal(0);
export { range };

const calm = matchMedia("(prefers-reduced-motion: reduce)");
let zooming = 0;

export function changeRange(to: number): void {
  const from = untrack(zoom);
  setRange(to);
  cancelAnimationFrame(zooming);
  if (calm.matches) {
    setZoom(to);
    return;
  }
  const start = performance.now();
  const step = (time: number) => {
    const part = Math.min(Math.max((time - start) / ZOOM_MS, 0), 1);
    setZoom(part === 1 ? to : from + (to - from) * (1 - (1 - part) ** 2.4));
    if (part < 1) zooming = requestAnimationFrame(step);
  };
  zooming = requestAnimationFrame(step);
}

/** What all lanes of this width have in common. */
export const laneView = (w: number): LaneOptions => ({
  w,
  now: now(),
  ...windowOf(zoom(), now()),
  daily: range() === 2,
  before: shared()?.whole ? "Not known before the first check" : "Older lines are still being read",
  silence: shared()?.silence ?? undefined,
});

/** The place of now in pixels. */
export function nowAt({ w, t0, t1, now }: LaneOptions): number {
  return Math.round(((now - t0) / (t1 - t0)) * w * 100) / 100;
}

export interface Line {
  readonly at: number;
  readonly label: string | undefined;
  readonly midnight: boolean;
}

/** The lines of the hours or days, and which of them have a label. A wide axis has a line for each 3 hours. */
export function axis(view: LaneOptions, wide = false): readonly Line[] {
  const { w, t0, t1 } = view;
  if (w === 0) return [];
  const span = t1 - t0;
  const hours = wide ? 3 : 6;
  const days = span < 1.6 * DAY ? hours / 24 : span < 14 * DAY ? 1 : span < 24 * DAY ? 3 : 7;
  const nowX = nowAt(view);
  const lines: Line[] = [];
  // Steps of the calendar, so that a day of 23 or 25 hours moves no line.
  const step = new Date(t0 * 1000);
  step.setHours(0, 0, 0, 0);
  for (let i = 0; step.getTime() / 1000 < t1; ) {
    const time = step.getTime() / 1000;
    if (time > t0) {
      const at = ((time - t0) / span) * w;
      const whole = step.getHours() === 0;
      const free = at > 16 && at < w - 18 && Math.abs(at - nowX) > 44 && (w >= 420 || i % 2 === 0);
      lines.push({
        at: Math.round(at * 100) / 100,
        label: free ? (whole ? day(time) : clockTime(time)) : undefined,
        midnight: whole && days < 1,
      });
      i += 1;
    }
    if (days < 1) step.setHours(step.getHours() + hours);
    else step.setDate(step.getDate() + days);
  }
  return lines;
}

/** Moves an element to a place on the axis. The policy of the page allows a style only from a script. */
export const moveTo = (at: () => number) => (element: HTMLElement) => {
  createEffect(at, (x) => {
    element.style.transform = `translateX(${x}px)`;
  });
};
