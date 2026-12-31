import { For, Show } from "@solidjs/web";
import { createEffect, createMemo, createSignal } from "solid-js";
import { Lane } from "./drawing";
import { lane, type LaneData, NARROW, type Shape } from "./lane";
import { axis, laneView, nowAt } from "./range";
import { clockTime } from "./words";

// The stage on the screens of one server and of one check: the axis, one big lane, and thin lanes below it.

/** Words on the big lane, at the place where something began. */
export interface Began {
  readonly text: string;
  readonly at: number;
  /** Beside the high line, and not below the low one. */
  readonly high: boolean;
}

export interface ThinLane {
  readonly title: string;
  readonly data: LaneData;
  readonly since: number | null;
}

/** With the place for the axis. */
const BIG = 160;
const THIN = 26;
const MOST_LETTERS = 67;

const text = (c: string, x: number, y: number, text: string): Shape => ({ is: "text", c, x: Math.round(x * 100) / 100, y, text });
const short = (title: string) => {
  const letters = [...title];
  return letters.length > MOST_LETTERS ? `${letters.slice(0, MOST_LETTERS).join("")}…` : title;
};

/** The width of an element of the calling component, in pixels. It is 0 before the element is there. */
export function widthOf(element: () => HTMLElement): () => number {
  const [width, setWidth] = createSignal(0);
  createEffect(
    () => {},
    () => {
      const measure = () => setWidth(element().clientWidth);
      const sizes = new ResizeObserver(measure);
      sizes.observe(element());
      measure();
      return () => sizes.disconnect();
    },
  );
  return width;
}

export function Stage(props: { big: LaneData; began?: Began; thin: readonly ThinLane[] }) {
  let stage!: HTMLElement;
  const width = widthOf(() => stage);
  const view = createMemo(() => laneView(width()));
  const narrow = () => width() < NARROW;
  const lines = createMemo(() => axis(view(), width() >= NARROW));
  /** The lines of the axis and of now in one lane. */
  const grid = (from: number, to: number): Shape[] =>
    lines().map(({ at, midnight }) => ({ is: "path", c: midnight ? "grid midnight" : "grid", d: `M${at} ${from}V${to}` }));
  const nowLine = (from: number, to: number): Shape => ({ is: "path", c: "now", d: `M${nowAt(view())} ${from}V${to}` });

  const big = createMemo((): Shape[] => {
    const now = view();
    if (now.w === 0) return [];
    const x = nowAt(now);
    const shapes = [...grid(28, BIG), ...lane(props.big, { ...now, size: "big" })];
    for (const { at, label } of lines()) if (label !== undefined) shapes.push(text("axis-text", at, 19, label));
    const { began } = props;
    if (began) {
      const at = Math.max(((began.at - now.t0) / (now.t1 - now.t0)) * now.w, 0);
      const from = at + (at > 0 ? 2 : 20);
      const wide = began.text.length * 7;
      const over = from + wide > x - 6;
      // On a phone, words that begin before their state would stand on the words of the time before it.
      const y = began.high && !(over && at > 0 && narrow()) ? 88 : 138;
      // Words that are too long for the place before now begin at the edge.
      const start = over ? 4 : from;
      shapes.push(over && wide <= x - 12 ? text("began at-end", x - 8, y, began.text) : text("began", start, y, began.text));
    }
    return [
      ...shapes,
      nowLine(26, BIG),
      { is: "rect", c: "now-box", x: x - 22, y: 5, w: 44, h: 20 },
      text("now-text", x, 19, clockTime(now.now)),
    ];
  });

  const thin = (own: () => ThinLane) =>
    createMemo((): Shape[] => {
      const now = view();
      if (now.w === 0) return [];
      const { data, since, title } = own();
      const shapes = [...grid(0, THIN), ...lane(data, { ...now, size: "sub" }), nowLine(0, THIN)];
      if (narrow()) return shapes;
      const at = Math.max((((since ?? now.t0) - now.t0) / (now.t1 - now.t0)) * now.w, 0);
      // Before the state when there is room for it, and otherwise above the low line.
      shapes.push(at > 420 ? text("lane-text halo at-end", at - 18, 22, short(title)) : text("lane-text halo", at + 8, 11, short(title)));
      return shapes;
    });

  return (
    <section class="stage" aria-hidden="true" ref={stage}>
      <Lane width={width()} height={BIG} shapes={big} />
      <Show when={props.thin.length > 0}>
        <div class="thin">
          <For each={props.thin} keyed={false}>
            {(own) => {
              const shapes = thin(own);
              return (
                <>
                  <Show when={narrow()}>
                    <p class="thin-name">{own().title}</p>
                  </Show>
                  <Lane width={width()} height={THIN} shapes={shapes} />
                </>
              );
            }}
          </For>
        </div>
      </Show>
    </section>
  );
}
