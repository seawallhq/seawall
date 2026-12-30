import { For } from "@solidjs/web";

const PATHS = {
  servers: "M2.5 3h11v4h-11zM2.5 9h11v4h-11zM5 5h.01M5 11h.01",
  fixes: "M1.5 12H5l6-7.5h3.5M12 2l2.5 2.5L12 7",
  record: "M4 1.5v13M4 4h9M4 8h9M4 12h6",
  add: "M8 3v10M3 8h10",
  sun: "M8 5.2a2.8 2.8 0 1 1 0 5.6 2.8 2.8 0 0 1 0-5.6zM8 1v1.6M8 13.4V15M1 8h1.6M13.4 8H15M3 3l1.1 1.1M11.9 11.9 13 13M13 3l-1.1 1.1M4.1 11.9 3 13",
  moon: "M13.5 9.6A6 6 0 0 1 6.4 2.5a6 6 0 1 0 7.1 7.1z",
  go: "M3 8h10M8.5 3.5 13 8l-4.5 4.5",
  unfold: "m6 4 4 4-4 4",
  back: "M13 8H3M7.5 3.5 3 8l4.5 4.5",
  search: "M7 2.5a4.5 4.5 0 1 1 0 9 4.5 4.5 0 0 1 0-9zM10.4 10.4l3.6 3.6",
  filter: "M2 4h12M4.5 8h7M7 12h2",
  close: "m4 4 8 8m0-8-8 8",
  tick: "m3.5 8.3 3 3 6-6.6",
  copy: "M5.5 5.5h8v8h-8zM3 10.5h-.5v-8h8V3",
  again: "M13.5 8a5.5 5.5 0 1 1-1.7-4M13.5 1.5v3h-3",
  keys: "M1.5 4h13v8h-13zM4 6.7h.01M6.7 6.7h.01M9.3 6.7h.01M12 6.7h.01M5 9.5h6",
};

export type IconName = keyof typeof PATHS;

/** A picture beside a word or a label, so a screen reader skips it. */
export function Icon(props: { name: IconName }) {
  return (
    <svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
      <path d={PATHS[props.name]} />
    </svg>
  );
}

/** The pictures of keys. The list of all keys says them in words, so a screen reader skips them here. */
export function Keys(props: { of: readonly string[] }) {
  return (
    <span class="keys" aria-hidden="true">
      <For each={props.of}>{(key) => <kbd>{key}</kbd>}</For>
    </span>
  );
}

/** The way of a fix as a small picture: the low line is before the fix, and the high one is with it. */
const GLYPHS = {
  waiting: { d: "M.5 13H4", dashed: "m7.5 11 6.5-6.5h8M9 13h13", dot: "M3.1 13a2.4 2.4 0 1 0 4.8 0a2.4 2.4 0 1 0-4.8 0" },
  running: { d: "M.5 12.5H5l8-8", dashed: "m13.5 4.5 8 8", dot: "M10.5 4.5a3 3 0 1 0 6 0a3 3 0 1 0-6 0" },
  kept: { d: "M.5 12.5H5", clean: "m5 12.5 8-8h8.5" },
  undone: { d: "M.5 12.5H3l7.5-8h1l7.5 8h2.5" },
  declined: { d: "M.5 12.5h21m-13.5-9.5 6 6m0-6L8 9" },
  unknown: { d: "M.5 12.5H3l6.5-8m-1.5-2.5 5 5m0-5-5 5", dashed: "M13 4.5h9M13 12.5h9" },
} as const;

export type GlyphName = keyof typeof GLYPHS;

/** The word always stands beside it, so a screen reader skips it. */
export function Glyph(props: { name: GlyphName }) {
  const of = (): { d: string; dashed?: string; clean?: string; dot?: string } => GLYPHS[props.name];
  return (
    <svg class="glyph" width="22" height="16" viewBox="0 0 22 16" aria-hidden="true">
      <path d={of().d} />
      <path class="dashed" d={of().dashed ?? ""} />
      <path class="g-clean" d={of().clean ?? ""} />
      <path class="g-dot" d={of().dot ?? ""} />
    </svg>
  );
}

const SIGNS = {
  problem: ["s-problem", "M8 1.9 14.9 14H1.1z", "M8 6v4M8 11.6v1.2"],
  check_failed: ["s-failed", "M1.9 1.9h12.2v12.2H1.9z", "m5.2 5.2 5.6 5.6m0-5.6-5.6 5.6"],
  not_checked: ["s-unchecked", "M8 1.2 14.8 8 8 14.8 1.2 8z", ""],
  clean: ["s-clean", "M1.3 8a6.7 6.7 0 1 0 13.4 0a6.7 6.7 0 1 0-13.4 0", "m5 8.2 2.1 2.1L11 6"],
  hidden: ["s-hidden", "M3 8h10", ""],
} as const;

export type SignName = keyof typeof SIGNS;

/** The shape of a state. The word always stands beside it, so a screen reader skips it. */
export function Sign(props: { name: SignName }) {
  return (
    <svg class="sign" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
      <path class={SIGNS[props.name][0]} d={SIGNS[props.name][1]} />
      <path class="on" d={SIGNS[props.name][2]} />
    </svg>
  );
}
