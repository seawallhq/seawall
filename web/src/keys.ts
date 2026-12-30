import { createSignal, flush } from "solid-js";
import { clear, narrowed, ofRow, partsOf, peeked, rows, select, selected, setPeek, unfold } from "./list";
import { RANGES } from "./lane";
import { changeMode } from "./mode";
import { closePanel, openPanel, panel } from "./panel";
import { FIXES, go, type Place, PLACES, place, placeBefore, problemHash, RECORD, SERVERS, serverHash } from "./places";
import { changeRange } from "./range";
import { focusRow, keepFocus, peekCovers } from "./servers";
import { session } from "./session";
import { shared } from "./state";

// The keys of the page. One table says what each key does, and the list of all keys shows the same table.

const opened = () => session().is === "open";
export const onList = () => opened() && place() === SERVERS && (shared()?.names.length ?? 0) > 0;
/** A trouble hides every state, so then there is nothing to filter by. */
export const canFilter = () => onList() && !shared()?.trouble;
/** The buttons of the range are on the screen. */
export const hasRange = () => document.querySelector(".seg") !== null;

// The layers: the command menu, the filter and the list of keys. One of them can be open.

export type LayerName = "menu" | "filter" | "keys";
const [asked, setAsked] = createSignal<{ readonly name: LayerName; readonly on: Place } | undefined>(undefined);

/** The open layer. It belongs to one place and one session. */
export function layer(): LayerName | undefined {
  const now = asked();
  if (!now || now.on !== place() || !opened() || (now.name === "filter" && !canFilter())) return undefined;
  return now.name;
}
/** A layer was closed by something else than the person. It then does not come back by itself. */
export const layerLeft = () => asked() !== undefined && layer() === undefined;
export const forgetLayer = () => void setAsked(undefined);

/** Closes the open layer. The browser gives the focus back to what had it before. */
export function closeLayer(): void {
  document.querySelector<HTMLDialogElement>("dialog[open]")?.close();
  forgetLayer();
  flush();
  keepFocus();
}

export function openLayer(name: LayerName): void {
  if (layer()) closeLayer();
  setAsked({ name, on: place() });
}

/** Closes peek. The focus goes to the row. */
export function closePeek(): void {
  setPeek(false);
  focusRow();
}

export function openPeek(): void {
  const key = selected();
  if (key === undefined) return;
  // The row can be only the first one so far. Then news could put another one there.
  select(key);
  setPeek(true);
  focusRow();
}

export function goToSearch(): void {
  // Nothing behind peek can take the focus while it covers the page.
  if (peekCovers()) {
    setPeek(false);
    flush();
  }
  document.querySelector<HTMLInputElement>(".search input")?.focus();
}

export const hashOf = (key: string) => {
  const { server, check } = ofRow(key);
  return check === undefined ? serverHash(server) : problemHash(server, check);
};

/** Without another row or problem, a step scrolls the screen by this many pixels. */
const SCROLL = 60;

/** Goes to the next or the previous row, problem of a server or line of the record. */
function step(by: 1 | -1): void {
  if (onList()) {
    const all = rows();
    const at = all.indexOf(selected()!);
    if (at < 0) return;
    select(all[Math.min(Math.max(at + by, 0), all.length - 1)]);
    focusRow();
    return;
  }
  const links = [...document.querySelectorAll<HTMLElement>(".problems a, .fix-row, .rec, .more-lines a")];
  const at = links.indexOf(document.activeElement as HTMLElement);
  const next = links[at < 0 ? Math.max(links.findIndex((link) => link.matches(".rec.on")), 0) : at + by];
  if (next) return next.focus();
  // The record scrolls its lines, or the steps beside them when it shows no line. On a phone, it scrolls as a whole.
  const areas = `.screen, .fixes, .record, .record ${links.length > 0 ? ".scroll" : ".props"}`;
  for (const area of document.querySelectorAll(areas)) area.scrollBy(0, by * SCROLL);
}

/** Unfolds or folds the server of the selected row. */
function turn(to: boolean): boolean {
  const key = onList() ? selected() : undefined;
  if (key === undefined) return false;
  const { server, check } = ofRow(key);
  if (partsOf(server).length === 0 || (to && check !== undefined)) return true;
  if (!to) select(server);
  unfold(server, to);
  focusRow();
  return true;
}

/** One step back: peek or the panel of a fix, then the search and the filter, then the screen. */
function back(): void {
  if (peeked() !== undefined) {
    closePeek();
  } else if (panel() !== undefined) {
    closePanel();
  } else if (place().fix !== undefined) {
    go(FIXES.hash);
  } else if (place() === SERVERS) {
    if (!narrowed()) return;
    clear();
    focusRow();
  } else {
    // The parent, or the list when the problem was opened there. So the way back never leads in a circle.
    const { of, before } = place();
    const parent = of?.check !== undefined && placeBefore() !== SERVERS ? serverHash(of.server) : SERVERS.hash;
    go(before === undefined ? parent : RECORD.hash);
  }
}

const range = (index: number) => () => {
  if (!hasRange()) return false;
  changeRange(index);
};

/** `false`: the key does nothing here, and the browser can use it. */
type Action = () => boolean | void;

interface KeyLine {
  readonly shows: readonly string[];
  readonly says: string;
  readonly does?: Readonly<Record<string, Action>>;
  /** The place, for the keys after G. */
  readonly goes?: string;
}

const MAC = /Mac|iPhone|iPad/.test(navigator.platform);
export const MENU_KEY = MAC ? "⌘K" : "Ctrl K";

export const KEYS: readonly { readonly name: string; readonly keys: readonly KeyLine[] }[] = [
  {
    name: "Move",
    keys: [
      {
        shows: ["J", "K"],
        says: "Next and previous row",
        does: { j: () => step(1), k: () => step(-1), ArrowDown: () => step(1), ArrowUp: () => step(-1) },
      },
      {
        shows: ["↵"],
        says: "Open",
        does: {
          Enter: () => {
            const key = onList() ? selected() : undefined;
            if (key === undefined) return false;
            go(hashOf(key));
          },
        },
      },
      { shows: ["Esc"], says: "Back to the same row", does: { Escape: back } },
      {
        shows: ["Space"],
        says: "Peek",
        does: {
          " ": () => {
            if (!onList()) return false;
            if (peeked() === undefined) openPeek();
            else closePeek();
          },
        },
      },
      { shows: ["→", "←"], says: "Unfold and fold a server", does: { ArrowRight: () => turn(true), ArrowLeft: () => turn(false) } },
    ],
  },
  {
    name: "Go",
    keys: [
      { shows: [MENU_KEY], says: "Search or do" },
      ...PLACES.map(({ title, hash }) => ({ shows: ["G", title[0]!], says: title, goes: hash })),
    ],
  },
  {
    name: "Servers",
    keys: [
      { shows: ["/"], says: "Search", does: { "/": () => (onList() ? goToSearch() : openLayer("menu")) } },
      { shows: ["F"], says: "Filter", does: { f: () => (canFilter() ? openLayer("filter") : false) } },
      {
        shows: ["1", "2", "3"],
        says: RANGES.map(({ long }) => long).join(", "),
        does: { 1: range(0), 2: range(1), 3: range(2) },
      },
    ],
  },
  {
    name: "One fix",
    keys: [
      { shows: ["A"], says: "Approve in the terminal", does: { a: () => openPanel("approve") } },
      { shows: ["U"], says: "Undo in the terminal", does: { u: () => openPanel("undo") } },
    ],
  },
  {
    name: "Page",
    keys: [
      { shows: ["T"], says: "Light or dark", does: { t: changeMode } },
      { shows: ["?"], says: "All keys", does: { "?": () => openLayer("keys") } },
    ],
  },
];

const LINES = KEYS.flatMap(({ keys }) => keys);
const ACTIONS = new Map(LINES.flatMap(({ does }) => Object.entries(does ?? {})));
const PLACE_KEYS = new Map(LINES.flatMap(({ shows, goes }) => (goes === undefined ? [] : [[shows[1]!.toLowerCase(), goes]])));
/** A key that is held down goes on only with these. */
const HELD = new Set(["j", "k", "ArrowDown", "ArrowUp"]);

/** How long the page waits for the second key after G. */
const SECOND_MS = 1500;
const [waiting, setWaiting] = createSignal(false);
/** G was pressed, and the next key names a place. */
export { waiting };
let timer = 0;

function wait(on: boolean): void {
  clearTimeout(timer);
  setWaiting(on);
  if (on) timer = setTimeout(() => setWaiting(false), SECOND_MS);
}

/** Tab goes from the selected row into peek, and Shift with Tab goes back from its first control. */
function tab(event: KeyboardEvent, target: Element): void {
  const first = document.querySelector<HTMLElement>(".peek :is(a, button)");
  if (!first || peekCovers()) return;
  if (!event.shiftKey && target.closest(".row.on")) first.focus();
  else if (event.shiftKey && target === first) focusRow();
  else return;
  event.preventDefault();
}

/** The one listener for all keys. A layer takes its own ones, except the key of the menu. */
export function onKey(event: KeyboardEvent): void {
  if (event.defaultPrevented || event.isComposing) return;
  const key = event.key.length === 1 ? event.key.toLowerCase() : event.key;
  const target = event.target instanceof Element ? event.target : document.body;
  if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && key === "k") {
    if (!opened()) return;
    event.preventDefault();
    if (event.repeat) return;
    if (layer() === "menu") closeLayer();
    else openLayer("menu");
    return;
  }
  if (event.metaKey || event.ctrlKey || event.altKey || key === "Shift") return;
  if (layer() || target.closest("input, textarea, select")) return;
  if (key === "Tab") return tab(event, target);
  // What the focused element does with the key itself comes first.
  if (key === " " && target.closest("button")) return;
  if (key === "Enter" && target.closest("a, button")) return;
  if (key.startsWith("Arrow") && target.closest("pre")) return;
  if (!opened()) {
    if (key === "t" && !event.repeat) changeMode();
    return;
  }
  if (key === "g") {
    if (!event.repeat) wait(true);
    return;
  }
  const second = waiting();
  if (second) wait(false);
  const goes = second ? PLACE_KEYS.get(key) : undefined;
  if (goes !== undefined) {
    event.preventDefault();
    go(goes);
    return;
  }
  const action = ACTIONS.get(key);
  if (!action) return;
  if (event.repeat && !HELD.has(key)) {
    // Space would scroll the list.
    if (key === " " && onList()) event.preventDefault();
    return;
  }
  if (action() !== false) event.preventDefault();
}
