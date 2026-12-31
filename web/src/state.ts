import { createSignal } from "solid-js";
import type { Mark, Piece, Word } from "./lane";
import { news, type Person, silent } from "./session";

// The list of servers as the program sends it. The page computes no state: it keeps what the last answer
// said, and forgets every state when the program says that none can be shown.

export interface Part {
  readonly check: string;
  /** With `plain`, it says what is wrong, and `{item}` in it stands for the only item. Without, it is the
   * title of the check, which says the good state. */
  readonly title: string;
  readonly plain: boolean;
  readonly word: "problem" | "check_failed";
  readonly reason: string | null;
  readonly items: readonly string[];
  readonly more_items: number;
  readonly since: number | null;
  readonly fix: "kept" | "undone" | null;
  readonly lane: readonly Piece[];
  readonly marks: readonly Mark[];
}

export interface Known {
  readonly name: string;
  readonly word: Word;
  /** A fix that was kept left after the last check, which was clean. */
  readonly left: "undone" | "leaving" | null;
  readonly never?: undefined;
  readonly not_read_yet?: undefined;
  readonly old: boolean;
  readonly clean_but_old: boolean;
  /** Unix seconds, as every time here. */
  readonly checked: number | null;
  readonly clean_until: number | null;
  /** For a failed check, when its reason began. */
  readonly since: number | null;
  /** The server sent nothing back since then, up to the last line about it. */
  readonly no_answer_since: number | null;
  /** The newest check of the server, also one of a single check. */
  readonly looked: number | null;
  readonly fix: "kept" | "undone" | null;
  readonly whole: { readonly state: string; readonly reason: string | null } | null;
  readonly count: Readonly<Record<Word | "all", number>>;
  /** What the scans of its clean checks left out: "without /srv/data". */
  readonly without?: string;
  readonly parts: readonly Part[];
  readonly lane: readonly Piece[];
  readonly marks: readonly Mark[];
}

export type Row =
  | Known
  | { readonly name: string; readonly word: "not_checked"; readonly never: true; readonly not_read_yet?: undefined }
  | { readonly name: string; readonly word?: undefined; readonly not_read_yet: true; readonly never?: undefined };

export type Trouble =
  | { readonly kind: "reading"; readonly percent: number }
  | { readonly kind: "broken"; readonly file: string | null; readonly line: number; readonly reason: string }
  | { readonly kind: "lost"; readonly line: number }
  | { readonly kind: "unreadable" | "scope"; readonly reason: string }
  | { readonly kind: "stopped" };

/** What a fix is. The program decides it, and `fixwords.ts` has the words. */
export type FixState =
  | "waiting"
  | "expired"
  | "forgotten"
  | "maybe_waits"
  | "running"
  | "undoing"
  | "missed"
  | "maybe_runs"
  | "open"
  | "unknown"
  | "undo_failed"
  | "kept"
  | "undone"
  | "not_applied"
  | "declined"
  | "not_made";
/** The groups of the fixes, in the order of the list. */
export const FIX_GROUPS = ["no_end", "runs", "waits", "not_known", "kept", "undone", "declined", "no_fix"] as const;
export type FixGroup = (typeof FIX_GROUPS)[number];

export interface FixRow {
  /** The plan id. */
  readonly id: string;
  readonly server: string;
  /** The scope file has the server. Without it, the server has no screen and the gateway takes no command for it. */
  readonly in_scope: boolean;
  readonly check: string;
  /** The title of the check says the good state, and `problem` says what is wrong without the fix. */
  readonly title: string | null;
  readonly problem: string | null;
  readonly state: FixState;
  readonly group: FixGroup;
  readonly time: number | null;
  readonly expires: number | null;
  /** The seconds after which the server undoes the fix by itself, or `null` without a timer. */
  readonly guard_delay: number | null;
}

interface Shared {
  readonly names: readonly string[];
  readonly trouble?: Trouble;
  readonly whole?: boolean;
  readonly percent?: number;
  readonly taken_back?: number | null;
  readonly run?: { readonly begun: number; readonly total: number; readonly checking: readonly string[] } | null;
  readonly silence?: { readonly since: number | null } | null;
  readonly fixes?: { readonly rows: readonly FixRow[]; readonly older: number };
}

export interface Answer extends Person, Shared {
  readonly version: string;
  readonly all: boolean;
  readonly now?: number;
  readonly servers: readonly Row[];
}

/** The pause before the next question when no answer came or too many wait. */
const PAUSE_MS = 5000;

const [shared, setShared] = createSignal<Shared | undefined>(undefined);
/** What is the same for all servers, or `undefined` before the first answer and while the program is silent. */
export { shared };

type Cell = { readonly row: () => Row; readonly set: (row: Row) => void };

function cell(first: Row): Cell {
  const [row, setRow] = createSignal<Row>(first);
  return { row, set: (next) => void setRow(() => next) };
}

const [version, setVersion] = createSignal("");
/** The version of the list. It moves with each change of a server. */
export { version };

/** One signal for each server, so that a change of one draws no other row again. */
const [cells, setCells] = createSignal<ReadonlyMap<string, Cell>>(new Map());

/** The row of a server, or `undefined` when there is no state to show. */
export const row = (name: string): Row | undefined => cells().get(name)?.row();

// The clock of the program, which can differ from the one of this machine's browser.
let offset = 0;
const clock = () => offset + performance.now() / 1000;
const [now, setNow] = createSignal(Date.now() / 1000);
/** The time of the program in Unix seconds. It moves once a minute: one pixel of a lane is longer. */
export { now };

export function tick(): void {
  if (Math.floor(clock() / 60) !== Math.floor(now() / 60)) setNow(clock());
}

let expiry = 0;
/** Moves the clock of the page at the moment when the next waiting fix expires. */
function wakeAtExpiry(rows: readonly FixRow[], after = clock()): void {
  clearTimeout(expiry);
  const ends = rows.map(({ state, expires }) => (mayWait(state) ? (expires ?? 0) : 0)).filter((at) => at > after);
  if (ends.length === 0) return;
  const next = Math.min(...ends);
  expiry = setTimeout(() => {
    setNow(Math.max(clock(), next));
    wakeAtExpiry(rows, next);
  }, (next - clock()) * 1000);
}

const mayWait = (state: FixState) => state === "waiting" || state === "maybe_waits";

/** The fix as it is now. A plan ends by the clock alone, and the next answer can be a minute away. */
export function fixNow<T extends FixRow>(fix: T): T {
  if (!mayWait(fix.state) || fix.expires === null || fix.expires > now()) return fix;
  return { ...fix, state: "expired", group: "no_fix", time: fix.expires };
}

/** The fixes of the list, the newest first. */
export const fixes = (): readonly FixRow[] => (shared()?.fixes?.rows ?? []).map(fixNow);

function forget(): void {
  clearTimeout(expiry);
  setCells(new Map());
  setShared(undefined);
}

/** Takes an answer of the program. */
export function take(answer: Answer): void {
  if (answer.now !== undefined) {
    const drift = Math.abs(answer.now - clock());
    if (drift > 2) offset = answer.now - performance.now() / 1000;
    if (Math.abs(clock() - now()) >= 60 || cells().size === 0) setNow(clock());
  }
  const { names, trouble, whole, percent, taken_back, run, silence, fixes } = answer;
  const old = cells();
  const changed = new Map(answer.servers.map((server) => [server.name, server]));
  const next = new Map<string, Cell>();
  // A trouble hides every state, and a server that the list no longer names is gone.
  for (const name of trouble ? [] : names) {
    const row = changed.get(name);
    const own = old.get(name);
    if (row && own) own.set(row);
    const kept = own ?? (row && cell(row));
    if (kept && (row || !answer.all)) next.set(name, kept);
  }
  setShared({ names, trouble, whole, percent, taken_back, run, silence, fixes });
  setVersion(answer.version);
  if (next.size !== old.size || [...next.keys()].some((name) => !old.has(name))) setCells(next);
  wakeAtExpiry(fixes?.rows ?? []);
}

let turn = 0;

/** Shows the first answer of a session, and then waits for news until the session is over. */
export async function follow(first: Person): Promise<void> {
  const own = ++turn;
  let answer = first as Answer;
  take(answer);
  let { version } = answer;
  let failures = 0;
  for (;;) {
    const next = await news<Answer>(version);
    if (own !== turn) return;
    if (next === "over") {
      forget();
      return;
    }
    if (next === "silent") {
      failures += 1;
      // One cut answer says nothing. After two, nobody knows whether the states still hold.
      if (failures > 1) {
        forget();
        silent();
        version = "none";
      }
    }
    if (typeof next === "string") {
      await new Promise((resolve) => setTimeout(resolve, failures === 1 ? PAUSE_MS / 5 : PAUSE_MS));
      if (own !== turn) return;
      continue;
    }
    failures = 0;
    answer = next;
    version = answer.version;
    take(answer);
  }
}

/** The groups of the list, the worst first. A server that is not read yet is in none of them. */
export const GROUPS = ["problem", "check_failed", "not_checked", "clean"] as const;

export type Group = Word | "hidden" | "waiting";

/** The names of each group, in the order of the scope file. An empty group is left out. */
export function groups(): readonly { readonly group: Group; readonly names: readonly string[] }[] {
  const all = shared();
  if (!all) return [];
  if (all.trouble) return all.names.length > 0 ? [{ group: "hidden", names: all.names }] : [];
  const known = new Map<Group, string[]>([...GROUPS, "waiting" as const].map((group) => [group, []]));
  for (const name of all.names) {
    const server = row(name);
    if (server) known.get(server.word ?? "waiting")!.push(name);
  }
  return [...known].map(([group, names]) => ({ group, names })).filter(({ names }) => names.length > 0);
}
