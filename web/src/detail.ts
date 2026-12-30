import { createSignal } from "solid-js";
import type { Mark, Piece, Word } from "./lane";
import { ofRow, peeked } from "./list";
import { type Asked, place } from "./places";
import { get, session } from "./session";
import { fixNow, type FixRow, shared, type Trouble } from "./state";

// The detail of the server that the address names, and of the check on it. The page computes no state here
// either. It drops what the program said as soon as nobody can say whether it still holds.

/** Where a fact comes from: a line of the record, or a file, or nothing. */
export interface Source {
  readonly line?: number | null;
  /** The last line of a count. */
  readonly last_line?: number;
  /** The line is the end of a complete run. */
  readonly run_end?: true;
  readonly from?: "scope" | "library" | "both" | "none";
}

/** A line with its time. Without a time, the line does not say when it was written. */
export interface Point extends Source {
  readonly time: number | null;
}

export interface Fix extends Point {
  readonly kind: "kept" | "undone";
}

export interface Left extends Point {
  readonly undone: boolean;
}

/** One line of a check. */
export interface Entry extends Point {
  readonly check: string;
  readonly title: string;
  readonly plain: boolean;
  readonly word: Word;
  readonly reason: string | null;
  readonly items: readonly string[];
  readonly more_items: number;
  readonly old: boolean;
  readonly requirement?: { readonly check: string; readonly title: string | null } | null;
  readonly left?: Left | null;
}

export interface Lane {
  readonly lane: readonly Piece[];
  readonly marks: readonly Mark[];
}

export interface Problem extends Entry, Lane {
  readonly since: Point | null;
  readonly fix: Fix | null;
}

/** What a check on a server is. Only `clean` says that the problem is not there. */
export interface Standing extends Source {
  readonly case:
    | "problem"
    | "check_failed"
    | "not_checked"
    | "not_in_profile"
    | "no_profile"
    | "not_read_yet"
    | "never"
    | "whole"
    | "no_line"
    | "left"
    | "old"
    | "clean";
  readonly time?: number | null;
  /** For a line that was clean, what its scan left out: "without /srv/data". */
  readonly without?: string;
  readonly old?: boolean;
  readonly reason?: string | null;
  readonly requirement?: Entry["requirement"];
  readonly profile?: string;
  /** Of the line for the whole server. */
  readonly state?: string;
  readonly run?: Point | null;
  readonly left?: Left | null;
}

export interface Advice {
  readonly as: "text" | "item" | "step";
  readonly number?: number;
  readonly text: string;
}

export interface Explained extends Source {
  readonly means: string | null;
  readonly why: string | null;
  readonly advice: readonly Advice[];
}

export interface Looks {
  readonly fix?: undefined;
  readonly word: Word;
  readonly clean_but_old: boolean;
  readonly checks: number;
  /** What the scans of its clean checks left out: "without /srv/data". */
  readonly without?: string;
  readonly first: Point;
  readonly last: Point;
}

export interface FixEvent extends Point {
  readonly fix: "kept" | "undone";
  readonly check: string;
  readonly title: string | null;
}

export interface History {
  readonly parts: readonly (Looks | FixEvent)[];
  readonly older: number;
}

export interface Value extends Source {
  readonly fact: string | null;
  readonly argument: string | null;
  readonly text: readonly string[] | null;
  readonly cut?: boolean;
  readonly reason?: string | null;
  readonly detail?: string | null;
}

export interface Values extends Source {
  readonly all?: readonly Value[];
  readonly more?: number;
  readonly unread?: true;
}

interface Group<T> {
  readonly count: number;
  readonly servers: readonly T[];
}

export type OtherServer = Standing & { readonly name: string; readonly since?: Point | null; readonly fix?: Fix | null };

export interface Others {
  readonly all: number;
  readonly problem: Group<OtherServer>;
  readonly not_known: Group<OtherServer>;
  readonly not_in_profile: Source & { readonly count: number };
  /** `with_left_out`: how many of them have a scan that left out folders. */
  readonly clean: Source & { readonly count: number; readonly with_left_out: number };
}

export interface CheckDetail extends Lane {
  readonly check: string;
  readonly title: string;
  readonly plain: boolean;
  readonly items: readonly string[];
  readonly more_items: number;
  readonly in_library: boolean;
  readonly standing: Standing;
  readonly since: Point | null;
  readonly fix: Fix | null;
  readonly explained: Explained | null;
  readonly values: Values | null;
  readonly others: Others;
  readonly history: History;
}

export interface Area extends Source {
  readonly area: string;
  readonly sign: Word;
  readonly problem: number;
  readonly check_failed: number;
  readonly not_checked: number;
  readonly clean: number;
  /** What the scans of its clean checks left out: "without /srv/data". */
  readonly without?: string;
}

export interface Whole extends Point {
  readonly state: string;
  readonly reason: string | null;
}

interface Base {
  readonly name: string;
  readonly address: Source & { readonly host: string; readonly port: number; readonly profile: string };
  readonly whole: boolean;
  readonly problem?: CheckDetail;
}

export interface KnownServer extends Base, Lane {
  readonly not_read_yet?: undefined;
  readonly never?: undefined;
  readonly word: Word;
  readonly old: boolean;
  readonly clean_but_old: boolean;
  readonly since: Point | null;
  readonly fix: Fix | null;
  readonly left: Left | null;
  readonly whole_line: Whole | null;
  readonly last_run: Point | null;
  readonly looked: Point | null;
  readonly tried: Whole | null;
  readonly system: Source & { readonly text?: string | null; readonly reason?: string | null; readonly unread?: true };
  readonly count: Source & Readonly<Record<Word | "all", number>>;
  /** What the scans of its clean checks left out: "without /srv/data". */
  readonly without?: string;
  readonly problems: readonly Problem[];
  readonly not_known: {
    readonly failed: readonly Problem[];
    readonly not_checked: readonly Entry[];
    readonly not_needed: readonly Entry[];
  };
  readonly only: Explained | null;
  readonly areas: readonly Area[];
  readonly history: History;
}

export type ServerDetail =
  | KnownServer
  | (Base & { readonly not_read_yet: true; readonly never?: undefined })
  | (Base & {
      readonly never: true;
      readonly not_read_yet?: undefined;
      readonly first_look: Source & {
        readonly areas: readonly { readonly area: string; readonly checks: number }[] | null;
        readonly all?: number;
      };
    });

interface Act extends Point {
  readonly who: string | null;
}

/** One fix: its row, and what its lines say. */
export interface FixDetail extends FixRow {
  readonly not_read_yet?: undefined;
  /** What the fix is about, such as the name of an account. */
  readonly argument?: string | null;
  readonly asked?: Act;
  readonly approved?: Act;
  readonly declined?: Act & { readonly reason: string | null };
  readonly started?: Point;
  readonly undo_started?: Point;
  /** The last result, of the apply or of the undo. */
  readonly ended?: Point & {
    readonly action: string | null;
    readonly reason: string | null;
    /** A person with an undo, Seawall in the run of the approval, or Seawall when it looked for the end later. */
    readonly by: "person" | "seawall" | "found" | null;
    /** The person of an undo. */
    readonly who: string | null;
  };
  readonly health: readonly (Source & {
    readonly name: string | null;
    readonly argument: string | null;
    readonly item: string | null;
    readonly passed: boolean;
    readonly reason: string | null;
  })[];
  /** Whether the gateway still takes the undo, for a fix that can be there. */
  readonly undo: "held" | "lost" | "not_known" | null;
  /** The gateway knows an end that the record misses. It says which command can work, and never the end.
   * `kept`: the record has the fix as kept, and misses its undo. */
  readonly missed: { readonly kept: boolean; readonly undo: boolean; readonly settle: boolean } | null;
  /** What comes before the settlement of an unknown end. */
  readonly first?: "nothing" | "undo" | "repair";
  /** The last earlier fix for the same check with a known end, on any server, when it was undone. */
  readonly before: { readonly id: string; readonly server: string; readonly time: number | null } | null;
  /** The lines cannot be read now. */
  readonly unread: boolean;
}

/** What the screen can show. `hidden`: the list says why. */
export type Seen<T = ServerDetail> =
  | { readonly is: "hidden" | "waiting" | "unknown" | "silent" }
  | { readonly is: "trouble"; readonly trouble: Trouble }
  | { readonly is: "shown"; readonly detail: T };

/** The least time between two questions about one place. */
const PAUSE_MS = 2000;
/** The most time between them. A check gets old by the clock alone, and then the list can stay the same. */
const CLOCK_MS = 60_000;
const WAITING: Seen<never> = { is: "waiting" };

const [last, setLast] = createSignal<{ readonly of: string; readonly seen: Seen<unknown> }>({ of: "", seen: WAITING });

const pathOf = ({ server, check }: Asked) => `/api/server/${server}${check === undefined ? "" : `?check=${check}`}`;

/** The question of the place or of peek, or nothing while no state can be shown. */
export function wanted(): string | undefined {
  const row = peeked();
  const { of: own, fix } = place();
  const of = row === undefined ? own : ofRow(row);
  const list = shared();
  if (!list || list.trouble || session().is !== "open") return undefined;
  return fix !== undefined ? `/api/fix/${fix}` : of && pathOf(of);
}

/** What the program says about the place now. An answer about another place is never shown. */
function current(): Seen<unknown> {
  const path = wanted();
  if (path === undefined) return { is: "hidden" };
  const { of, seen } = last();
  return of === path ? seen : WAITING;
}

/** What it says about the server and the check of the place, or of peek. */
export const seen = () => current() as Seen;

/** What it says about the fix of the place. */
export function seenFix(): Seen<FixDetail | { readonly not_read_yet: true }> {
  const now = current() as ReturnType<typeof seenFix>;
  if (now.is !== "shown" || now.detail.not_read_yet) return now;
  return { is: "shown", detail: fixNow(now.detail) };
}

let stop = new AbortController();
let moved = false;
let wake = () => {};

/** Says that the list has another version, so the detail can be another one too. */
export function changed(): void {
  moved = true;
  wake();
}

/** How long peek stays on a row before it asks, so that a key that is held down asks once. */
export const PEEK_MS = 150;

/** Asks about a place until the next call, and again after each change of the list and each minute. The first
 * question waits for `pause` milliseconds. */
export async function look(path: string | undefined, pause = 0): Promise<void> {
  // The answer to the last question comes too late, so nobody waits for it.
  stop.abort();
  const own = new AbortController();
  stop = own;
  // An old state is never shown as a new one when the person comes back.
  setLast({ of: path ?? "", seen: WAITING });
  let lost = 0;
  if (path !== undefined && pause > 0) {
    await new Promise((resolve) => setTimeout(resolve, pause));
    if (own.signal.aborted) return;
  }
  while (path !== undefined) {
    moved = false;
    const answer = await get<object | { readonly trouble: Trouble }>(path, own.signal);
    if (own.signal.aborted || answer === "over") return;
    lost = answer === "none" ? lost + 1 : 0;
    // The record can be whole again before the next list, which then has no other version.
    const trouble = typeof answer === "object" && "trouble" in answer;
    if (answer === "unknown") setLast({ of: path, seen: { is: "unknown" } });
    else if (answer !== "none") {
      setLast({ of: path, seen: "trouble" in answer ? { is: "trouble", trouble: answer.trouble } : { is: "shown", detail: answer } });
    } else if (lost > 1) setLast({ of: path, seen: { is: "silent" } });
    await new Promise((resolve) => setTimeout(resolve, PAUSE_MS));
    if (own.signal.aborted) return;
    // After a lost answer or a trouble, it asks again at once.
    if (!moved && lost === 0 && !trouble) {
      await new Promise<void>((resolve) => {
        wake = resolve;
        setTimeout(resolve, CLOCK_MS);
      });
    }
    if (own.signal.aborted) return;
  }
}
