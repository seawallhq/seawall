import { createSignal } from "solid-js";
import type { Word } from "./lane";
import { onRecord, place } from "./places";
import { get, post, session } from "./session";
import { shared, type Trouble } from "./state";

// The lines of the record that the address names. The program checks each line and writes its sentence. The page
// drops the lines as soon as nobody can say whether they still fit.

export interface Line {
  readonly seq: number;
  readonly time: number | null;
  /** The person whose act the line is. */
  readonly who: string | null;
  readonly text: string;
  readonly server: string | null;
  /** The state of the one check that the line is about. */
  readonly state: Word | null;
  /** Where the line stands on the branch of a fix. */
  readonly mark: "open" | "on" | "kept" | "undone" | null;
  /** The plan id of the fix that the line is about. */
  readonly fix: string | null;
  /** The first characters. */
  readonly fingerprint: string | null;
}

/** What the program knows of the lines before a break. */
interface Break {
  readonly percent?: number;
  readonly last_fit?: number | null;
  readonly before?: "reading" | "read" | "none_fits" | "not_read";
}

export interface RecordAnswer {
  readonly trouble?: Trouble & Break;
  readonly whole?: boolean;
  readonly percent?: number;
  readonly taken_back?: number | null;
  /** The time of the last read of everything. */
  readonly checked?: number | null;
  /** The first line that can be shown. */
  readonly first?: number | null;
  readonly last?: { readonly seq: number; readonly fingerprint: string };
  /** The newest first, or `null` when no line can be shown now. */
  readonly lines?: readonly Line[] | null;
}

export type SeenRecord =
  | { readonly is: "waiting" }
  | { readonly is: "silent" }
  | { readonly is: "shown"; readonly answer: RecordAnswer };

/** The least time between two questions. */
const PAUSE_MS = 2000;
/** The most time between them for the newest lines, which come also without a change of the list. */
const NEWEST_MS = 5000;
/** The same for older lines, which stay as they are. */
const OLDER_MS = 60_000;

const [last, setLast] = createSignal<{ readonly of: string; readonly seen: SeenRecord }>({ of: "", seen: { is: "waiting" } });

/** The question of the place, or nothing on another screen. */
export function wantedRecord(): string | undefined {
  if (!onRecord() || session().is !== "open") return undefined;
  const { before } = place();
  return before === undefined ? "/api/record" : `/api/record?before=${before}`;
}

/** What the program says about these lines now. */
export function seenRecord(): SeenRecord {
  const { of, seen } = last();
  if (of !== wantedRecord()) return { is: "waiting" };
  // The list can know a trouble before the next answer about the lines. Then they are not shown as whole.
  const trouble = shared()?.trouble;
  const new_trouble = trouble && trouble.kind !== "scope" && seen.is === "shown" && !seen.answer.trouble;
  return new_trouble ? { is: "shown", answer: { trouble } } : seen;
}

/** The answer when it has no trouble. */
export function wholeAnswer(): RecordAnswer | undefined {
  const now = seenRecord();
  return now.is === "shown" && !now.answer.trouble ? now.answer : undefined;
}

let stop = new AbortController();
let moved = false;
let wake = () => {};

/** Says that the list has another version, so the record can have new lines or a trouble. */
export function recordChanged(): void {
  moved = true;
  wake();
}

const [press, setPress] = createSignal<"none" | "asked" | "read" | "lost">("none");
/** What became of the last press on "check again". The read can end between two questions, so without it the press
 * would look as if it did nothing. */
export { press };
/** The program took the press, so an answer to a later question comes after it. */
let taken = false;

/** Asks the program to read the whole record again. */
export async function checkAgain(): Promise<void> {
  if (press() === "asked") return;
  taken = false;
  setPress("asked");
  const answer = await post("/api/record/check");
  taken = answer === "done";
  if (!taken) setPress(answer === "none" ? "lost" : "none");
  recordChanged();
}

/** Asks about these lines until the next call. */
export async function lookAtRecord(path: string | undefined): Promise<void> {
  stop.abort();
  const own = new AbortController();
  stop = own;
  setLast({ of: path ?? "", seen: { is: "waiting" } });
  setPress((now) => (now === "asked" ? now : "none"));
  let lost = 0;
  while (path !== undefined) {
    moved = false;
    const after = taken;
    const answer = await get<RecordAnswer>(path, own.signal);
    if (own.signal.aborted || answer === "over") return;
    const none = answer === "none" || answer === "unknown";
    lost = none ? lost + 1 : 0;
    if (!none) setLast({ of: path, seen: { is: "shown", answer } });
    // A trouble that comes back ends the read too.
    if (!none && after && (answer.whole || ["broken", "lost"].includes(answer.trouble?.kind ?? ""))) {
      taken = false;
      setPress("read");
    }
    else if (lost > 1) setLast({ of: path, seen: { is: "silent" } });
    await new Promise((resolve) => setTimeout(resolve, PAUSE_MS));
    // A trouble or an unread part can end without a new version of the list.
    const settled = !none && !answer.trouble && answer.whole;
    if (!moved && settled && !own.signal.aborted) {
      await new Promise<void>((resolve) => {
        wake = resolve;
        setTimeout(resolve, (path.includes("?") ? OLDER_MS : NEWEST_MS) - PAUSE_MS);
      });
    }
    if (own.signal.aborted) return;
  }
}
