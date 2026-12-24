import { RANGES } from "./lane";
import { now, type Known, type Part, type Row, shared, type Trouble } from "./state";

// The words of the list. Each sentence says only what the answer of the program says.

export const WORD = {
  problem: "Problem",
  check_failed: "Check failed",
  not_checked: "Not checked",
  clean: "Clean",
  hidden: "State hidden",
  waiting: "Not read yet",
} as const;

const DAY = 86_400;
const two = (n: number) => String(n).padStart(2, "0");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** All times are in the time zone of the browser. */
const at = (seconds: number) => new Date(seconds * 1000);
export const clockTime = (seconds: number) => `${two(at(seconds).getHours())}:${two(at(seconds).getMinutes())}`;
export const day = (seconds: number) => `${at(seconds).getDate()} ${MONTHS[at(seconds).getMonth()]}`;
/** The first second of the day that holds this time. */
export const midnight = (seconds: number) => at(seconds).setHours(0, 0, 0, 0) / 1000;

/** The time of today, or the day. */
export function when(seconds: number): string {
  const today = midnight(now());
  if (seconds >= today) return clockTime(seconds);
  return seconds >= midnight(today - DAY / 2) ? "yesterday" : day(seconds);
}

export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
const more = (n: number) => (n > 0 ? `, and ${n} more` : "");

const REASONS: Record<string, string> = {
  unreachable: "Seawall could not connect",
  host_key_mismatch: "The server has another host key",
  helper_checksum_mismatch: "The helper on the server is another one",
  helper_too_old: "The helper on the server is too old",
  deadline: "The server did not answer in time",
  no_checks_for_distribution: "Seawall has no checks for this distribution",
};
const reasonOf = (reason: string | null) =>
  reason === null ? "The check did not finish" : (REASONS[reason] ?? `The check did not finish: ${reason}`);

const FIX = { kept: "Fix kept, not checked since", undone: "Fix undone, not checked since" };

/** The titles of the checks say the good state, so a problem says that it does not hold. */
export const title = (part: Part) => `${part.word === "problem" ? "Not true" : "Could not check"}: ${part.title}`;

function main(row: Known): string {
  const { count: n, parts, whole } = row;
  const [first] = parts;
  // The text about a fix stands alone only when it hides nothing: the fix is the one of the only problem, or
  // the last check found none. `says` puts it after every other text.
  const only = !whole && n.problem + n.check_failed === 1 && first?.fix === row.fix;
  if (row.fix && (only || row.word === "clean" || row.clean_but_old)) return FIX[row.fix];
  switch (row.word) {
    case "problem":
      return first ? `${title(first)}${more(n.problem - 1)}` : "A check found a problem";
    case "check_failed":
      if (whole) return reasonOf(whole.reason);
      return first ? `${title(first)}${more(n.check_failed - 1)}` : "The check did not finish";
    case "not_checked":
      if (row.clean_but_old) {
        if (row.clean_until !== null) return `Clean on ${day(row.clean_until)}. Not checked since.`;
        return row.checked === null ? "Nobody knows when it was checked" : `Not checked since ${day(row.checked)}`;
      }
      if (whole) return reasonOf(whole.reason);
      return `${count(n.not_checked, "check")} not done on this server`;
    case "clean":
      return n.clean === n.all
        ? `All ${count(n.all, "check")} passed`
        : `${count(n.clean, "check")} passed, ${n.all - n.clean} not needed here`;
  }
}

/** What stands beside the name of a server. */
export function says(row: Row | undefined): string {
  if (row === undefined) return hiddenText(shared()?.trouble);
  if (row.not_read_yet) return "Older lines are still being read. No state yet.";
  if (row.never) return "Never checked. Nobody knows.";
  const text = main(row);
  return row.fix && text !== FIX[row.fix] ? `${text}. ${FIX[row.fix]}` : text;
}

/** The reasons of a server that gave no answer. After any other one, such as another host key, it did answer. */
const NO_ANSWER: readonly unknown[] = ["unreachable", "deadline"];

/** The words on the lane of a server without a change in this range. */
export function quiet(row: Known | undefined, range: number): string {
  if (range === 0 && row?.word === "check_failed" && NO_ANSWER.includes(row.whole?.reason) && row.since !== null) {
    return `No answer since ${when(row.since)}`;
  }
  return `No change in ${RANGES[range]!.long}`;
}

function hiddenText(trouble: Trouble | undefined): string {
  switch (trouble?.kind) {
    case "reading":
      return "The record is being read";
    case "broken":
    case "lost":
      return "Hidden until the record is whole again";
    default:
      return "Hidden until Seawall can read the record";
  }
}

/** The time column of a row. */
export function checkedText(row: Row | undefined): string {
  if (row === undefined || row.not_read_yet) return "";
  if (shared()?.run?.checking.includes(row.name)) return "checking";
  if (row.never) return "never";
  if (row.word === "check_failed" && row.since !== null) return `since ${when(row.since)}`;
  return row.checked === null ? "not known" : when(row.checked);
}

const KEEP = "Your servers keep running as they are.";
const FROM_RECORD = `Seawall reads all states from the record. So it shows no state and takes no approval. ${KEEP}`;

/** The strip about a trouble: what is wrong, and what it means. Reading is no trouble that needs one. */
export function troubleText(trouble: Trouble): readonly [string, string] | undefined {
  switch (trouble.kind) {
    case "reading":
      return undefined;
    case "broken":
      return [
        trouble.line > 0
          ? // The number counts from the start of the file, and a record has several.
            `The record is broken at line ${trouble.line.toLocaleString("en")} of ${trouble.file ?? "a file"}.`
          : `The record is broken: ${trouble.reason}.`,
        FROM_RECORD,
      ];
    case "lost":
      return [`Line ${trouble.line.toLocaleString("en")} of the record is gone.`, FROM_RECORD];
    case "unreadable":
      return ["Seawall cannot read the record.", `${trouble.reason}. So it shows no state. ${KEEP}`];
    case "scope":
      return ["Seawall cannot read the scope file.", `${trouble.reason}. So it does not know your servers. ${KEEP}`];
    case "stopped":
      return [
        "Seawall stopped reading the record.",
        `So it shows no state. Press Ctrl-C in the terminal of seawall web and start it again. ${KEEP}`,
      ];
  }
}

/** The foot of the side bar: how the record is. */
export function footText(): { readonly text: string; readonly sign: "clean" | "problem" | "not_checked" | "hidden" } {
  const all = shared();
  const trouble = all?.trouble;
  if (trouble) {
    const line = "line" in trouble ? trouble.line.toLocaleString("en") : "";
    switch (trouble.kind) {
      case "reading":
        return { text: `Reading: ${trouble.percent}%`, sign: "hidden" };
      case "broken":
        return { text: `Record broken at ${line}`, sign: "problem" };
      case "lost":
        return { text: `Record without ${line}`, sign: "problem" };
      default:
        return { text: "Record not read", sign: "problem" };
    }
  }
  if (all?.silence) return { text: "Not answering", sign: "not_checked" };
  if (!all?.whole) return { text: `Older lines: ${all?.percent ?? 0}% checked`, sign: "hidden" };
  return { text: "Record complete", sign: "clean" };
}
