import type { Area, Entry, KnownServer, Looks, Others, Source, Standing } from "./detail";
import { type LaneOptions, RANGES, type Word } from "./lane";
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

/** The day of a time, before or after now. Half a day more finds the next midnight also when the clocks change. */
function dayName(seconds: number): string {
  const today = midnight(now());
  const tomorrow = midnight(today + 1.5 * DAY);
  if (seconds >= tomorrow) return seconds < midnight(tomorrow + 1.5 * DAY) ? "tomorrow" : day(seconds);
  if (seconds >= today) return "today";
  return seconds >= midnight(today - DAY / 2) ? "yesterday" : day(seconds);
}

/** The time of today, or the day. A time that comes on a later day has both. */
export function when(seconds: number): string {
  const name = dayName(seconds);
  if (name === "today") return clockTime(seconds);
  return seconds > now() ? moment(seconds) : name;
}

export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
const more = (n: number) => (n > 0 ? `, and ${n} more` : "");

const REASONS: Record<string, string> = {
  unreachable: "Seawall could not connect",
  auth_refused: "The server refused the sign-in",
  host_key_mismatch: "The server has another host key",
  helper_checksum_mismatch: "The helper on the server is another one",
  helper_too_old: "The helper on the server is too old",
  read_failed: "Seawall could not read what the check needs",
  no_distribution: "Seawall could not read which system the server has",
  deadline: "The server did not answer in time",
  no_checks_for_distribution: "Seawall has no checks for this distribution",
};
export const reasonOf = (reason: string | null) =>
  reason === null ? "The check did not finish" : (REASONS[reason] ?? `The check did not finish: ${reason}`);

export const FIX = { kept: "Fix kept, not checked since", undone: "Fix undone, not checked since" };

/** What a title is made of. A line of a check has it. */
export type TitleOf = Pick<Part, "title" | "plain" | "items"> & { readonly word: Word };

const NOT_PLAIN: Partial<Record<Word, string>> = { problem: "Not as expected: ", check_failed: "Could not check: " };

/** The title in up to three parts: the text, the only item, and the text after it. A title that is not plain says
 * the good state, so a problem says that it does not hold. */
export function titleParts({ title, plain, items, word }: TitleOf): readonly [string, string?, string?] {
  if (!plain) return [`${NOT_PLAIN[word] ?? ""}${title}`];
  const at = title.indexOf(ITEM);
  const [item] = items;
  if (at < 0 || item === undefined) return [title];
  return [title.slice(0, at), item, title.slice(at + ITEM.length)];
}
const ITEM = "{item}";

/** The title as one text, for a place that shows no element. */
export const title = (of: TitleOf) => titleParts(of).join("");

export const LEFT = {
  undone: "The fix was undone after the last check. Not checked since.",
  leaving: "The undo of a fix did not finish. Not checked since.",
};

/** A text about a clean result, with what its scan left out: "Clean, without /srv/data". The program gives the
 * words, and a clean result with left-out folders never reads like one without. */
export const cleanText = (text: string, { without }: { readonly without?: string }) =>
  without === undefined ? text : `${text}, ${without}`;

/** The same for a full sentence, in which "without" would belong to the words before it: "It left out /srv/data". */
const leftOut = ({ without }: { readonly without?: string }) => without?.replace(/^without /, "left out ");

/** A sentence about what a check did, with what its scan left out. */
function didText(text: string, of: { readonly without?: string }): string {
  const left = leftOut(of);
  return left === undefined ? `${text}.` : `${text} and ${left}.`;
}

/** The row shows one line and cuts its end. So the age and the text about a fix come before the names of folders. */
function main(row: Known): string {
  const { count: n, parts, whole } = row;
  const [first] = parts;
  // The last check was clean, but only with the fix. So it says nothing about now.
  if (row.left) return LEFT[row.left];
  // The text about a fix stands alone only when it hides nothing: the fix is the one of the only problem, or
  // the last check found none. `says` puts it after every other text.
  const only = !whole && n.problem + n.check_failed === 1 && first?.fix === row.fix;
  if (row.fix && only) return FIX[row.fix];
  if (row.fix && (row.word === "clean" || row.clean_but_old)) {
    return row.without === undefined ? FIX[row.fix] : `${FIX[row.fix]}. ${cleanText("Clean at the last check", row)}`;
  }
  switch (row.word) {
    case "problem":
      return first ? `${title(first)}${more(n.problem - 1)}` : "A check found a problem";
    case "check_failed":
      if (whole) return reasonOf(whole.reason);
      return first ? `${title(first)}${more(n.check_failed - 1)}` : "The check did not finish";
    case "not_checked":
      if (row.clean_but_old) {
        if (row.clean_until !== null) {
          const left = leftOut(row);
          return `Clean on ${day(row.clean_until)}. Not checked since.${left === undefined ? "" : ` The scan ${left}.`}`;
        }
        return row.checked === null ? "Nobody knows when it was checked" : `Not checked since ${day(row.checked)}`;
      }
      if (whole) return reasonOf(whole.reason);
      return `${count(n.not_checked, "check")} not done on this server`;
    case "clean":
      return cleanText(
        n.clean === n.all
          ? `All ${count(n.all, "check")} passed`
          : `${count(n.clean, "check")} passed, ${n.all - n.clean} not needed here`,
        row,
      );
  }
}

/** The top of the list when every server is clean. */
export function allCleanText(rows: readonly (Row | undefined)[]): string {
  const known = rows.map((row) => row as Partial<Known> | undefined);
  const today = midnight(now());
  const checks = known.every((row) => row?.checked! >= today) ? "checks of today" : "last checks";
  const some = known.some((row) => row?.without !== undefined);
  return `No problem found in the ${checks}${some ? ", some folders were left out" : ""}`;
}

/** Why peek or a screen has no answer. */
export const NO_ANSWER = {
  silent: "Seawall gives no answer about this address. The page asks again.",
  unknown: "Seawall does not know this address.",
};

/** Why no line of the record is shown. */
export const NO_LINES = {
  silent: "Seawall gives no answer about the record. The page asks again.",
  empty: "No line is in the record yet.",
  no_such: "The record has no line here.",
  none_fits: "No line fits: the record is broken at its start.",
  not_read: "Seawall did not read the lines before it. The record changed in the meantime.",
  not_now: "The lines cannot be read now. The page asks again.",
  lost: "No line is shown, because one that this page knew is gone.",
  trouble: "No line can be shown.",
};

/** What stands beside the name of a server. */
export function says(row: Row | undefined): string {
  if (row === undefined) return hiddenText(shared()?.trouble);
  if (row.not_read_yet) return "Older lines are still being read. No state yet.";
  if (row.never) return "Never checked. Nobody knows.";
  const text = main(row);
  return row.fix && !row.left && !text.startsWith(FIX[row.fix]) ? `${text}. ${FIX[row.fix]}` : text;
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

/** After this time a failure is so long that its lane says since when. */
const LONG = 6 * 3600;

/** The words on the lane of a server, for one of `RANGES`. The lane draws them only where they fit. */
export function laneWords(row: Known, range: number): Pick<LaneOptions, "quiet" | "failed"> {
  const { looked, no_answer_since: since } = row;
  // "No change in 24 hours" is not known when nobody looked since then.
  const days = looked === null ? 0 : Math.floor((now() - looked) / DAY);
  if (days > 0) return { quiet: `No change since the last check, ${count(days, "day")} ago` };
  const quiet = looked === null ? undefined : `No change in ${RANGES[range]!.long}`;
  if (range > 0 || since === null || now() - since <= LONG) return { quiet };
  return { quiet, failed: `No answer since ${now() - since < DAY ? clockTime(since) : when(since)}` };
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
    switch (trouble.kind) {
      case "reading":
        return { text: `Reading: ${trouble.percent}%`, sign: "hidden" };
      case "broken":
        // Its line counts in one file, and beside the lines of the record it would name another one.
        return { text: "Record broken", sign: "problem" };
      case "lost":
        return { text: `Record without ${trouble.line.toLocaleString("en")}`, sign: "problem" };
      case "scope":
        return { text: "Scope file not read", sign: "problem" };
      default:
        return { text: "Record not read", sign: "problem" };
    }
  }
  if (all?.silence) return { text: "Not answering", sign: "not_checked" };
  if (!all?.whole) return { text: `Older lines: ${all?.percent ?? 0}% checked`, sign: "hidden" };
  return { text: "Record complete", sign: "clean" };
}

// The words of the screens of one server and of one check.

const number = (n: number) => n.toLocaleString("en");

/** A time with its day: "today, 09:14". */
export const moment = (seconds: number) => `${dayName(seconds)}, ${clockTime(seconds)}`;
export const momentOr = (seconds: number | null | undefined, none = "time not known") =>
  seconds === null || seconds === undefined ? none : moment(seconds);

const FROM = {
  scope: "from the scope file",
  library: "from the check library",
  both: "from the scope file and the check library",
  none: "no line in the record",
};

/** Where a fact comes from. */
export function sourceText(of: Source): string {
  const { line, last_line, run_end, from } = of;
  if (line === undefined || line === null) return FROM[from ?? "none"];
  if (last_line !== undefined && last_line !== line) return `lines ${number(line)} to ${number(last_line)}`;
  return run_end ? `run that ended at line ${number(line)}` : `line ${number(line)}`;
}

/** The two ends of a stretch. */
export function stretchText(first: Source, last: Source): string {
  if (first.line === last.line) return sourceText(last);
  if (first.run_end && last.run_end) return `runs that ended at lines ${number(first.line!)} to ${number(last.line!)}`;
  if (!first.run_end && !last.run_end) return sourceText({ line: first.line, last_line: last.line! });
  return `${sourceText(first)}, to ${sourceText(last)}`;
}

/** The lines of a problem: where it began, when that is known, and its last check. */
export const sinceSource = (since: Source | null | undefined, last: Source) => (since ? stretchText(since, last) : sourceText(last));

/** Why a check was not done, or did not finish. */
export function whyNot({ reason, requirement }: Pick<Entry, "reason" | "requirement">): string {
  if (requirement) return `It needs the check "${requirement.title ?? requirement.check}" to pass first.`;
  return `${reasonOf(reason)}.`;
}

export const OLD_TIME = "Nobody knows when it was checked.";

/** What a check on a server is, in one or two sentences. */
export function standingText(of: Standing): string {
  const time = of.time ?? null;
  switch (of.case) {
    case "problem":
      if (!of.old) return "The last check found this problem.";
      return time === null ? OLD_TIME : `Not checked since ${moment(time)}.`;
    case "check_failed":
    case "not_checked":
      return whyNot({ reason: of.reason ?? null, requirement: of.requirement });
    case "not_in_profile":
      return "This check is not in the profile of this server.";
    case "no_profile":
      return `Seawall has no profile with the name ${of.profile}.`;
    case "not_read_yet":
      return "Older lines are still being read. No state yet.";
    case "never":
      return "Never checked. Nobody knows.";
    case "whole":
      return `${reasonOf(of.reason ?? null)}.`;
    case "no_line":
      return "The last complete check has no line of this check.";
    case "left":
      return of.left?.undone ? LEFT.undone : LEFT.leaving;
    case "old":
      return time === null
        ? `${didText("The last check did not find this problem", of)} ${OLD_TIME}`
        : `${didText(`The check of ${moment(time)} did not find this problem`, of)} Not checked since.`;
    case "clean": {
      const left = leftOut(of);
      if (left === undefined) return `The last check did not find this problem${time === null ? "" : `, ${moment(time)}`}.`;
      return `The last check${time === null ? "" : `, ${moment(time)},`} did not find this problem. It ${left}.`;
    }
  }
}

/** The lines that a standing names. */
export function standingSource(of: Standing): string {
  if (of.case === "no_line" && of.run) return `${sourceText(of)}, ${sourceText(of.run)}`;
  if (of.case === "left" && of.left) return `${sourceText(of)} and ${sourceText(of.left)}`;
  return sourceText(of);
}

/** What is said when no other server is known to have the problem, or nothing when one has it. Only a clean check
 * of every other server says that none has it, and only when no scan left out a folder. */
export function othersText({ all, problem, clean }: Others): string | undefined {
  if (all === 0) return "Seawall knows no other server.";
  if (problem.count > 0) return undefined;
  return clean.count === all && clean.with_left_out === 0 ? "No other server has this problem." : "Seawall knows no other server with this problem.";
}

/** The first words about a server: a title, a sentence, and where they come from. */
export function head(of: KnownServer): readonly [string, string, Source | null] {
  const { count: n, problems, whole_line, name } = of;
  // A check that ran beside this line can have a problem, and "nobody knows" would hide it.
  if (whole_line && of.word !== "problem") {
    return [reasonOf(whole_line.reason), "The last complete check gave no state of this server. Nobody knows it now.", whole_line];
  }
  if (of.left) return ["Not known", of.left.undone ? LEFT.undone : LEFT.leaving, of.left];
  if (of.clean_but_old) {
    const time = of.last_run?.time ?? null;
    const found = didText("The last check found no problem", of);
    return [time === null ? "Not known" : `Not checked since ${moment(time)}`, `${found} It says nothing about now.`, of.last_run];
  }
  const others = didText("Seawall found no problem in the others", of);
  switch (of.word) {
    case "problem":
      return [`${count(problems.length, "problem")} on ${name}`, "", of.count];
    case "check_failed":
      return [`${count(n.check_failed, "check")} failed on ${name}`, others, of.count];
    case "not_checked":
      return [`${count(n.not_checked, "check")} not done on ${name}`, others, of.count];
    case "clean": {
      const passed = n.clean === n.all ? `All ${count(n.all, "check")} passed` : `${n.clean} of ${count(n.all, "check")} passed`;
      return ["No problem found", `${cleanText(passed, of)}.`, of.count];
    }
  }
}

/** The state of a check in one word, and its sign. */
export function standingWord(of: Standing): { readonly sign: Word | "hidden"; readonly word: string } {
  switch (of.case) {
    case "problem":
    case "check_failed":
      return { sign: of.case, word: WORD[of.case] };
    case "clean":
      return { sign: "clean", word: cleanText(WORD.clean, of) };
    case "whole":
      return of.state === "not_checked"
        ? { sign: "not_checked", word: WORD.not_checked }
        : { sign: "check_failed", word: WORD.check_failed };
    case "not_checked":
    case "never":
      return { sign: "not_checked", word: WORD.not_checked };
    case "not_in_profile":
      return { sign: "hidden", word: "Not in the profile" };
    case "not_read_yet":
      return { sign: "hidden", word: WORD.waiting };
    default:
      return { sign: "not_checked", word: "Not known" };
  }
}

/** The words on the big lane for a state since this time. A phone has no room for the names of the folders, so the text
 * below the lane has them. */
export function sinceText(word: Word, { without }: { readonly without?: string }, time: number): string {
  const folders = word === "clean" && without !== undefined ? ", folders left out" : "";
  return `${WORD[word]}${folders}, since ${moment(time)}`;
}

/** Looks in a row that said the same. */
export function looksText(of: Looks): string {
  const { word, clean_but_old, checks } = of;
  const old = of.without === undefined ? "No problem found" : WORD.clean;
  const found = cleanText(clean_but_old ? old : WORD[word], of);
  const what = clean_but_old ? `${found}, but the last complete check was old` : found;
  return checks > 1 ? `${what}, ${number(checks)} checks in a row` : what;
}

/** The counts of an area. `now`: they hold now, and not only at the time of the last check. */
export function areaText(area: Area, now: boolean): string {
  const parts = [
    area.problem > 0 ? count(area.problem, "problem") : "",
    area.check_failed > 0 ? `${area.check_failed} failed` : "",
    area.not_checked > 0 ? `${area.not_checked} not checked` : "",
    area.clean > 0 ? cleanText(`${area.clean} passed${now ? "" : " then"}`, area) : "",
  ];
  return parts.filter((part) => part !== "").join(", ");
}

const AREAS: Record<string, string> = {
  ssh: "Login over SSH",
  sudo: "Rights with sudo",
  accounts: "Accounts and passwords",
  pam: "Login rules (PAM)",
  sysctl: "Kernel settings",
  kmod: "Kernel modules",
  files: "Files and their owners",
  scans: "Searches through all files",
  services: "Services",
  time: "Clock",
  logging: "Logs",
  audit: "Audit log",
  cron: "Scheduled jobs",
  mounts: "Disks and folders",
  firewall: "Open ports and firewall",
  boot: "Start of the system",
  packages: "Updates and packages",
};
export const areaName = (area: string) => AREAS[area] ?? (area === "" ? "Other checks" : area);
