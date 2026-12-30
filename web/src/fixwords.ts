import type { FixDetail } from "./detail";
import { delayText } from "./fixstage";
import type { GlyphName } from "./icon";
import type { FixGroup, FixRow, FixState } from "./state";
import { count, when } from "./words";

// The words of the fixes. Each one says only what the record says, and what the gateway confirms.

/** In the list and in the header, the large word on the stage, and the picture. */
export const FIX_WORDS: Record<FixState, readonly [word: string, large: string, glyph: GlyphName]> = {
  waiting: ["Waiting", "Waiting", "waiting"],
  maybe_waits: ["Not known whether it waits", "Not known", "unknown"],
  running: ["Runs now", "Runs now", "running"],
  undoing: ["The undo runs now", "Undo runs", "running"],
  missed: ["The record misses its end", "Not known", "unknown"],
  maybe_runs: ["Not known whether it runs", "Not known", "unknown"],
  open: ["Started, no end in the record", "Not known", "unknown"],
  unknown: ["Nobody knows the end", "Not known", "unknown"],
  undo_failed: ["The undo failed", "Undo failed", "unknown"],
  kept: ["Kept", "Kept", "kept"],
  undone: ["Undone", "Undone", "undone"],
  not_applied: ["Not applied", "Not applied", "declined"],
  declined: ["Declined", "Declined", "declined"],
  expired: ["The plan expired", "Expired", "declined"],
  forgotten: ["No longer waiting", "Not waiting", "declined"],
  not_made: ["The plan was not made", "Not made", "declined"],
};

const GROUPS: Record<FixGroup, string> = {
  no_end: "Nobody knows the end",
  runs: "Runs now",
  waits: "Waits for an approver",
  not_known: "Not known",
  kept: "Kept",
  undone: "Undone",
  declined: "Declined",
  no_fix: "Ended without a fix",
};
export const groupName = (group: FixGroup, approver: boolean) => (group === "waits" && approver ? "Waits for you" : GROUPS[group]);
export const GROUP_GLYPHS: Record<FixGroup, GlyphName> = {
  no_end: "unknown",
  runs: "running",
  waits: "waiting",
  not_known: "unknown",
  kept: "kept",
  undone: "undone",
  declined: "declined",
  no_fix: "declined",
};

/** The problem that the fix is for. The title of a check says the good state, which nobody has proven here. */
export const fixFor = (of: FixRow) => `Fix for: ${of.problem ?? of.title ?? of.check}`;

/** What a row says beside its group. */
export function rowText(of: FixRow): string {
  if (of.state === "waiting") return `until ${when(of.expires!)}`;
  return ["no_end", "no_fix", "not_known"].includes(of.group) || of.state === "undoing" ? FIX_WORDS[of.state][0] : "";
}

/** A delay in words: "5 minutes". */
export const delayWords = (seconds: number) => (seconds % 60 === 0 ? count(seconds / 60, "minute") : count(seconds, "second"));

/** The large word of the stage. */
export const largeWord = (of: FixDetail) => (of.state === "waiting" && of.guard_delay ? delayText(of.guard_delay) : FIX_WORDS[of.state][1]);

/** Who or what undid the fix, by the line of its end. An undo that began earlier can have changed nothing. */
export function undoneBy(of: Pick<FixDetail, "ended" | "health">): string {
  switch (of.ended?.by) {
    case "person":
      return `${of.ended.who ?? "An approver"} undid the change in the terminal.`;
    case "seawall":
      return of.health.some(({ passed }) => !passed) ? "A health check did not pass, so Seawall undid the change." : "Seawall undid the change by itself.";
    case "found":
      return "Seawall found later that the change is undone.";
    default:
      return "The change is undone.";
  }
}

/** The two sentences beside the large word. `asks`: the user has a role, so the page asks the gateway. */
export function caption(of: FixDetail, asks: boolean): readonly [string, string] {
  const { server, guard_delay: delay } = of;
  const nothing = `Nothing changed on ${server}.`;
  switch (of.state) {
    case "waiting":
      return [
        "Nothing has changed yet",
        delay
          ? `The clock starts when an approver signs. Then the change has ${delayWords(delay)} to prove itself.`
          : "This fix has no timer. After an approver signs, Seawall makes the change and tests it.",
      ];
    case "maybe_waits":
      return ["Nobody knows whether it still waits", "The record has the plan, and the gateway did not confirm it."];
    case "running":
      return [`Seawall changes ${server} now`, delay ? "Without a proof, the server goes back by itself." : "This fix has no timer. If a test does not pass, Seawall undoes the change."];
    case "undoing":
      return [`${server} goes back to its old settings`, "The undo has begun, and its end is not in the record yet."];
    case "maybe_runs":
      return [of.undo_started ? "The undo began, its end is not known yet" : "It started, its end is not known yet", asks ? "The page asks the gateway whether it still runs." : NOT_ASKED];
    case "open":
      return ["It started, and its end is not in the record", "The gateway does not say that it still runs."];
    case "missed":
      if (of.missed?.kept) return ["It was kept, and the record misses its undo", "The gateway undid it or tried to, and could not write it."];
      return ["It started, and the record misses its end", "The gateway knows an end and could not write it."];
    case "unknown":
      return ["The end of this fix is not known", `The change can be on ${server} or not.`];
    case "undo_failed":
      return [`The change can still be on ${server}`, "Seawall tried to undo it, and that failed."];
    case "kept":
      return ["It passed its test, so it stays", "The next check says whether the problem is gone."];
    case "undone":
      return [`The change is not on ${server} any more`, undoneBy(of)];
    case "not_applied":
      return [`The change is not on ${server}`, "The server can have had it for a time."];
    case "declined":
      return [nothing, "This plan can never run."];
    case "expired":
      return ["Nobody started it in time", nothing];
    case "forgotten":
      return ["Seawall no longer has this plan", `A restart of the gateway drops a waiting plan. ${nothing}`];
    case "not_made":
      return ["The gateway stopped while it made the plan", nothing];
  }
}

/** Without a role, the gateway takes no question. */
export const NOT_ASKED = "Without a role, the page cannot ask the gateway.";

const HEALTH: Record<string, string> = {
  ssh_reconnect: "A new login over SSH works",
  tcp_connect: "The server answers on port",
  ports_unchanged: "The other open ports still answer",
  units_unchanged: "The other services still run",
  fact_value: "The new value is there:",
};
/** What a health check tested. */
export function healthText({ name, argument }: FixDetail["health"][number]): string {
  const known = name === null ? undefined : HEALTH[name];
  return [known ?? name ?? "A health check", argument].filter(Boolean).join(" ");
}

/** The words of the main button of a server that has an open fix. */
export function nextFix(rows: readonly FixRow[], approver: boolean): { readonly id: string; readonly text: string } | undefined {
  const first = (group: FixGroup) => rows.find((row) => row.group === group);
  const ended = first("no_end");
  if (ended) return { id: ended.id, text: ended.state === "undo_failed" ? "See the failed undo" : "Find out how the fix ended" };
  const runs = first("runs");
  if (runs) return { id: runs.id, text: "Watch the running fix" };
  const waits = first("waits");
  if (!waits) return undefined;
  const n = rows.filter(({ group }) => group === "waits").length;
  return { id: waits.id, text: `${approver ? "Decide on" : "Read"} ${n === 1 ? "the fix" : `${n} fixes`}` };
}
