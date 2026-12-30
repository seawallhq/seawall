import type { IconName, SignName } from "./icon";
import { canFilter, goToSearch, hashOf, hasRange, MENU_KEY, onList, openLayer, openPeek } from "./keys";
import { RANGES } from "./lane";
import { ofRow, partsOf, selected } from "./list";
import { changeMode, mode, otherMode } from "./mode";
import { go, onRecord, PLACES, problemHash, RECORD, serverHash } from "./places";
import { changeRange } from "./range";
import { checkAgain } from "./record";
import { row, shared } from "./state";
import { says, title } from "./words";

// What the command menu offers. Nothing of it changes a server.

export interface Command {
  /** The same for as long as the command means the same. */
  readonly id: string;
  readonly group: string;
  readonly title: string;
  readonly more?: string;
  readonly icon?: IconName;
  readonly sign?: SignName;
  readonly keys?: readonly string[];
  readonly run: () => void;
}

const SERVERS = "Servers";
export const PROBLEMS = "Problems";

export function commands(): readonly Command[] {
  const all: Command[] = [];
  const key = onList() ? selected() : undefined;
  if (key !== undefined) {
    const { server, check } = ofRow(key);
    const part = partsOf(server).find((part) => part.check === check);
    all.push(
      { id: "open", group: server, title: `Open ${part ? title(part) : server}`, icon: "go", keys: ["↵"], run: () => go(hashOf(key)) },
      { id: "peek", group: server, title: "Peek", icon: "record", keys: ["Space"], run: openPeek },
    );
  }
  if (canFilter()) all.push({ id: "filter", group: "Do", title: "Filter the servers", icon: "filter", keys: ["F"], run: () => openLayer("filter") });
  if (onList()) all.push({ id: "search", group: "Do", title: "Search the servers", icon: "search", keys: ["/"], run: goToSearch });
  if (hasRange()) {
    RANGES.forEach(({ long }, i) =>
      all.push({ id: `range-${i}`, group: "Do", title: `Show ${long}`, icon: "record", keys: [`${i + 1}`], run: () => changeRange(i) }),
    );
  }
  // The person sees the result on the screen of the record.
  const check = () => {
    if (!onRecord()) go(RECORD.hash);
    void checkAgain();
  };
  all.push({ id: "check-record", group: "Do", title: "Check the whole record again", icon: "again", run: check });
  all.push({ id: "mode", group: "Do", title: `Change to ${otherMode()}`, icon: mode() === "dark" ? "sun" : "moon", keys: ["T"], run: changeMode });
  for (const { hash, title, icon } of PLACES) {
    all.push({ id: hash, group: "Go to", title, icon, keys: ["G", title[0]!], run: () => go(hash) });
  }
  all.push({ id: "keys", group: "Go to", title: "All keys", icon: "keys", keys: ["?"], run: () => openLayer("keys") });
  const names = shared()?.names ?? [];
  for (const name of names) {
    const server = row(name);
    all.push({ id: serverHash(name), group: SERVERS, title: name, more: says(server), sign: server?.word ?? "hidden", run: () => go(serverHash(name)) });
  }
  for (const name of names) {
    for (const part of partsOf(name)) {
      if (part.word !== "problem") continue;
      const hash = problemHash(name, part.check);
      all.push({ id: hash, group: PROBLEMS, title: title(part), more: name, sign: "problem", run: () => go(hash) });
    }
  }
  return all;
}

/** Without a text, the menu shows this many servers, and no problem. */
const FIRST_SERVERS = 7;
const MOST = 60;

/** The commands that fit the text: each word is in one of its texts. A title that starts with it comes first. */
export function find(all: readonly Command[], text: string): readonly Command[] {
  const wanted = text.trim().toLowerCase();
  if (wanted === "") {
    let servers = 0;
    return all.filter(({ group }) => group !== PROBLEMS && (group !== SERVERS || servers++ < FIRST_SERVERS));
  }
  const words = wanted.split(/\s+/);
  const rank = ({ title }: Command) => {
    const at = title.toLowerCase().indexOf(wanted);
    return at === 0 ? 0 : at > 0 ? 1 : 2;
  };
  const fits = all
    .filter(({ title, more, group }) => {
      const own = `${title} ${more ?? ""} ${group}`.toLowerCase();
      return words.every((word) => own.includes(word));
    })
    .sort((a, b) => rank(a) - rank(b));
  const inGroups = [...new Set(fits.map(({ group }) => group))].flatMap((name) => fits.filter(({ group }) => group === name));
  return inGroups.slice(0, MOST);
}
