import { createMemo, createRoot, createSignal, untrack } from "solid-js";
import type { Word } from "./lane";
import { place, SERVERS } from "./places";
import { session } from "./session";
import { type Group, groups, type Known, row, type Row, shared } from "./state";
import { title, WORD } from "./words";

// What the person chose in the list of servers: the selected row, the open rows, the search, the filter and
// peek. It lives here and not in the list, so that it is still there after a look at another screen. Nothing of
// it is saved.

/** A row of the list: a server, or a check below it. A name and a check never hold a slash. */
export type RowKey = string;
export const rowKey = (server: string, check?: string): RowKey => (check === undefined ? server : `${server}/${check}`);
export function ofRow(key: RowKey): { readonly server: string; readonly check?: string } {
  const [server = "", check] = key.split("/");
  return check === undefined ? { server } : { server, check };
}

const [open, setOpen] = createSignal<ReadonlySet<string>>(new Set<string>());
/** The servers whose checks are unfolded. */
export { open };

const [search, setSearch] = createSignal("");
export { search, setSearch };

const [chosenFilter, setFilter] = createSignal<ReadonlySet<Word>>(new Set<Word>());
/** The states that the list shows, or none for all. A trouble hides every state, so it also stops the filter:
 * the rows that stay would tell their state. */
export const filter = (): ReadonlySet<Word> => (shared()?.trouble ? new Set<Word>() : chosenFilter());
export { setFilter };

/** The last row that a person chose. It can be off the screen. */
const [chosen, select] = createSignal<RowKey | undefined>(undefined);
export { select };

const [peek, setPeek] = createSignal(false);
export { setPeek };

/** Where the list was scrolled to. */
export const scrolled = { top: 0 };

/** The server when its state is known, or nothing. */
export function known(server: Row | undefined): Known | undefined {
  return server && !server.never && !server.not_read_yet ? server : undefined;
}
export const partsOf = (name: string) => known(row(name))?.parts ?? [];

/** The name, the word of the state and the titles of the problems. Without a state, only the name is left. */
function textOf(name: string): string {
  const server = row(name);
  const word = server ? WORD[server.word ?? "waiting"] : "";
  const problems = partsOf(name).filter((part) => part.word === "problem");
  return [name, word, ...problems.map(title)].join(" ").toLowerCase();
}

const made = createRoot(() => {
  const shown = createMemo(() => {
    const text = search().trim().toLowerCase();
    const words = filter();
    return groups()
      .filter(({ group }) => words.size === 0 || words.has(group as Word))
      .map(({ group, names }) => ({ group, names: text === "" ? names : names.filter((name) => textOf(name).includes(text)) }))
      .filter(({ names }) => names.length > 0);
  });
  const rows = createMemo((): readonly RowKey[] =>
    shown().flatMap(({ names }) =>
      names.flatMap((name) => [name, ...(open().has(name) ? partsOf(name).map((part) => rowKey(name, part.check)) : [])]),
    ),
  );
  // When the chosen row is not there, its server takes its place, and without that the first row.
  const selected = createMemo((): RowKey | undefined => {
    const all = rows();
    const last = chosen();
    if (last === undefined || all.includes(last)) return last ?? all[0];
    const { server } = ofRow(last);
    return all.includes(server) ? server : all[0];
  });
  const peeked = createMemo(() => (peek() && place() === SERVERS && session().is === "open" ? selected() : undefined));
  // After a change of the place or the end of the session, peek does not come back by itself.
  const left = createMemo(() => peek() && peeked() === undefined);
  return { shown, rows, selected, peeked, left };
});

/** The groups with the servers that fit the search and the filter. */
export const shownGroups = made.shown;
export const namesOf = (group: Group) => shownGroups().find((item) => item.group === group)?.names ?? [];
/** The rows on the screen, in their order. */
export const rows = made.rows;
export const selected = made.selected;
/** The row that peek shows, or nothing when peek is closed. */
export const peeked = made.peeked;
/** Peek was closed by something else than the person. */
export const peekLeft = made.left;

/** A search or a filter holds rows back. */
export const narrowed = () => search().trim() !== "" || filter().size > 0;

export function clear(): void {
  setSearch("");
  setFilter(new Set<Word>());
}

export function toggleFilter(word: Word): void {
  setFilter((now) => {
    const next = new Set(now);
    if (!next.delete(word)) next.add(word);
    return next;
  });
}

/** Unfolds or folds the checks of a server. */
export function unfold(server: string, to: boolean): void {
  if (untrack(open).has(server) === to) return;
  const next = new Set(untrack(open));
  if (to) next.add(server);
  else next.delete(server);
  setOpen(next);
}
