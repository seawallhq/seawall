import { For, Show } from "@solidjs/web";
import { createEffect, createMemo, createSignal, flush } from "solid-js";
import { Lane } from "./drawing";
import { Icon, Keys, Sign, type SignName } from "./icon";
import { lane, type LaneData, type LaneOptions, RANGES, type Word } from "./lane";
import {
  filter,
  known as knownOf,
  namesOf,
  narrowed,
  open,
  rowKey,
  scrolled,
  search,
  select,
  selected,
  setFilter,
  setSearch,
  shownGroups as narrowGroups,
  toggleFilter,
  unfold,
} from "./list";
import { placeOf, problemHash, RECORD, serverHash } from "./places";
import { axis, changeRange, laneView, moveTo, nowAt, range } from "./range";
import { type Group, groups, now, type Part, row, shared } from "./state";
import { checkedText, clockTime, day, laneWords, midnight, says, type TitleOf, titleParts, troubleText, when, WORD } from "./words";

/** A lane is drawn when it is this near to the part that can be seen. */
const NEAR = "200px 0px";
const PHONE = 720;

/** The width of the lanes in pixels, and whether they stand below the words. */
const [size, setSize] = createSignal({ width: 0, phone: false }, { equals: (a, b) => a.width === b.width && a.phone === b.phone });

const view = () => laneView(size().width);

/** Peek has the whole width, and the list lies behind it. */
export const peekCovers = () => document.querySelector("main")?.inert === true;

/** Gives the focus to the selected row, or to the title when there is none. The list scrolls until the row is
 * free, except after a change that the person did not make. */
export function focusRow(scroll = true): void {
  flush();
  const link = document.querySelector<HTMLElement>(".row.on a");
  if (link && scroll) reveal(link.closest<HTMLElement>(".row")!);
  const target = peekCovers() ? ".peek h2" : "main h1";
  const next = peekCovers() || !link ? document.querySelector<HTMLElement>(target) : link;
  next?.focus({ preventScroll: true });
}

/** Gives the focus to the row when a change took away what had it. */
export function keepFocus(): void {
  if (document.activeElement === null || document.activeElement === document.body) focusRow(false);
}

/** Scrolls until no head at the edges hides the row. */
function reveal(row: HTMLElement): void {
  const scroll = row.closest<HTMLElement>(".scroll")!;
  pin(scroll);
  let above = 0;
  let below = 0;
  for (const head of scroll.querySelectorAll<HTMLElement>(".head")) {
    const before = head.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING;
    if (before) above = Math.max(above, parseFloat(head.style.top) + HEAD);
    else if (head.classList.contains("pin")) below = Math.max(below, parseFloat(head.style.bottom) + HEAD);
  }
  const top = row.offsetTop - above;
  const bottom = row.offsetTop + row.offsetHeight + below - scroll.clientHeight;
  if (scroll.scrollTop > top) scroll.scrollTop = top;
  else if (scroll.scrollTop < bottom) scroll.scrollTop = bottom;
  scrolled.top = scroll.scrollTop;
}

export function RangeButtons() {
  return (
    <Show when={shared() && !shared()?.trouble && shared()!.names.length > 0}>
      <div class="seg" role="group" aria-label="Time range">
        <For each={RANGES}>
          {(item, index) => (
            <button type="button" aria-pressed={range() === index() ? "true" : "false"} onClick={() => changeRange(index())}>
              <span aria-hidden="true">{item.label}</span>
              <span class="sr">{item.long}</span>
            </button>
          )}
        </For>
      </div>
    </Show>
  );
}

const sizeOf = (group: Group) => groups().find((item) => item.group === group)?.names.length ?? 0;

/** The states that a count stands for, as buttons. "Not read yet" is no state, so nothing filters by it. */
const COUNTS: readonly { readonly words: string; readonly of: readonly Word[] }[] = [
  { words: "with a problem", of: ["problem"] },
  { words: "not known", of: ["check_failed", "not_checked"] },
  { words: "clean", of: ["clean"] },
];

/** The counts of the header. A server that is not read yet is in no count of a state. */
export function Lead() {
  const text = createMemo((): string | undefined => {
    const all = shared();
    if (!all) return "";
    if (all.trouble) return all.trouble.kind === "reading" ? `Reading the record: ${all.trouble.percent}%` : "No state can be shown";
    if (all.names.length === 0) return "No server yet";
    if (all.run) return `Checking ${all.run.begun} of ${all.run.total}`;
    if (narrowed()) {
      const shown = narrowGroups().reduce((sum, { names }) => sum + names.length, 0);
      return `${shown.toLocaleString("en")} of ${all.names.length.toLocaleString("en")} shown`;
    }
    if (sizeOf("clean") < all.names.length) return undefined;
    const today = midnight(now());
    const all_today = all.names.every((name) => (row(name) as { checked?: number | null } | undefined)?.checked! >= today);
    return `No problem found in the ${all_today ? "checks of today" : "last checks"}`;
  });
  const counts = createMemo(() =>
    COUNTS.map(({ words, of }) => ({ words, of, n: of.reduce((sum, word) => sum + sizeOf(word), 0) })).filter(({ n }) => n > 0),
  );
  const only = (of: readonly Word[]) => {
    setFilter(new Set(of));
    focusRow();
  };
  return (
    <p class="lead" role="status">
      <Show when={text() === undefined} fallback={text()}>
        <For each={counts()} keyed={(item) => item.words}>
          {(item) => (
            <button class="count" type="button" title="Show only these" onClick={() => only(item().of)}>
              <For each={item().of}>{(sign) => <Sign name={sign} />}</For>
              {item().n} <span class="count-words">{item().words}</span>
            </button>
          )}
        </For>
        <Show when={sizeOf("waiting") > 0}>
          <span class="count">
            <Sign name="hidden" />
            {sizeOf("waiting")} <span class="count-words">not read yet</span>
          </span>
        </Show>
      </Show>
    </p>
  );
}

/** The search and the filter in the header. */
export function Narrow(props: { onFilter: () => void }) {
  const states = () => shared() && !shared()!.trouble;
  let chips!: HTMLDivElement;
  const remove = (word: Word, event: MouseEvent) => {
    const at = [...chips.children].indexOf(event.currentTarget as Element);
    toggleFilter(word);
    flush();
    const next = chips.children[Math.min(at, chips.children.length - 1)] as HTMLElement | undefined;
    if (next) next.focus();
    else focusRow();
  };
  const onKeyDown = (event: KeyboardEvent & { currentTarget: HTMLInputElement }) => {
    if (event.isComposing) return;
    const { key } = event;
    if (key === "Escape") setSearch("");
    else if (key !== "Enter" && key !== "ArrowDown") return;
    event.preventDefault();
    flush();
    const first = narrowGroups()[0]?.names[0];
    // The field stays when nothing fits, so that the person can write another word.
    if (key !== "Escape" && first === undefined) return;
    if (key !== "Escape") select(first);
    focusRow();
  };
  return (
    <>
      <div class="chips" ref={chips}>
        <For each={[...filter()]}>
          {(word) => (
            <button class="chip" type="button" aria-label={`Remove the filter ${WORD[word]}`} onClick={(event) => remove(word, event)}>
              <Sign name={word} />
              <span class="chip-word">{WORD[word]}</span>
              <Icon name="close" />
            </button>
          )}
        </For>
      </div>
      <label class={["search", { has: search() !== "" }]}>
        <Icon name="search" />
        <input
          type="text"
          placeholder="Search"
          aria-label="Search the servers"
          autocomplete="off"
          spellcheck="false"
          value={search()}
          onInput={(event) => setSearch(event.currentTarget.value)}
          onKeyDown={onKeyDown}
        />
        <Keys of={["/"]} />
      </label>
      <Show when={states()}>
        <button class="tb filter" type="button" aria-haspopup="menu" onClick={() => props.onFilter()}>
          <Icon name="filter" />
          <span class="tb-word">Filter</span>
          <Keys of={["F"]} />
        </button>
      </Show>
    </>
  );
}

/** The newest line is gone. Nothing else shows that, so the note stays. */
export function TakenBack(props: { line: number }) {
  return (
    <div class="strip note">
      <p>
        <b>Line {props.line.toLocaleString("en")} was the newest one of the record and is gone.</b> Seawall takes back its
        newest line when the disk refuses it. A person who can write to the record can remove it too.
      </p>
    </div>
  );
}

export function Strips() {
  /** The record screen has the steps for these two. */
  const steps = () => ["broken", "lost"].includes(shared()?.trouble?.kind ?? "");
  const trouble = createMemo(() => {
    const now = shared()?.trouble;
    return now && troubleText(now);
  });
  const silence = () => shared()?.silence;
  const since = () => {
    const time = silence()?.since;
    if (time === null || time === undefined) return "";
    return time >= midnight(now()) ? ` since ${clockTime(time)}` : ` since ${day(time)}, ${clockTime(time)}`;
  };
  return (
    <>
      <Show when={trouble()}>
        {(text) => (
          <div class="strip bad" role="alert">
            <Sign name="problem" />
            <p>
              <b>{text()[0]}</b> <bdi>{text()[1]}</bdi>
            </p>
            <Show when={steps()}>
              <a class="link" href={RECORD.hash}>
                See what to do
              </a>
            </Show>
          </div>
        )}
      </Show>
      <Show when={!trouble() && silence()}>
        <div class="strip dead" role="alert">
          <svg class="void-sign" width="26" height="26" aria-hidden="true">
            <rect class="void" width="26" height="26" />
          </svg>
          <p>
            <b>Seawall does not answer{since()}.</b> You see what it knew then. Your servers keep running. If a fix
            runs, its server still undoes it by itself.
          </p>
          <pre tabindex="0" aria-label="The command that starts Seawall">
            sudo systemctl start seawall-gatewayd.service
          </pre>
        </div>
      </Show>
      <Show when={!trouble() && shared()?.taken_back}>
        {(line) => <TakenBack line={line()} />}
      </Show>
    </>
  );
}

/** A long name shows its two ends. The whole name stays for a screen reader. */
function Name(props: { name: string }) {
  return (
    <Show when={props.name.length > 18} fallback={<b>{props.name}</b>}>
      <b>
        <span aria-hidden="true">
          {props.name.slice(0, 9)}…{props.name.slice(-8)}
        </span>
        <span class="sr">{props.name}</span>
      </b>
    </Show>
  );
}

let observer: IntersectionObserver | undefined;
const near = new WeakMap<Element, (seen: boolean) => void>();

/** Draws the lane of a row while the row is near the part that can be seen. */
function RowLane(props: { data: () => LaneData | undefined; sub?: boolean; options: () => Partial<LaneOptions> }) {
  const [seen, setSeen] = createSignal(false);
  let place!: HTMLSpanElement;
  createEffect(
    () => {},
    () => {
      near.set(place, setSeen);
      observer?.observe(place);
      return () => observer?.unobserve(place);
    },
  );
  const height = () => (size().phone ? 30 : props.sub ? 28 : 32);
  const shapes = createMemo(() => {
    const data = props.data();
    const window = view();
    if (!seen() || !data || window.w === 0) return [];
    const drawn = lane(data, {
      ...window,
      size: props.sub && !size().phone ? "sub" : "row",
      ...props.options(),
    });
    // Below the words, the line of now belongs to each lane.
    if (size().phone) drawn.push({ is: "path", c: "now", d: `M${nowAt(window)} 0V30` });
    return drawn;
  });
  return (
    <span class="lane-place" ref={place}>
      <Lane width={size().width} height={height()} shapes={shapes} />
    </span>
  );
}

/** A title of a check. The item in it is text of the server. */
export function Title(props: { of: TitleOf }) {
  const parts = () => titleParts(props.of);
  return (
    <>
      {parts()[0]}
      <Show when={parts()[1] !== undefined}>
        <bdi>{parts()[1]}</bdi>
        {parts()[2]}
      </Show>
    </>
  );
}

function PartRow(props: { server: string; part: Part }) {
  const items = () => props.part.items;
  const on = () => selected() === rowKey(props.server, props.part.check);
  return (
    <>
      <div class={["row sub", { on: on() }]}>
        <span class="turn" />
        <Sign name={props.part.word} />
        <span class="what">
          <a href={problemHash(props.server, props.part.check)} tabindex={on() ? "0" : "-1"}>
            <Title of={props.part} />
          </a>
          <Show when={props.part.fix}>
            {(fix) => <span class="fix-text">Fix {fix()}, not checked since</span>}
          </Show>
        </span>
        <time>{props.part.since === null ? "" : `since ${when(props.part.since)}`}</time>
        <RowLane
          sub
          data={() => ({ pieces: props.part.lane, marks: props.part.marks })}
          options={() => ({})}
        />
      </div>
      <Show when={items().length > 0 || props.part.reason !== null}>
        <div class="items">
          <Show when={props.part.reason !== null}>
            <span>
              Reason: <bdi>{props.part.reason}</bdi>
            </span>
          </Show>
          <For each={items()} keyed={false}>
            {(item) => <bdi class="item">{item()}</bdi>}
          </For>
          <Show when={props.part.more_items > 0}>
            <span>and {props.part.more_items.toLocaleString("en")} more</span>
          </Show>
        </div>
      </Show>
    </>
  );
}

function ServerRow(props: { name: string }) {
  const server = createMemo(() => row(props.name));
  const known = () => knownOf(server());
  const on = () => selected() === props.name;
  const parts = () => known()?.parts ?? [];
  const isOpen = () => parts().length > 0 && open().has(props.name);
  const sign = (): SignName => server()?.word ?? "hidden";
  const turn = () => {
    select(props.name);
    unfold(props.name, !open().has(props.name));
  };
  const data = createMemo((): LaneData | undefined => {
    const now = server();
    if (!now || now.not_read_yet) return undefined;
    if (now.never) return { pieces: [], marks: [], empty: "Never checked. Nobody knows." };
    return { pieces: now.lane, marks: now.marks };
  });
  const options = () => {
    const now = known();
    return now ? laneWords(now, range()) : {};
  };
  const checking = () => shared()?.run?.checking.includes(props.name);
  return (
    <li>
      <div class={["row", { on: on() }]}>
        <Show when={parts().length > 0} fallback={<span class="turn" />}>
          <button
            class="turn"
            type="button"
            tabindex="-1"
            aria-expanded={isOpen() ? "true" : "false"}
            aria-label={`Details of ${props.name}`}
            onClick={turn}
          >
            <Icon name="unfold" />
          </button>
        </Show>
        <Sign name={sign()} />
        <a class="name" href={serverHash(props.name)} tabindex={on() ? "0" : "-1"}>
          <Name name={props.name} />
        </a>
        <span class="what">
          <span class="sr">{server()?.word ? `${WORD[server()!.word!]}: ` : ""}</span>
          <bdi>{says(server())}</bdi>
          <Show when={known()?.old && known()?.word !== "not_checked"}>
            <span class="old">The last complete check is old</span>
          </Show>
        </span>
        <time class={checking() ? "hot" : undefined}>{checkedText(server())}</time>
        <RowLane data={data} options={options} />
      </div>
      <Show when={isOpen()}>
        <For each={parts()} keyed={(part) => part.check}>
          {(part) => <PartRow server={props.name} part={part()} />}
        </For>
      </Show>
    </li>
  );
}

const PINNED: readonly Group[] = ["check_failed", "not_checked"];

/** The head of a group. The ones of servers that nobody knows about never leave the screen. */
function Head(props: { group: Group; names: readonly string[] }) {
  const pinned = () => PINNED.includes(props.group);
  const names = () => {
    const more = props.names.length - 3;
    return props.names.slice(0, 3).join(", ") + (more > 0 ? ` and ${more} more` : "");
  };
  const inside = () => (
    <>
      <Sign name={props.group === "waiting" ? "hidden" : props.group} />
      <h2>{WORD[props.group]}</h2>
      <span>{props.names.length}</span>
    </>
  );
  const jump = (event: MouseEvent) => {
    const head = (event.currentTarget as HTMLElement).closest(".head")!;
    const scroll = head.closest(".scroll")!;
    const list = head.nextElementSibling as HTMLElement;
    const first = list.querySelector<HTMLElement>("li")!;
    scroll.scrollTop = first.offsetTop - 3 * HEAD;
    select(props.names[0]);
    focusRow();
  };
  return (
    <div class={["head", { pin: pinned() }]}>
      {inside()}
      <Show when={pinned()}>
        <Icon name="go" />
        <button class="jump" type="button" aria-label={`Go to ${WORD[props.group]}`} onClick={jump}>
          <span class="jump-names">{names()}</span>
        </button>
      </Show>
      <i class="head-lane">
        <Show when={props.group !== "hidden"}>
          <Grid />
        </Show>
      </i>
    </div>
  );
}

const HEAD = 30;

/** Keeps the pinned heads at the edges: below while their group is below, above when it is above. */
function pin(scroll: HTMLElement): void {
  const heads = [...scroll.querySelectorAll<HTMLElement>(".head")];
  const pinned = heads.filter((head) => head.classList.contains("pin"));
  const top = scroll.scrollTop;
  const height = scroll.clientHeight;
  // First every read, then every write, so that the browser lays the page out once.
  const natural = pinned.map((head) => (head.nextElementSibling as HTMLElement).querySelector("li")!.offsetTop - HEAD);
  const last = pinned.length > 0 ? heads.indexOf(pinned[pinned.length - 1]!) : -1;
  pinned.forEach((head, i) => {
    const below = (pinned.length - 1 - i) * HEAD;
    head.style.top = `${i * HEAD}px`;
    head.style.bottom = `${below}px`;
    head.classList.toggle("below", natural[i]! > top + height - HEAD - below);
    head.classList.toggle("above", natural[i]! < top + i * HEAD - 1);
  });
  heads.forEach((head, i) => {
    if (!pinned.includes(head)) head.style.top = i > last ? `${pinned.length * HEAD}px` : "0px";
  });
}

function Grid() {
  return (
    <For each={axis(view())} keyed={false}>
      {(line) => <i class={line().midnight ? "midnight" : undefined} ref={moveTo(() => line().at)} />}
    </For>
  );
}

function Table() {
  let table!: HTMLDivElement;
  let scroll!: HTMLDivElement;
  let frame = 0;
  const later = () => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => pin(scroll));
  };
  const measure = () => {
    const inner = scroll.clientWidth;
    const phone = innerWidth < PHONE;
    const width = phone ? inner - 32 : Math.round(inner * 0.44);
    table.style.setProperty("--lane-px", `${width}px`);
    table.style.setProperty("--scroll-px", `${scroll.offsetWidth - inner}px`);
    setSize({ width, phone });
    later();
  };
  createEffect(
    () => {},
    () => {
      observer = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) near.get(entry.target)?.(entry.isIntersecting);
        },
        { root: scroll, rootMargin: NEAR },
      );
      for (const place of scroll.querySelectorAll(".lane-place")) observer.observe(place);
      const sizes = new ResizeObserver(measure);
      sizes.observe(scroll);
      measure();
      scroll.scrollTop = scrolled.top;
      return () => {
        sizes.disconnect();
        observer?.disconnect();
        observer = undefined;
        cancelAnimationFrame(frame);
      };
    },
  );
  // A row that comes, goes or unfolds moves the groups.
  createEffect(() => [narrowGroups(), open()], later);
  const hidden = () => shared()?.trouble !== undefined;
  // The heads and the rows stay when only a count changes.
  const shownGroups = createMemo(() => narrowGroups().map(({ group }) => group), {
    equals: (a, b) => a.length === b.length && a.every((group, i) => group === b[i]),
  });
  const onScroll = () => {
    scrolled.top = scroll.scrollTop;
    later();
  };
  // The row that has the focus is the selected one, also after a click or Tab.
  const onFocusIn = (event: FocusEvent) => {
    const link = (event.target as Element).closest<HTMLAnchorElement>(".row a");
    const of = link && placeOf(link.hash).of;
    if (of) select(rowKey(of.server, of.check));
  };
  return (
    <div class={["table", { hidden: hidden() }]} ref={table}>
      <div class="axis" aria-hidden="true">
        <div class="columns">
          <span>Name</span>
          <span>Main problem</span>
          <span>Checked</span>
        </div>
        <div class="axis-lane">
          <Show when={!hidden()}>
            <For each={axis(view())} keyed={false}>
              {(line) => (
                <span ref={moveTo(() => line().at)}>
                  <em>{line().label ?? ""}</em>
                </span>
              )}
            </For>
            <b ref={moveTo(() => nowAt(view()))}>
              <em>{clockTime(now())}</em>
            </b>
          </Show>
        </div>
      </div>
      <div class="scroll" ref={scroll} onScroll={onScroll} onFocusIn={onFocusIn} role="region" aria-label="Servers">
        <For each={shownGroups()}>
          {(group) => (
            <section>
              <Head group={group} names={namesOf(group)} />
              <ul>
                <For each={namesOf(group)}>{(name) => <ServerRow name={name} />}</For>
              </ul>
            </section>
          )}
        </For>
        <Show when={shownGroups().length === 0}>
          <div class="none">
            <p>
              <b>No server fits this filter.</b>
            </p>
            <p>
              Press <kbd>Esc</kbd> to see all servers again.
            </p>
          </div>
        </Show>
      </div>
      <Show when={!hidden()}>
        <div class="overlay" aria-hidden="true">
          <Grid />
        </div>
        <div class="overlay up" aria-hidden="true">
          <i class="now-line" ref={moveTo(() => nowAt(view()))} />
        </div>
      </Show>
    </div>
  );
}

const SAMPLE = "M4.6 8a3.4 3.4 0 1 0 6.8 0a3.4 3.4 0 1 0-6.8 0M28.6 8a3.4 3.4 0 1 0 6.8 0a3.4 3.4 0 1 0-6.8 0";

/** How to read a lane. */
function Legend() {
  return (
    <div class="legend" role="note" aria-label="How to read a line">
      <span>
        <svg width="40" height="16" aria-hidden="true">
          <path class="l-clean" d="M0 8h40" />
          <path class="dot" d={SAMPLE} />
        </svg>
        Clean, a dot is a check
      </span>
      <span>
        <svg width="30" height="16" aria-hidden="true">
          <rect class="b-problem" x=".5" y="3.5" width="29" height="9" />
          <path class="tick tick-problem" d="M15 3v10" />
        </svg>
        Problem
      </span>
      <span>
        <svg width="32" height="16" aria-hidden="true">
          <rect class="void between" y="2" width="32" height="12" />
        </svg>
        Not known, between checks
      </span>
      <span>
        <svg width="36" height="16" aria-hidden="true">
          <rect class="b-gap" x=".5" y="3.5" width="35" height="9" />
          <rect class="b-failed" x=".5" y="3.5" width="9" height="9" />
          <path class="b-cross" d="m3 6 4 4m0-4-4 4" />
        </svg>
        Check failed
      </span>
      <span>
        <svg width="30" height="16" aria-hidden="true">
          <rect class="b-unchecked" x=".5" y="3.5" width="29" height="9" />
        </svg>
        Not checked
      </span>
      <span>
        <svg width="28" height="16" aria-hidden="true">
          <path class="l-try" d="M2 13 11 4h5l9 9" />
          <circle class="switch" cx="16" cy="4" r="3.3" />
        </svg>
        Fix undone
      </span>
      <span>
        <svg width="26" height="16" aria-hidden="true">
          <path class="l-clean" d="M4 12l8-8h14" />
          <circle class="switch" cx="4" cy="12" r="3.3" />
        </svg>
        Fix kept
      </span>
    </div>
  );
}

/** The two hatches of the lanes. */
export function Patterns() {
  return (
    <svg class="sr" aria-hidden="true">
      <defs>
        <pattern id="hatch-failed" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <path class="hatch-failed" d="M0 0v5" />
        </pattern>
        <pattern id="hatch-void" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <path class="hatch-void" d="M0 0v7" />
        </pattern>
      </defs>
    </svg>
  );
}

/** The list of servers with their lanes. */
export function Servers() {
  const some = () => (shared()?.names.length ?? 0) > 0;
  return (
    <>
      <Patterns />
      <Strips />
      <Show when={some()}>
        <Table />
      </Show>
      <Show when={shared() && !shared()!.trouble && !some()}>
        <div class="empty">
          <p>
            <b>Seawall knows no server yet</b>
          </p>
          <p>
            Write the first one into the scope file, /etc/seawall/scope.toml. It comes to this page a few seconds later.
          </p>
        </div>
      </Show>
      <Show when={some() && !shared()?.trouble}>
        <Legend />
      </Show>
    </>
  );
}
