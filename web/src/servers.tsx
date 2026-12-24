import { For, Show } from "@solidjs/web";
import { createEffect, createMemo, createSignal, onCleanup, untrack } from "solid-js";
import { Lane } from "./drawing";
import { Icon, Sign, type SignName } from "./icon";
import { lane, type LaneData, type LaneOptions, RANGES, windowOf } from "./lane";
import { type Group, groups, now, type Part, row, shared } from "./state";
import { checkedText, clockTime, count, day, midnight, says, title, troubleText, when, WORD } from "./words";

const DAY = 86_400;
/** How long the change of the range takes. */
const ZOOM_MS = 280;
/** A lane is drawn when it is this near to the part that can be seen. */
const NEAR = "200px 0px";
const PHONE = 720;

const [range, setRange] = createSignal(0);
/** The range that is drawn. During a change it lies between two ranges. */
const [zoom, setZoom] = createSignal(0);
const [open, setOpen] = createSignal<ReadonlySet<string>>(new Set<string>());
/** The width of the lanes in pixels, and whether they stand below the words. */
const [size, setSize] = createSignal({ width: 0, phone: false }, { equals: (a, b) => a.width === b.width && a.phone === b.phone });

const calm = matchMedia("(prefers-reduced-motion: reduce)");
let zooming = 0;

function changeRange(to: number): void {
  const from = untrack(zoom);
  setRange(to);
  cancelAnimationFrame(zooming);
  if (calm.matches) {
    setZoom(to);
    return;
  }
  const start = performance.now();
  const step = (time: number) => {
    const part = Math.min(Math.max((time - start) / ZOOM_MS, 0), 1);
    setZoom(part === 1 ? to : from + (to - from) * (1 - (1 - part) ** 2.4));
    if (part < 1) zooming = requestAnimationFrame(step);
  };
  zooming = requestAnimationFrame(step);
}

const view = () => ({ w: size().width, now: now(), ...windowOf(zoom(), now()) });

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

/** The counts of the header. A server that is not read yet is in no count of a state. */
export function Lead() {
  const text = createMemo((): string | undefined => {
    const all = shared();
    if (!all) return "";
    if (all.trouble) return all.trouble.kind === "reading" ? `Reading the record: ${all.trouble.percent}%` : "No state can be shown";
    if (all.names.length === 0) return "No server yet";
    if (all.run) return `Checking ${all.run.begun} of ${all.run.total}`;
    if (sizeOf("clean") < all.names.length) return undefined;
    const today = midnight(now());
    const all_today = all.names.every((name) => (row(name) as { checked?: number | null } | undefined)?.checked! >= today);
    return `No problem found in the ${all_today ? "checks of today" : "last checks"}`;
  });
  const counts = createMemo(() =>
    [
      { signs: ["problem"], n: sizeOf("problem"), words: "with a problem" },
      { signs: ["check_failed", "not_checked"], n: sizeOf("check_failed") + sizeOf("not_checked"), words: "not known" },
      { signs: ["clean"], n: sizeOf("clean"), words: "clean" },
      { signs: ["hidden"], n: sizeOf("waiting"), words: "not read yet" },
    ].filter(({ n }) => n > 0) as { signs: SignName[]; n: number; words: string }[],
  );
  return (
    <p class="lead" role="status">
      <Show when={text() === undefined} fallback={text()}>
        <For each={counts()} keyed={(item) => item.words}>
          {(item) => (
            <span class="count">
              <For each={item().signs}>{(sign) => <Sign name={sign} />}</For>
              {item().n} <span class="count-words">{item().words}</span>
            </span>
          )}
        </For>
      </Show>
    </p>
  );
}

function Strips() {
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
        {(line) => (
          <div class="strip note">
            <p>
              <b>Line {line().toLocaleString("en")} was the newest one of the record and is gone.</b> Seawall takes back
              its newest line when the disk refuses it. A person who can write to the record can remove it too.
            </p>
          </div>
        )}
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
      sub: props.sub && !size().phone,
      daily: range() === 2,
      before: shared()?.whole ? "Not known before the first check" : "Older lines are still being read",
      silence: shared()?.silence ?? undefined,
      ...props.options(),
    });
    // Below the words, the line of now belongs to each lane.
    const at = ((window.now - window.t0) / (window.t1 - window.t0)) * window.w;
    if (size().phone) drawn.push({ is: "path", c: "now", d: `M${Math.round(at * 100) / 100} 0V30` });
    return drawn;
  });
  return (
    <span class="lane-place" ref={place}>
      <Lane width={size().width} height={height()} shapes={shapes} />
    </span>
  );
}

const quietText = () => `No change in ${RANGES[range()]!.long}`;

function PartRow(props: { part: Part }) {
  const items = () => props.part.items;
  return (
    <>
      <div class="row sub">
        <span class="turn" />
        <Sign name={props.part.word} />
        <span class="what">
          {title(props.part)}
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
  const known = () => {
    const now = server();
    return now && !now.never && !now.not_read_yet ? now : undefined;
  };
  const parts = () => known()?.parts ?? [];
  const isOpen = () => parts().length > 0 && open().has(props.name);
  const sign = (): SignName => server()?.word ?? "hidden";
  const turn = () => {
    const next = new Set(open());
    if (!next.delete(props.name)) next.add(props.name);
    setOpen(next);
  };
  const data = createMemo((): LaneData | undefined => {
    const now = server();
    if (!now || now.not_read_yet) return undefined;
    if (now.never) return { pieces: [], marks: [], empty: "Never checked. Nobody knows." };
    return { pieces: now.lane, marks: now.marks };
  });
  const options = () => {
    const now = known();
    if (now?.word === "check_failed" && now.whole && now.since !== null) {
      return { quiet: range() === 0 ? `No answer since ${when(now.since)}` : quietText() };
    }
    return { quiet: quietText() };
  };
  const checking = () => shared()?.run?.checking.includes(props.name);
  return (
    <li>
      <div class="row">
        <Show when={parts().length > 0} fallback={<span class="turn" />}>
          <button
            class="turn"
            type="button"
            aria-expanded={isOpen() ? "true" : "false"}
            aria-label={`${count(parts().length, "problem")} of ${props.name}`}
            onClick={turn}
          >
            <Icon name="unfold" />
          </button>
        </Show>
        <Sign name={sign()} />
        <Name name={props.name} />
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
          {(part) => <PartRow part={part()} />}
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
    first.querySelector<HTMLElement>("button")?.focus({ preventScroll: true });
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

interface Line {
  readonly at: number;
  readonly label: string | undefined;
  readonly midnight: boolean;
}

/** The lines of the hours or days, and which of them have a label. */
function axis(): readonly Line[] {
  const { w, t0, t1, now } = view();
  if (w === 0) return [];
  const span = t1 - t0;
  const days = span < 1.6 * DAY ? 0.25 : span < 14 * DAY ? 1 : span < 24 * DAY ? 3 : 7;
  const nowX = ((now - t0) / span) * w;
  const lines: Line[] = [];
  // Steps of the calendar, so that a day of 23 or 25 hours moves no line.
  const step = new Date(t0 * 1000);
  step.setHours(0, 0, 0, 0);
  for (let i = 0; step.getTime() / 1000 < t1; ) {
    const time = step.getTime() / 1000;
    if (time > t0) {
      const at = ((time - t0) / span) * w;
      const whole = step.getHours() === 0;
      const free = at > 16 && at < w - 18 && Math.abs(at - nowX) > 44 && (w >= 420 || i % 2 === 0);
      lines.push({
        at: Math.round(at * 100) / 100,
        label: free ? (whole ? day(time) : clockTime(time)) : undefined,
        midnight: whole && days < 1,
      });
      i += 1;
    }
    if (days < 1) step.setHours(step.getHours() + 6);
    else step.setDate(step.getDate() + days);
  }
  return lines;
}

/** Moves an element to a place on the axis. The policy of the page allows a style only from a script. */
const moveTo = (at: () => number) => (element: HTMLElement) => {
  createEffect(at, (x) => {
    element.style.transform = `translateX(${x}px)`;
  });
};

function Grid() {
  return (
    <For each={axis()} keyed={false}>
      {(line) => <i class={line().midnight ? "midnight" : undefined} ref={moveTo(() => line().at)} />}
    </For>
  );
}

const nowAt = () => {
  const { w, t0, t1, now } = view();
  return Math.round(((now - t0) / (t1 - t0)) * w * 100) / 100;
};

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
      return () => {
        sizes.disconnect();
        observer?.disconnect();
        observer = undefined;
        cancelAnimationFrame(frame);
      };
    },
  );
  // A row that comes, goes or unfolds moves the groups.
  createEffect(() => [groups(), open()], later);
  const hidden = () => shared()?.trouble !== undefined;
  // The heads and the rows stay when only a count changes.
  const shownGroups = createMemo(() => groups().map(({ group }) => group), {
    equals: (a, b) => a.length === b.length && a.every((group, i) => group === b[i]),
  });
  const namesOf = (group: Group) => groups().find((item) => item.group === group)?.names ?? [];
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
            <For each={axis()} keyed={false}>
              {(line) => (
                <span ref={moveTo(() => line().at)}>
                  <em>{line().label ?? ""}</em>
                </span>
              )}
            </For>
            <b ref={moveTo(nowAt)}>
              <em>{clockTime(now())}</em>
            </b>
          </Show>
        </div>
      </div>
      <div class="scroll" ref={scroll} onScroll={later} tabindex="0" role="region" aria-label="Servers">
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
      </div>
      <Show when={!hidden()}>
        <div class="overlay" aria-hidden="true">
          <Grid />
        </div>
        <div class="overlay up" aria-hidden="true">
          <i class="now-line" ref={moveTo(nowAt)} />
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
function Patterns() {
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
  onCleanup(() => cancelAnimationFrame(zooming));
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
