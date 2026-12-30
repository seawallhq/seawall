import { For, type JSX, Show } from "@solidjs/web";
import { createEffect, createMemo, createRoot, createSignal } from "solid-js";
import { Copy } from "./copy";
import { Sign, type SignName } from "./icon";
import { fixHash, place, RECORD, recordHash, serverHash } from "./places";
import { checkAgain, type Line, press, type RecordAnswer, seenRecord, wholeAnswer } from "./record";
import { TakenBack } from "./servers";
import { now, shared } from "./state";
import { clockTime, count, day, midnight, moment, NO_LINES, troubleText } from "./words";

// The screen of the record: its lines, the newest first, and beside them whether it is whole.

/** How many lines the program gives at once. */
const PART = 100;
const n = (value: number) => value.toLocaleString("en");

const answer = (): RecordAnswer | undefined => {
  const now = seenRecord();
  return now.is === "shown" ? now.answer : undefined;
};
const trouble = () => answer()?.trouble;
/** The break, when the record is broken. */
const broken = () => {
  const now = trouble();
  return now?.kind === "broken" ? now : undefined;
};
const lines = (): readonly Line[] => answer()?.lines ?? [];
const newest = () => place().before === undefined;

/** The words beside the title. */
export function RecordLead() {
  const text = (): string => {
    const now = seenRecord();
    if (now.is === "waiting") return "";
    if (now.is === "silent") return "No line can be shown";
    const { trouble, last, lines, whole, percent } = now.answer;
    if (trouble?.kind === "reading") return `Reading the record: ${trouble.percent}%`;
    if (trouble) return trouble.kind === "broken" && lines && last ? `Ends at line ${n(last.seq)}` : "No line can be shown";
    if (!last || !lines) return "No line yet";
    const [first, end] = [lines.at(-1), lines[0]];
    if (!newest() && first && end) return `Lines ${n(first.seq)} to ${n(end.seq)} of ${n(last.seq)}`;
    return whole ? `${count(last.seq, "line")}, the newest first` : `Older lines: ${percent ?? 0}% checked`;
  };
  return (
    <p class="lead" role="status">
      {text()}
    </p>
  );
}

/** Whether the record is whole, in one word. */
export function RecordState() {
  const state = (): readonly [SignName, string] | undefined => {
    const now = seenRecord();
    if (now.is === "waiting") return undefined;
    if (now.is === "silent") return ["hidden", "Not known"];
    const kind = now.answer.trouble?.kind;
    if (kind === "broken" || kind === "lost") return ["problem", "Broken"];
    return kind === undefined && now.answer.whole ? ["clean", "Complete"] : ["hidden", "Not known"];
  };
  return (
    <Show when={state()}>
      {(state) => (
        <p class="state-word" role="status">
          <Sign name={state()[0]} />
          {state()[1]}
        </p>
      )}
    </Show>
  );
}

// The drawn line. The newest line is on top, so a fix leaves the line below and comes back above. A row with a
// long sentence is higher, so what goes down ends far below, and the row cuts it.

const LINE = 20;
const DOWN = 999;
const BRANCH = 36;
const circle = (x: number, r: number) => `M${x - r} 16a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
const SQUARE = "M15.5 11.5h9v9h-9z";
const BRANCHES = {
  open: `M${LINE} 16 ${BRANCH} 0`,
  on: `M${BRANCH} 0V${DOWN}`,
  kept: `M${BRANCH} ${DOWN}V16`,
  undone: `M${BRANCH} ${DOWN}V32L${LINE} 16`,
};
const SQUARES: Partial<Record<string, string>> = { problem: "b-problem", check_failed: "b-failed", not_checked: "b-unchecked" };

function dot({ mark, state }: Line): readonly [string, string] {
  if (mark === "on") return ["node", circle(BRANCH, 3.5)];
  if (mark === "kept") return ["proof", circle(BRANCH, 6.5)];
  if (mark === "undone") return ["switch", circle(LINE, 4.5)];
  const square = mark === null && state !== null ? SQUARES[state] : undefined;
  return square ? [square, SQUARE] : ["node", circle(LINE, 3.5)];
}

function Drawn(props: { of: Line }) {
  return (
    <svg class="drawn" width="64" height="32" aria-hidden="true">
      <path class="rail" d={`M${LINE} 0V${DOWN}`} />
      <path class="branch" d={props.of.mark ? BRANCHES[props.of.mark] : ""} />
      <path class={dot(props.of)[0]} d={dot(props.of)[1]} />
      <path class="proof-tick" d={props.of.mark === "kept" ? `m${BRANCH - 3} 16.4 2.2 2.2 3.8-4.6` : ""} />
    </svg>
  );
}

/** The line that the person chose last. */
const [chosen, choose] = createSignal(0);
const selected = createRoot(() =>
  createMemo(() => (lines().some(({ seq }) => seq === chosen()) ? chosen() : lines()[0]?.seq)),
);

/** A long name shows its two ends. */
const short = (name: string) => (name.length > 14 ? `${name.slice(0, 5)}…${name.slice(-5)}` : name);

function Row(props: { of: Line; same: boolean }) {
  const on = () => selected() === props.of.seq;
  const target = () => {
    const { server, fix } = props.of;
    if (fix !== null) return fixHash(fix);
    return server !== null && shared()?.names.includes(server) ? serverHash(server) : undefined;
  };
  const inside = () => (
    <>
      <time class={{ same: props.same }}>{props.of.time === null ? "–" : clockTime(props.of.time)}</time>
      <Drawn of={props.of} />
      <span class="no">{n(props.of.seq)}</span>
      <span class="what">
        <Show when={props.of.who !== null}>
          <b>
            <bdi>{props.of.who}</bdi>
          </b>{" "}
        </Show>
        <bdi>{props.of.text}</bdi>
      </span>
      <span class="on-server">
        <Show when={props.of.state}>{(state) => <Sign name={state()} />}</Show>
        <bdi title={props.of.server ?? undefined}>{short(props.of.server ?? "")}</bdi>
      </span>
      <code>{props.of.fingerprint?.match(/.{4}/g)?.join(" ") ?? ""}</code>
    </>
  );
  // Without a fix or a server of the scope file, there is no screen to open.
  return (
    <Show
      when={target()}
      fallback={
        <div class={["row rec", { on: on() }]} tabindex={on() ? "0" : "-1"} onFocus={() => choose(props.of.seq)}>
          {inside()}
        </div>
      }
    >
      {(href) => (
        <a class={["row rec", { on: on() }]} href={href()} tabindex={on() ? "0" : "-1"} onFocus={() => choose(props.of.seq)}>
          {inside()}
        </a>
      )}
    </Show>
  );
}

const dayOf = ({ time }: Line) => (time === null ? 0 : midnight(time));

interface DayRun {
  readonly key: string;
  readonly at: number;
  readonly lines: readonly Line[];
}

/** The lines in the order of the record, cut where the day changes. A day can come twice, because a clock can go
 * back and a time can be missing. The key counts a day from the oldest line, so a new line leaves the other keys as
 * they are, and the line in focus keeps the focus. */
function runsOf(all: readonly Line[]): readonly DayRun[] {
  const runs: { at: number; lines: Line[] }[] = [];
  for (const line of all) {
    const at = dayOf(line);
    const run = runs.at(-1);
    if (run?.at === at) run.lines.push(line);
    else runs.push({ at, lines: [line] });
  }
  const seen = new Map<number, number>();
  const keyed = runs.reverse().map(({ at, lines }) => {
    const nth = (seen.get(at) ?? 0) + 1;
    seen.set(at, nth);
    return { key: `${at}:${nth}`, at, lines };
  });
  return keyed.reverse();
}

function DayHead(props: { at: number }) {
  const name = () => {
    const today = midnight(now());
    if (props.at === today) return "Today ";
    return props.at === midnight(today - 43_200) ? "Yesterday " : "";
  };
  return (
    <div class="day">
      <h2>
        {name()}
        <i>{props.at === 0 ? "Time not known" : day(props.at)}</i>
      </h2>
    </div>
  );
}

/** What stands above the newest line that is shown. */
function Top() {
  const newer = () => {
    const [top] = lines();
    const last = answer()?.last;
    if (newest() || !last) return undefined;
    const next = (top?.seq ?? 0) + PART + 1;
    return next > last.seq ? RECORD.hash : recordHash(next);
  };
  return (
    <Show
      when={newer()}
      fallback={
        <Show when={broken()} fallback={<NextLine />}>
          {(broken) => (
            <>
              <div class="gap">
                <b>{broken().line > 0 ? "The next line does not fit." : "The next file does not fit."}</b>
                <p>Seawall shows nothing after line {n(broken().last_fit ?? 0)}, because nothing after a break can be trusted.</p>
              </div>
              <div class="cut-row">
                <svg width="64" height="26" aria-hidden="true">
                  <path class="rail" d="M20 8v18" />
                  <path class="cut" d="M4-3 10-11 38 9 32 17z" />
                </svg>
                <p>Line {n(broken().last_fit ?? 0)} fits the line before it, and it can still be the changed one</p>
              </div>
            </>
          )}
        </Show>
      }
    >
      {(hash) => (
        <div class="more-lines">
          <a class="link" href={hash()}>
            Newer lines
          </a>
        </div>
      )}
    </Show>
  );
}

const NextLine = () => (
  <div class="next-line">
    <span>now</span>
    <svg width="64" height="34" aria-hidden="true">
      <path class="rail" d="M20 17v17" />
      <path class="tip" d="M15 13a5 5 0 1 0 10 0a5 5 0 1 0-10 0" />
    </svg>
    <p>The next line goes here</p>
  </div>
);

/** What stands below the oldest line that is shown. */
function Bottom() {
  const first = () => lines().at(-1)?.seq ?? place().before ?? 0;
  const older = () => first() - (answer()?.first ?? 0);
  return (
    <Show when={first() > 1}>
      <div class="more-lines">
        <svg width="64" height="40" aria-hidden="true">
          <path class="rail old" d="M20 0v40" />
        </svg>
        <Show
          when={older() > 0}
          fallback={<p>Older lines are still being read: {wholeAnswer()?.percent ?? 0}% of the record is checked</p>}
        >
          <a class="link" href={recordHash(first())}>
            Older lines
          </a>
        </Show>
      </div>
    </Show>
  );
}

function Lines() {
  const days = createMemo(() => runsOf(lines()));
  const same = (line: Line) => {
    const all = lines();
    const before = all[all.findIndex(({ seq }) => seq === line.seq) - 1];
    return before !== undefined && before.time !== null && line.time !== null && dayOf(before) === dayOf(line) && clockTime(before.time) === clockTime(line.time);
  };
  return (
    <>
      <Top />
      <For each={days()} keyed={(run) => run.key}>
        {(run) => (
          <section>
            <DayHead at={run().at} />
            <For each={run().lines} keyed={(line) => line.seq}>
              {(line) => <Row of={line()} same={same(line())} />}
            </For>
          </section>
        )}
      </For>
      <Bottom />
    </>
  );
}

/** Why there is no line. */
function noLines(): string {
  const now = seenRecord();
  if (now.is === "waiting") return "";
  if (now.is === "silent") return NO_LINES.silent;
  const { trouble, lines, last, whole, percent } = now.answer;
  switch (trouble?.kind) {
    case undefined:
      if (!last || !lines) return NO_LINES.empty;
      return whole ? NO_LINES.no_such : `Older lines are still being read: ${percent ?? 0}% of the record is checked.`;
    case "broken":
      if (trouble.before === "none_fits") return NO_LINES.none_fits;
      if (trouble.before === "not_read") return NO_LINES.not_read;
      if (trouble.before === "read") return NO_LINES.not_now;
      return `Seawall looks for the first line that does not fit: ${trouble.percent ?? 0}% of the record is read.`;
    case "reading":
      return `Seawall checks the record: ${trouble.percent}%. No line is shown before each one is checked.`;
    case "lost":
      return NO_LINES.lost;
    default:
      return NO_LINES.trouble;
  }
}

/** A step that a person does in the terminal. */
function Step(props: { title: string; says?: JSX.Element; command: string }) {
  return (
    <li>
      <b>{props.title}</b>
      <Show when={props.says}>
        <p>{props.says}</p>
      </Show>
      <Copy text={props.command} label={props.title} />
    </li>
  );
}

const PRESSED = {
  none: "",
  asked: "Seawall reads the record again.",
  read: "Seawall read the record again.",
  lost: "Seawall gave no answer. Try it again.",
};

/** The button that reads the record again, or how far that read is. */
function Again() {
  const reads = (): number | undefined => {
    const now = answer();
    if (now?.trouble?.kind === "reading") return now.trouble.percent;
    return now && !now.trouble && !now.whole ? (now.percent ?? 0) : undefined;
  };
  return (
    <>
      <Show
        when={reads() === undefined}
        fallback={<p class="reads">Seawall checks the record: {reads()}%</p>}
      >
        <button class="again" type="button" onClick={() => void checkAgain()}>
          Check the whole record again
        </button>
      </Show>
      <p class="said" role="status">
        {PRESSED[press()]}
      </p>
    </>
  );
}

function Complete(props: { of: RecordAnswer }) {
  const read = () => (props.of.checked ? ` Seawall read all of them ${moment(props.of.checked)}, and each new one since then.` : "");
  return (
    <>
      <Show
        when={props.of.last}
        fallback={
          <>
            <h2 class="big">The record has no line yet</h2>
            <p class="say">The first check writes the first line. If the record had lines before, somebody removed them.</p>
          </>
        }
      >
        {(last) => (
          <>
            <Show
              when={props.of.whole}
              fallback={
                <>
                  <h2 class="big">The newest lines fit</h2>
                  <p class="say">Seawall still reads the older ones. It says that the record is complete only after it read every line.</p>
                </>
              }
            >
              <h2 class="big">The record is complete</h2>
              <p class="say">
                {last().seq === 1 ? "Its one line fits." : `All ${n(last().seq)} lines fit.`}
                {read()}
              </p>
            </Show>
            <p>
              Each line holds the fingerprint of the line before it. If somebody changes an old line, the next one does not
              fit any more.
            </p>
            <Again />
            <h3>Last fingerprint</h3>
            <Copy text={last().fingerprint} label="Last fingerprint" />
            <p>
              Keep it on another machine. Only a fingerprint that is kept elsewhere shows that somebody cut the end of the
              record, or wrote a whole new one.
            </p>
            <h3>Check without this page</h3>
            <ol class="by-hand">
              <Step
                title="Make a copy"
                says="The folder must be a new one."
                command="seawall evidence export seawall-record-copy"
              />
              <Step
                title="Write its last fingerprint to a file"
                says="This file is the anchor. It belongs to this copy only, because the record grows. Keep the copy and the anchor, and keep the anchor on another machine."
                command="seawall evidence anchor seawall-anchor --record seawall-record-copy"
              />
              <Step
                title="Check the copy"
                says="The script is in the source of Seawall, and needs only Python."
                command="python3 scripts/verify_chain.py --anchor seawall-anchor seawall-record-copy"
              />
            </ol>
          </>
        )}
      </Show>
    </>
  );
}

function Broken(props: { of: NonNullable<ReturnType<typeof broken>> }) {
  const last = () => (props.of.before === "read" ? props.of.last_fit : undefined);
  return (
    <>
      <h2 class="big">{props.of.line > 0 ? `Broken at line ${n(props.of.line)} of ${props.of.file ?? "a file"}` : "The record is broken"}</h2>
      <p class="say">
        <bdi>{props.of.reason}</bdi>.
      </p>
      <Show when={last()}>
        {(last) => (
          <p>
            The lines before line {n(last())} fit. Line {n(last())} fits the line before it, but an edited line shows only
            at the line after it. So line {n(last())} itself can be the changed one.
          </p>
        )}
      </Show>
      <p>
        Somebody or something changed, removed or damaged a line. Seawall cannot tell who, or whether it was an accident.
        It shows no state and takes no approval. Your servers keep running as they are.
      </p>
      <h3>What to do</h3>
      <ol class="by-hand">
        <Step title="See the damaged line" says="This checks the record without this page." command="seawall evidence verify" />
        <Step
          title="Stop Seawall and keep the damaged record"
          says="Do not delete it. It can be evidence. The time in the new name keeps it apart from an earlier one."
          command={
            "sudo systemctl stop seawall-gatewayd.service\nsudo mv /var/lib/seawall/record \\\n  /var/lib/seawall/record-damaged-$(date +%F-%H%M%S)"
          }
        />
        <Step
          title="On each server: is a change still open?"
          says={
            'The answer "none" means that nothing is open. An id is a change that is still open, or a fix that was kept, which stays on the list. The server undoes an open change with a timer by itself within an hour, so look again then. Settle each id that is still open before you go on: "Recovery at start" in docs/agents.md says how. Do not run reverse for every id, because it also takes back a fix that was kept.'
          }
          command="sudo /usr/local/sbin/seawall-helper inspect pending"
        />
        <Step
          title="Start with a new record"
          says='The gateway then knows nothing of the old record. If somebody stopped it with "seawall stop", it accepts fixes again, so stop it once more. It also loses the approved check files and the tokens of the domains.'
          command="sudo systemctl start seawall-gatewayd.service"
        />
        <Step
          title="Check your servers again"
          says={'The gateway needs some time to start. If the answer has "cannot connect", wait some seconds and run the command again.'}
          command="seawall check"
        />
        <Step
          title="Start this page again"
          says="Press Ctrl-C in the terminal of seawall web first. This page knows the old record and does not take a new one."
          command="seawall web"
        />
      </ol>
      <h3>If the damage is repaired</h3>
      <p>A repaired record shows here only after a new check. A new record needs a new start of seawall web.</p>
      <Again />
    </>
  );
}

function Lost(props: { line: number }) {
  return (
    <>
      <h2 class="big">Line {n(props.line)} of the record is gone</h2>
      <p class="say">The lines that are there fit. But this page knew line {n(props.line)}, and it is not there any more, or is another one.</p>
      <p>
        Somebody cut the end of the record or put another record in its place. Seawall shows no state and takes no
        approval. Your servers keep running as they are.
      </p>
      <h3>What to do</h3>
      <ol class="by-hand">
        <Step
          title="See what the record holds now"
          says="It compares the lines with each other, so it can say that all of them fit."
          command="seawall evidence verify"
        />
      </ol>
      <p>
        Find out who changed the record before you start seawall web again. A new start knows nothing of the lost line, and
        shows the record as complete.
      </p>
      <h3>If the old record is back</h3>
      <Again />
    </>
  );
}

function Side() {
  const other = () => {
    const now = trouble();
    return now && now.kind !== "broken" && now.kind !== "lost" ? now : undefined;
  };
  const lost = () => {
    const now = trouble();
    return now?.kind === "lost" ? now.line : undefined;
  };
  return (
    <>
      <Show when={wholeAnswer()}>{(answer) => <Complete of={answer()} />}</Show>
      <Show when={broken()}>{(broken) => <Broken of={broken()} />}</Show>
      <Show when={lost()}>{(line) => <Lost line={line()} />}</Show>
      <Show when={other()}>
        {(other) => (
          <>
            <h2 class="big">{other().kind === "reading" ? "Seawall reads the record" : "Nobody knows how the record is"}</h2>
            <p class="say">
              <bdi>{troubleText(other())?.join(" ") ?? "It says whether the record is whole after it read every line."}</bdi>
            </p>
            <Show when={other().kind === "reading"}>
              <Again />
            </Show>
          </>
        )}
      </Show>
      <Show when={seenRecord().is === "silent"}>
        <h2 class="big">Nobody knows how the record is</h2>
        <p class="say">{NO_LINES.silent}</p>
      </Show>
    </>
  );
}

/** The lines of the record, and what it means. */
export function RecordScreen() {
  let wrap!: HTMLDivElement;
  let mark!: HTMLElement;
  // The mark on the scale stands beside the chosen line.
  const point = () => {
    const row = wrap.querySelector(".rec.on")?.getBoundingClientRect();
    const all = wrap.getBoundingClientRect();
    const at = row ? row.top - all.top + row.height / 2 : -9;
    mark.style.transform = `translateY(${Math.min(at, all.height + 9)}px)`;
  };
  createEffect(() => [selected(), lines()], point);
  const bad = () => broken() !== undefined || trouble()?.kind === "lost";
  return (
    <>
      <Show when={wholeAnswer()?.taken_back}>{(line) => <TakenBack line={line()} />}</Show>
      <div class={["record", { bad: bad() }]} ref={wrap}>
        <div class="scale" aria-hidden="true">
          <i ref={mark} />
        </div>
        <div class="scroll" role="region" aria-label="Lines of the record" onScroll={point}>
          <Show
            when={lines().length > 0}
            fallback={
              <p class="no-lines" role="status">
                {noLines()}
              </p>
            }
          >
            <Lines />
          </Show>
        </div>
        <aside class="props" aria-label="How the record is">
          <Side />
        </aside>
      </div>
    </>
  );
}
