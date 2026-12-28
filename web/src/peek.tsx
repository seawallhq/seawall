import { For, Show } from "@solidjs/web";
import { createEffect, createMemo, createSignal } from "solid-js";
import { seen } from "./detail";
import { Lane } from "./drawing";
import { Icon, Keys, Sign, type SignName } from "./icon";
import { closePeek, hashOf } from "./keys";
import { lane, type LaneData, RANGES, type Shape } from "./lane";
import { known, ofRow, peeked, setPeek } from "./list";
import { problemHash } from "./places";
import { laneView, nowAt, range } from "./range";
import { NO_EXPLANATION, systemText } from "./server";
import { focusRow, Title } from "./servers";
import { type Part, row, shared } from "./state";
import { count, FIX, laneWords, momentOr, NO_ANSWER, says, standingText, troubleText, when, WORD } from "./words";

// Peek: the selected row in some more words, over the page. The state, the lane and the problems come from the row.
// Only the facts below them come from a question to the program.

const LANE_HEIGHT = 96;

const narrow = matchMedia("(max-width: 719px)");
const [covers, setCovers] = createSignal(narrow.matches);
narrow.addEventListener("change", () => setCovers(narrow.matches));

/** Peek takes the whole width, so nobody can use the page behind it. */
export const peekHides = () => covers() && peeked() !== undefined;

const text = (c: string, x: number, text: string): Shape => ({ is: "text", c, x, y: 88, text });

function PeekLane(props: { data: LaneData; words: ReturnType<typeof laneWords> }) {
  const [width, setWidth] = createSignal(0);
  let place!: HTMLDivElement;
  createEffect(
    () => {},
    () => {
      const measure = () => setWidth(place.clientWidth);
      const sizes = new ResizeObserver(measure);
      sizes.observe(place);
      measure();
      return () => sizes.disconnect();
    },
  );
  const shapes = createMemo((): Shape[] => {
    const view = laneView(width());
    if (view.w === 0) return [];
    const x = nowAt(view);
    return [
      ...lane(props.data, { ...view, size: "peek", ...props.words }),
      { is: "path", c: "now", d: `M${x} 0V${LANE_HEIGHT}` },
      text("peek-time", 16, `${RANGES[range()]!.long} ago`),
      text("peek-time at-end", x - 6, "now"),
    ];
  });
  return (
    <div class="peek-lane" ref={place}>
      <Lane width={width()} height={LANE_HEIGHT} shapes={shapes} />
    </div>
  );
}

/** The answer of the program about the row, or nothing before it is there. */
const answer = () => {
  const now = seen();
  return now.is === "shown" ? now.detail : undefined;
};

/** Why there is no answer, when there is none to wait for. */
function NoAnswer() {
  const why = () => {
    const now = seen();
    if (now.is === "silent" || now.is === "unknown") return NO_ANSWER[now.is];
    return now.is === "trouble" ? troubleText(now.trouble)?.join(" ") : undefined;
  };
  return <Show when={why()}>{(why) => <p><bdi>{why()}</bdi></p>}</Show>;
}

function ServerText(props: { name: string }) {
  const server = () => row(props.name);
  const now = () => known(server());
  const parts = () => now()?.parts ?? [];
  const problems = () => (now()?.word === "problem" ? now()!.count.problem : 0);
  /** A fix that no line below names. */
  const fix = () => {
    const kind = problems() > 0 ? now()!.fix : null;
    return kind && parts().every((part) => part.fix !== kind) ? FIX[kind] : undefined;
  };
  const facts = () => {
    const of = answer();
    if (!of) return undefined;
    const now = of.never || of.not_read_yet ? undefined : of;
    const checked = of.never ? "never" : of.not_read_yet ? "not read yet" : of.looked ? momentOr(of.looked.time) : "not known";
    return { host: of.address.host, port: of.address.port, system: now && systemText(now), checked };
  };
  return (
    <>
      <h3>{problems() > 0 ? count(problems(), "problem") : <bdi>{says(server())}</bdi>}</h3>
      <Show when={fix()}>{(fix) => <p>{fix()}</p>}</Show>
      <Show when={now()?.old && now()?.word !== "not_checked"}>
        <p>The last complete check is old</p>
      </Show>
      <Show when={parts().length > 0}>
        <ul class="peek-parts">
          <For each={parts()} keyed={(part) => part.check}>
            {(part) => (
              <li>
                <a href={problemHash(props.name, part().check)}>
                  <Sign name={part().word} />
                  <span>
                    <Title of={part()} />
                    <Show when={part().fix}>{(fix) => <span class="fix-text">{FIX[fix()]}</span>}</Show>
                  </span>
                  <time>{since(part())}</time>
                </a>
              </li>
            )}
          </For>
        </ul>
      </Show>
      <NoAnswer />
      <Show when={facts()}>
        {(facts) => (
          <dl>
            <div>
              <dt>Address</dt>
              <dd class="mono">
                <bdi>{facts().host}</bdi>, <span class="port">port {facts().port}</span>
              </dd>
            </div>
            <Show when={facts().system}>
              {(system) => (
                <div>
                  <dt>System</dt>
                  <dd>
                    <bdi>{system()}</bdi>
                  </dd>
                </div>
              )}
            </Show>
            <div>
              <dt>Last check</dt>
              <dd>{facts().checked}</dd>
            </div>
          </dl>
        )}
      </Show>
    </>
  );
}

const since = (part: Part) => (part.since === null ? "" : `since ${when(part.since)}`);

function PartText(props: { part: Part }) {
  const problem = () => answer()?.problem;
  const there = () => problem()?.standing.case === "problem";
  return (
    <>
      <h3>
        <Title of={props.part} />
      </h3>
      <Show when={props.part.fix}>{(fix) => <p>{FIX[fix()]}</p>}</Show>
      <NoAnswer />
      <Show when={problem()}>
        {(problem) => (
          <Show when={there()} fallback={<p>{standingText(problem().standing)}</p>}>
            <Show when={problem().in_library} fallback={<p>The check library does not have this check, so there is no advice.</p>}>
              <p>{problem().explained?.means ?? NO_EXPLANATION}</p>
              <Show when={problem().explained?.why}>
                {(why) => (
                  <>
                    <h4>Why it matters</h4>
                    <p>{why()}</p>
                  </>
                )}
              </Show>
            </Show>
          </Show>
        )}
      </Show>
    </>
  );
}

function Card(props: { row: string }) {
  const { server: name, check } = ofRow(props.row);
  const server = () => row(name);
  const part = () => known(server())?.parts.find((part) => part.check === check);
  const hidden = () => shared()?.trouble !== undefined;
  const sign = (): SignName => part()?.word ?? server()?.word ?? "hidden";
  const state = () => {
    const now = part();
    if (now) return since(now) || WORD[now.word];
    return hidden() ? WORD.hidden : WORD[server()?.word ?? "waiting"];
  };
  const data = (): LaneData | undefined => {
    const now = part();
    if (now) return { pieces: now.lane, marks: now.marks };
    const all = known(server());
    if (all) return { pieces: all.lane, marks: all.marks };
    if (server()?.never) return { pieces: [], marks: [], empty: "Never checked. Nobody knows." };
    return undefined;
  };
  const words = () => {
    const all = known(server());
    return all && !part() ? laneWords(all, range()) : {};
  };
  return (
    <>
      <header>
        <Sign name={sign()} />
        <h2 tabindex="-1">{name}</h2>
        <span class="peek-state">{state()}</span>
        <button class="ib" type="button" aria-label="Close" title="Close  Space" onClick={closePeek}>
          <Icon name="close" />
        </button>
      </header>
      <Show when={data()}>{(data) => <PeekLane data={data()} words={words()} />}</Show>
      <div class="peek-text">
        <Show when={!hidden()} fallback={<p>{says(undefined)}</p>}>
          <Show when={part()} fallback={<ServerText name={name} />}>
            {(part) => <PartText part={part()} />}
          </Show>
        </Show>
      </div>
      <footer>
        <a class="button" href={hashOf(props.row)}>
          Open <kbd aria-hidden="true">↵</kbd>
        </a>
        <span class="peek-keys" aria-hidden="true">
          <Keys of={["J", "K"]} /> next, <Keys of={["Space"]} /> close
        </span>
      </footer>
    </>
  );
}

/** Closes peek when the focus goes to a control that lies under it. A row has its left end free. */
function onFocusIn(event: FocusEvent): void {
  const peek = document.querySelector(".peek");
  const target = event.target as Element;
  if (!peek || target.closest(".peek, dialog, .row")) return;
  const own = target.getBoundingClientRect();
  const { left, top, bottom } = peek.getBoundingClientRect();
  // A title has the focus only for a screen reader, and nobody can use it.
  if (own.right > left && own.bottom > top && own.top < bottom && !target.matches("h1")) setPeek(false);
}

export function Peek() {
  createEffect(
    () => {},
    () => {
      document.addEventListener("focusin", onFocusIn);
      return () => document.removeEventListener("focusin", onFocusIn);
    },
  );
  // The focus stays on the row while the row can be seen. Over the whole width, it goes to the title of peek.
  createEffect(
    () => (peeked() === undefined ? "closed" : covers() ? "over" : "beside"),
    (now) => {
      if (now !== "closed") focusRow();
    },
  );
  return (
    <Show when={peeked() !== undefined}>
      <aside class="peek" aria-label="Peek">
        {/* Another row is another text, from its top. */}
        <Show when={peeked()} keyed>
          {(row) => <Card row={row} />}
        </Show>
      </aside>
    </Show>
  );
}
