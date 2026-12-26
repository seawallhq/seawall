import { For, type JSX, Show } from "@solidjs/web";
import type { Advice, Explained, Fix, FixEvent, History as Parts, Looks, Point, Source } from "./detail";
import { Sign, type SignName } from "./icon";
import { FIX, looksText, momentOr, sourceText, stretchText } from "./words";

// The parts that the screens of one server and of one check have in common.

/** The line of the record that a fact stands on. */
export function From(props: { of: Source | null | undefined }) {
  return <Show when={props.of}>{(of) => <span class="from">{sourceText(of())}</span>}</Show>;
}

/** A row of the list at the side. */
export function Term(props: { name: string; of?: Source | null; children: JSX.Element }) {
  return (
    <div>
      <dt>{props.name}</dt>
      <dd>
        {props.children}
        <From of={props.of} />
      </dd>
    </div>
  );
}

export const TimeTerm = (props: { name: string; of: Point }) => (
  <Term name={props.name} of={props.of}>
    {momentOr(props.of.time)}
  </Term>
);

/** The text about the last fix since the last check. */
export function FixText(props: { of: Fix }) {
  return (
    <span class="fix-text">
      {FIX[props.of.kind]}. <From of={props.of} />
    </span>
  );
}

/** A fact with a sign: what it says, and why. */
export function Fact(props: { sign: SignName; title: JSX.Element; children?: JSX.Element }) {
  return (
    <div class="fact">
      <Sign name={props.sign} />
      <div>
        <b>{props.title}</b>
        <p>{props.children}</p>
      </div>
    </div>
  );
}

/** What a person can do, in the words of the check library. Only an order gets numbers. */
export function AdviceText(props: { of: Explained }) {
  const above = () => props.of.advice.filter((part) => part.as === "text");
  const below = () => props.of.advice.filter((part) => part.as !== "text");
  const mark = (part: Advice) => (part.as === "step" ? `${part.number}` : "–");
  return (
    <>
      <h3>What you can do</h3>
      <Show when={above().length > 0}>
        <p>
          {above()
            .map(({ text }) => text)
            .join(" ")}
        </p>
      </Show>
      <Show when={below().length > 0}>
        <ul class="advice">
          <For each={below()} keyed={false}>
            {(part) => (
              <li>
                <span class="mark" aria-hidden={part().as === "step" ? undefined : "true"}>
                  {mark(part())}
                </span>
                <span>{part().text}</span>
              </li>
            )}
          </For>
        </ul>
      </Show>
      <From of={props.of} />
    </>
  );
}

const isFix = (part: Looks | FixEvent): part is FixEvent => part.fix !== undefined;

/** What happened to a server or to one check on it, the newest first. */
export function History(props: { of: Parts; whole: boolean }) {
  return (
    <>
      <h3>What happened here</h3>
      <Show when={props.of.parts.length > 0} fallback={<p>No check of it is in the record.</p>}>
        <ul class="history">
          <For each={props.of.parts} keyed={false}>
            {(part) => {
              const looks = () => {
                const now = part();
                return isFix(now) ? undefined : now;
              };
              const fix = () => {
                const now = part();
                return isFix(now) ? now : undefined;
              };
              return (
                <li>
                  <time>{momentOr(fix()?.time ?? looks()?.last.time)}</time>
                  <Show when={looks()} fallback={<span class="no-sign" />}>
                    {(now) => <Sign name={now().word} />}
                  </Show>
                  <span>
                    <Show when={looks()}>
                      {(now) => (
                        <>
                          {looksText(now())}
                          <Show when={now().checks > 1}>, since {momentOr(now().first.time)}</Show>{" "}
                          <span class="from">{stretchText(now().first, now().last)}</span>
                        </>
                      )}
                    </Show>
                    <Show when={fix()}>
                      {(now) => (
                        <>
                          <b>Fix {now().fix}</b> {now().title ?? now().check} <From of={now()} />
                        </>
                      )}
                    </Show>
                  </span>
                </li>
              );
            }}
          </For>
        </ul>
      </Show>
      <Show when={props.of.older > 0}>
        <p>{props.of.older.toLocaleString("en")} older ones are not shown.</p>
      </Show>
      <Show when={!props.whole}>
        <p>Older lines are still being read, so the start can be missing.</p>
      </Show>
    </>
  );
}
