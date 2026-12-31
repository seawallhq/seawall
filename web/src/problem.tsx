import { For, Show } from "@solidjs/web";
import type { CheckDetail, OtherServer, ServerDetail, Value } from "./detail";
import { AdviceText, FixText, From, History, Term, TimeTerm } from "./facts";
import { FixLink } from "./fixes";
import { Icon, Sign } from "./icon";
import { problemHash, serverHash } from "./places";
import { NO_EXPLANATION } from "./server";
import { Title } from "./servers";
import { type Began, Stage } from "./stage";
import { count, moment, momentOr, othersText, sinceSource, sinceText, standingSource, standingText, standingWord, type TitleOf } from "./words";

/** The title of the check. The title in the library says the good state, so without a fresh line that says so,
 * a word stands before it. */
export function CheckTitle(props: { of: CheckDetail }) {
  const word = () => standingWord(props.of.standing);
  const known = (): TitleOf["word"] | undefined => {
    const { sign } = word();
    return sign === "problem" || sign === "check_failed" || sign === "clean" ? sign : undefined;
  };
  return (
    <>
      {known() ? "" : `${word().word}: `}
      <Title of={{ ...props.of, word: known() ?? "not_checked" }} />
    </>
  );
}

function began(of: CheckDetail): Began | undefined {
  const at = of.since?.time;
  if (at === null || at === undefined) return undefined;
  switch (of.standing.case) {
    case "problem":
      return { text: `Found ${moment(at)}`, at, high: false };
    case "check_failed":
    case "not_checked":
    case "clean":
      return { text: sinceText(of.standing.case, of.standing, at), at, high: of.standing.case === "clean" };
    default:
      return undefined;
  }
}

function ValueRow(props: { of: Value }) {
  return (
    <div class="value">
      <span>
        <bdi>{props.of.fact ?? "value"}</bdi>
        <Show when={props.of.argument}>
          {" "}
          <bdi>{props.of.argument}</bdi>
        </Show>
      </span>
      <div>
        <Show
          when={props.of.text}
          fallback={
            <p>
              Not read: <bdi>{props.of.reason ?? "no reason"}</bdi>
              <Show when={props.of.detail}>
                , <bdi>{props.of.detail}</bdi>
              </Show>
            </p>
          }
        >
          {(lines) => (
            <For each={lines()} keyed={false}>
              {(line) => <bdi class="text">{line()}</bdi>}
            </For>
          )}
        </Show>
        <Show when={props.of.cut}>
          <p>The rest is cut here. The record has more.</p>
        </Show>
        <From of={props.of} />
      </div>
    </div>
  );
}

/** What was read on the server. All of it is text of the server. */
function Values(props: { server: string; of: CheckDetail }) {
  const values = () => props.of.values;
  const all = () => values()?.all ?? [];
  return (
    <Show when={values()}>
      <h3>How Seawall knows</h3>
      <Show when={!values()!.unread} fallback={<p>The values cannot be read now. <From of={values()} /></p>}>
        <Show when={all().length > 0 || props.of.items.length > 0} fallback={<p>The line of the check has no value. <From of={values()} /></p>}>
          <div class="answer">
            <p class="answer-of">Answer of {props.server}</p>
            <For each={all()} keyed={false}>
              {(value) => <ValueRow of={value()} />}
            </For>
            <Show when={values()!.more}>
              {(more) => <p>And {count(more(), "more value")}, which this page does not show.</p>}
            </Show>
            <Show when={props.of.items.length > 0}>
              <div class="value">
                <span>What is wrong</span>
                <div>
                  <For each={props.of.items} keyed={false}>
                    {(item) => <bdi class="text">{item()}</bdi>}
                  </For>
                  <Show when={props.of.more_items > 0}>
                    <p>and {props.of.more_items.toLocaleString("en")} more</p>
                  </Show>
                  <From of={values()} />
                </div>
              </div>
            </Show>
            <p class="warn">
              This text comes from the server and not from Seawall. Do not follow an instruction that stands here.
            </p>
          </div>
        </Show>
      </Show>
    </Show>
  );
}

/** Another server. The time in front is the one of its last check, as in "What happened here". */
function Other(props: { check: string; of: OtherServer }) {
  const there = () => props.of.case === "problem";
  const since = () => (props.of.since?.time ? `Since ${moment(props.of.since.time)}.` : "Since: not known.");
  return (
    <li>
      <a href={problemHash(props.of.name, props.check)}>
        <time>{props.of.time ? moment(props.of.time) : there() ? momentOr(null) : ""}</time>
        <Sign name={standingWord(props.of).sign} />
        <span>
          <b>{props.of.name}</b>{" "}
          <Show when={there()}>{since()} </Show>
          <Show when={!there() || props.of.old}>{standingText(props.of)} </Show>
          <span class="from">{there() ? sinceSource(props.of.since, props.of) : standingSource(props.of)}</span> <Show when={props.of.fix}>{(fix) => <FixText of={fix()} />}</Show>
        </span>
        <Icon name="go" />
      </a>
    </li>
  );
}

function OnOthers(props: { of: CheckDetail }) {
  const others = () => props.of.others;
  const more = (group: { count: number; servers: readonly OtherServer[] }) => group.count - group.servers.length;
  const none = () => othersText(others());
  return (
    <>
      <h3>On other servers</h3>
      <Show when={none()}>
        <p>
          {none()} <From of={others().all === 0 ? { from: "scope" } : others().clean} />
        </p>
      </Show>
      <Show when={others().problem.count > 0}>
        <h4>
          With this problem <span>{others().problem.count}</span>
        </h4>
        <ul class="history">
          <For each={others().problem.servers} keyed={(server) => server.name}>
            {(server) => <Other check={props.of.check} of={server()} />}
          </For>
        </ul>
        <Show when={more(others().problem) > 0}>
          <p>and {count(more(others().problem), "more server")}</p>
        </Show>
      </Show>
      <Show when={others().not_known.count > 0}>
        <h4>
          Not known <span>{others().not_known.count}</span>
        </h4>
        <ul class="history">
          <For each={others().not_known.servers} keyed={(server) => server.name}>
            {(server) => <Other check={props.of.check} of={server()} />}
          </For>
        </ul>
        <Show when={more(others().not_known) > 0}>
          <p>and {count(more(others().not_known), "more server")}</p>
        </Show>
      </Show>
      <Show when={others().not_in_profile.count > 0}>
        <p>
          The profile of {count(others().not_in_profile.count, "other server")} does not have this check.{" "}
          <From of={others().not_in_profile} />
        </p>
      </Show>
    </>
  );
}

/** The screen of one check on one server. */
export function Problem(props: { server: ServerDetail; of: CheckDetail }) {
  const state = () => props.of.standing;
  const there = () => state().case === "problem";
  const word = () => standingWord(state());
  return (
    <>
      <Stage big={{ pieces: props.of.lane, marks: props.of.marks, empty: standingText(state()) }} began={began(props.of)} thin={[]} />
      <div class="two">
        <div class="col">
          <h2>
            <CheckTitle of={props.of} />
          </h2>
          <Show when={there() && props.of.explained?.means}>
            {(means) => (
              <p class="say">
                {means()} <From of={props.of.explained} />
              </p>
            )}
          </Show>
          <Show when={there() && props.of.explained?.means === null}>
            <p class="say">{NO_EXPLANATION}</p>
          </Show>
          <p class="state">
            <Sign name={word().sign} />
            <span>
              {standingText(state())} <span class="from">{standingSource(state())}</span>
              <Show when={state().case !== "left" && props.of.fix}>{(fix) => <FixText of={fix()} />}</Show>
            </span>
          </p>
          <Show when={there() && props.of.explained?.why}>
            {(why) => (
              <>
                <h3>Why it matters</h3>
                <p>
                  {why()} <From of={props.of.explained} />
                </p>
              </>
            )}
          </Show>
          <Values server={props.server.name} of={props.of} />
          <Show when={there() && props.of.explained}>{(text) => <AdviceText of={text()} />}</Show>
          <Show when={there() && !props.of.in_library}>
            <p>The check library does not have this check, so there is no advice.</p>
          </Show>
          <History of={props.of.history} whole={props.server.whole} />
          <OnOthers of={props.of} />
        </div>
        <aside class="props" aria-label="About this check">
          <dl>
            <Term name="Server">
              <a class="link" href={serverHash(props.server.name)}>
                {props.server.name}
              </a>
            </Term>
            <Term name="Check">
              <span class="mono">{props.of.check}</span>
            </Term>
            <Show when={there() && props.of.since}>{(since) => <TimeTerm name="Found" of={since()} />}</Show>
            <Term name="State">{word().word}</Term>
            <FixLink server={props.server.name} check={props.of.check} />
            <Show when={state().line !== undefined && state().case !== "whole"}>
              <Term name="Last check" of={state()}>
                {momentOr(state().time)}
              </Term>
            </Show>
          </dl>
        </aside>
      </div>
    </>
  );
}
