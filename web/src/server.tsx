import { For, Show } from "@solidjs/web";
import type { Area, Entry, KnownServer, ServerDetail, Source } from "./detail";
import { AdviceText, Fact, FixText, From, History, Term, TimeTerm } from "./facts";
import { Icon, Sign, type SignName } from "./icon";
import { problemHash } from "./places";
import { Title } from "./servers";
import { type Began, Stage, type ThinLane } from "./stage";
import { areaName, count, LEFT, moment, momentOr, OLD_TIME, reasonOf, sinceSource, title, when, whyNot, WORD } from "./words";

const known = (of: ServerDetail) => (of.never || of.not_read_yet ? undefined : of);

/** The state in the header. The word is the one of the last check. */
export function serverState(of: ServerDetail): { readonly sign: SignName; readonly word: string } {
  if (of.not_read_yet) return { sign: "hidden", word: WORD.waiting };
  if (of.never) return { sign: "not_checked", word: WORD.not_checked };
  return { sign: of.word, word: of.left && of.word === "clean" ? "Clean at the last check" : WORD[of.word] };
}

/** The words on the big lane. A state that nobody knows now has none. */
function began(of: KnownServer): Began | undefined {
  const at = of.since?.time;
  if (at === null || at === undefined || of.left || of.clean_but_old) return undefined;
  const n = of.problems.length;
  const what = of.word === "problem" && n > 0 ? count(n, "problem") : WORD[of.word];
  return { text: `${what}, since ${moment(at)}`, at, high: of.word === "clean" };
}

function thin(of: KnownServer): readonly ThinLane[] {
  const parts = [...of.problems, ...of.not_known.failed];
  if (of.problems.length < 2 && of.not_known.failed.length === 0) return [];
  return parts.map((part) => ({ title: title(part), data: { pieces: part.lane, marks: part.marks }, since: part.since?.time ?? null }));
}

/** The first words about a server: a title, a sentence, and where they come from. */
function head(of: KnownServer): readonly [string, string, Source | null] {
  const { count: n, problems, whole_line, name } = of;
  if (whole_line) {
    return [reasonOf(whole_line.reason), "The last complete check gave no state of this server. Nobody knows it now.", whole_line];
  }
  if (of.left) return ["Not known", of.left.undone ? LEFT.undone : LEFT.leaving, of.left];
  if (of.clean_but_old) {
    const time = of.last_run?.time ?? null;
    return [time === null ? "Not known" : `Not checked since ${moment(time)}`, "The last check found no problem. It says nothing about now.", of.last_run];
  }
  switch (of.word) {
    case "problem":
      return [`${count(problems.length, "problem")} on ${name}`, "", of.count];
    case "check_failed":
      return [`${count(n.check_failed, "check")} failed on ${name}`, "Seawall found no problem in the others.", of.count];
    case "not_checked":
      return [`${count(n.not_checked, "check")} not done on ${name}`, "Seawall found no problem in the others.", of.count];
    case "clean":
      return ["No problem found", n.clean === n.all ? `All ${count(n.all, "check")} passed.` : `${n.clean} of ${count(n.all, "check")} passed.`, of.count];
  }
}

/** The word before the title of a check that nobody knows. The title in the library says the good state. A check
 * that failed has its word in `Title`. */
function before(of: Entry): string {
  if (of.left) return "Not known: ";
  return of.word === "check_failed" ? "" : `${WORD.not_checked}: `;
}

/** A check that says nothing about the server, with its reason. */
function Unknown(props: { server: string; of: Entry }) {
  return (
    <Fact
      sign={props.of.word === "check_failed" ? "check_failed" : "not_checked"}
      title={
        <a href={problemHash(props.server, props.of.check)}>
          {before(props.of)}
          <Title of={props.of} />
        </a>
      }
    >
      <Show when={props.of.left} fallback={<>{whyNot(props.of)} <From of={props.of} /></>}>
        {(left) => (
          <>
            {left().undone ? LEFT.undone : LEFT.leaving} <From of={props.of} /> <span class="from">and</span> <From of={left()} />
          </>
        )}
      </Show>
    </Fact>
  );
}

function Unknowns(props: { server: string; name: string; of: readonly Entry[] }) {
  return (
    <Show when={props.of.length > 0}>
      <h4>
        {props.name} <span>{props.of.length}</span>
      </h4>
      <For each={props.of} keyed={(entry) => entry.check}>
        {(entry) => <Unknown server={props.server} of={entry()} />}
      </For>
    </Show>
  );
}

function NotKnown(props: { of: KnownServer }) {
  const parts = () => props.of.not_known;
  const some = () => {
    const { failed, not_checked, not_needed } = parts();
    return props.of.old || props.of.whole_line !== null || failed.length + not_checked.length + not_needed.length > 0;
  };
  const oldRun = () => (props.of.old ? props.of.last_run : null);
  return (
    <Show when={some()}>
      <h3>What Seawall does not know</h3>
      <Show when={props.of.whole_line}>
        {(line) => (
          <Fact sign={line().state === "not_checked" ? "not_checked" : "check_failed"} title="The whole server">
            {reasonOf(line().reason)}, {momentOr(line().time)}. <From of={line()} />
          </Fact>
        )}
      </Show>
      <Show when={oldRun()}>
        {(run) => (
          <Fact sign="not_checked" title="What is true now">
            {run().time === null ? OLD_TIME : `The last complete check is older than 36 hours: ${momentOr(run().time)}.`}{" "}
            <From of={run()} />
          </Fact>
        )}
      </Show>
      <Unknowns server={props.of.name} name="Check failed" of={parts().failed} />
      <Unknowns server={props.of.name} name="Not checked" of={parts().not_checked} />
      <Unknowns server={props.of.name} name="Not checked, not needed" of={parts().not_needed} />
    </Show>
  );
}

/** The counts hold now, and not only at the time of the last check. */
const sure = (of: KnownServer) => !of.old && of.whole_line === null;

function areaText(area: Area, now: boolean): string {
  const parts = [
    area.problem > 0 ? count(area.problem, "problem") : "",
    area.check_failed > 0 ? `${area.check_failed} failed` : "",
    area.not_checked > 0 ? `${area.not_checked} not checked` : "",
    area.clean > 0 ? `${area.clean} passed${now ? "" : " then"}` : "",
  ];
  return parts.filter((part) => part !== "").join(", ");
}

function Areas(props: { of: KnownServer }) {
  return (
    <Show when={props.of.areas.length > 0}>
      <h3>What Seawall looked at</h3>
      <ul class="areas">
        <For each={props.of.areas} keyed={(area) => area.area}>
          {(area) => (
            <li>
              <Sign name={area().sign} />
              <span>{areaName(area().area)}</span>
              <span class="n">
                {areaText(area(), sure(props.of))} <From of={area()} />
              </span>
            </li>
          )}
        </For>
      </ul>
    </Show>
  );
}

function FirstLook(props: { of: Extract<ServerDetail, { never: true }> }) {
  const areas = () => props.of.first_look.areas;
  return (
    <>
      <h2>Never checked</h2>
      <p class="say">
        No complete check of this server is in the record, so Seawall knows nothing about it. <From of={{ from: "none" }} />
      </p>
      <h3>What the first check looks at</h3>
      <Show when={areas()} fallback={<p>Seawall has no profile with the name <bdi>{props.of.address.profile}</bdi>.</p>}>
        {(areas) => (
          <ul class="areas">
            <For each={areas()} keyed={(area) => area.area}>
              {(area) => (
                <li>
                  <span class="no-sign" />
                  <span>{areaName(area().area)}</span>
                  <span class="n">{count(area().checks, "check")}</span>
                </li>
              )}
            </For>
          </ul>
        )}
      </Show>
      <From of={props.of.first_look} />
    </>
  );
}

function Known(props: { of: KnownServer }) {
  const words = () => head(props.of);
  const one = () => (props.of.problems.length === 1 ? props.of.problems[0] : undefined);
  return (
    <>
      <h2>{words()[0]}</h2>
      <p class="say">
        {words()[1]} <From of={words()[2]} />
      </p>
      <Show when={!props.of.left && props.of.fix}>
        {(fix) => (
          <p>
            <FixText of={fix()} />
          </p>
        )}
      </Show>
      <Show when={props.of.problems.length > 0}>
        <ul class="problems">
          <For each={props.of.problems} keyed={(problem) => problem.check}>
            {(problem) => (
              <li>
                <a href={problemHash(props.of.name, problem().check)}>
                  <Sign name="problem" />
                  <span class="problem-title">
                    <span class="sr">Problem: </span>
                    <Title of={problem()} />
                    <Show when={problem().fix}>{(fix) => <FixText of={fix()} />}</Show>
                  </span>
                  <span class="n">
                    <time>{problem().since?.time ? `since ${when(problem().since!.time!)}` : "since: not known"}</time>
                    <span class="from">{sinceSource(problem().since, problem())}</span>
                  </span>
                  <Icon name="go" />
                </a>
              </li>
            )}
          </For>
        </ul>
      </Show>
      <Show when={one() && props.of.only}>
        {(text) => (
          <>
            <h3>What it means</h3>
            <Show when={text().means !== null} fallback={<p>{NO_EXPLANATION}</p>}>
              <p>
                {text().means} {text().why}
              </p>
            </Show>
            <AdviceText of={text()} />
          </>
        )}
      </Show>
      <NotKnown of={props.of} />
      <History of={props.of.history} whole={props.of.whole} />
      <Areas of={props.of} />
    </>
  );
}

export const NO_EXPLANATION = "Seawall has no plain explanation for this check yet.";

/** What the server has, and when Seawall looked. */
function Side(props: { of: ServerDetail }) {
  const address = () => props.of.address;
  const system = (of: KnownServer) => {
    const { text, reason, unread } = of.system;
    if (unread) return "cannot be read now";
    if (text) return text;
    return reason ? `could not be read: ${reason}` : "not known";
  };
  return (
    <aside class="props" aria-label="About this server">
      <dl>
        <Term name="Address">
          <span class="mono">
            <bdi>{address().host}</bdi>, <span class="port">port {address().port}</span>
          </span>
        </Term>
        <Term name="Profile" of={address()}>
          <bdi>{address().profile}</bdi>
        </Term>
        <Show
          when={known(props.of)}
          fallback={<Term name="Last check" of={{ from: "none" }}>{props.of.never ? "never" : "not read yet"}</Term>}
        >
          {(of) => (
            <>
              <Term name="System" of={of().system}>
                <bdi>{system(of())}</bdi>
              </Term>
              <Show when={of().looked} fallback={<Term name="Last check" of={{ from: "none" }}>not known</Term>}>
                {(looked) => <TimeTerm name="Last check" of={looked()} />}
              </Show>
              <Show when={of().tried}>
                {(tried) => (
                  <Term name="Last try" of={tried()}>
                    {momentOr(tried().time)}. {reasonOf(tried().reason)}
                  </Term>
                )}
              </Show>
              <Show when={of().count.all > 0}>
                <Term name="Passed" of={of().count}>
                  {of().count.clean.toLocaleString("en")} of {count(of().count.all, "check")}
                  {sure(of()) ? "" : " then"}
                </Term>
              </Show>
            </>
          )}
        </Show>
      </dl>
      <Show when={known(props.of)?.problems[0]}>
        {(first) => (
          <a class="button" href={problemHash(props.of.name, first().check)}>
            {known(props.of)!.problems.length > 1 ? "See what to do first" : "See what to do"}
          </a>
        )}
      </Show>
    </aside>
  );
}

/** The screen of one server. */
export function Server(props: { of: ServerDetail }) {
  const big = () => {
    const of = props.of;
    if (of.never) return { pieces: [], marks: [], empty: "Never checked. Nobody knows what is wrong here." };
    if (of.not_read_yet) return { pieces: [], marks: [], empty: "Older lines are still being read" };
    return { pieces: of.lane, marks: of.marks };
  };
  const now = () => known(props.of);
  return (
    <>
      <Stage big={big()} began={now() && began(now()!)} thin={now() ? thin(now()!) : []} />
      <div class="two">
        <div class="col">
          <Show when={now()}>{(of) => <Known of={of()} />}</Show>
          <Show when={props.of.never && props.of}>
            {(of) => <FirstLook of={of() as Extract<ServerDetail, { never: true }>} />}
          </Show>
          <Show when={props.of.not_read_yet}>
            <h2>Not read yet</h2>
            <p class="say">
              Older lines are still being read. No state yet. <From of={{ from: "none" }} />
            </p>
          </Show>
        </div>
        <Side of={props.of} />
      </div>
    </>
  );
}
