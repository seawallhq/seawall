import { For, type JSX, Show } from "@solidjs/web";
import { createEffect, createMemo } from "solid-js";
import { Copy } from "./copy";
import type { FixDetail } from "./detail";
import { Lane } from "./drawing";
import { From, Term, TimeTerm } from "./facts";
import { FIX_STAGE_HEIGHT, fixStage } from "./fixstage";
import { caption, delayWords, FIX_WORDS, fixFor, GROUP_GLYPHS, groupName, healthText, largeWord, NOT_ASKED, rowText, undoneBy } from "./fixwords";
import { Glyph, Keys, Sign } from "./icon";
import { hasRole, isApprover, openPanel, Panel, panel, panelOf, PANEL_TITLES, PutBack, UndoCommand } from "./panel";
import { fixHash, placeBefore, problemHash, serverHash } from "./places";
import { widthOf } from "./stage";
import { FIX_GROUPS, fixes, type FixGroup, shared } from "./state";
import { count, momentOr, when } from "./words";

// The fixes, for reading: the list, and one fix. The record decides each state, and the page adds none.

/** The words beside the title. */
export function FixesLead() {
  const text = () => {
    const all = shared();
    if (!all) return "";
    if (all.trouble) return all.trouble.kind === "reading" ? `Reading the record: ${all.trouble.percent}%` : "No state can be shown";
    const waiting = fixes().filter(({ group }) => group === "waits").length;
    if (waiting > 0) return `${waiting} ${waiting === 1 ? "waits" : "wait"} for ${isApprover() ? "you" : "an approver"}`;
    return "Each one is one change on one server";
  };
  return (
    <p class="lead" role="status">
      {text()}
    </p>
  );
}

function Group(props: { group: FixGroup }) {
  const rows = () => fixes().filter(({ group }) => group === props.group);
  return (
    <section>
      <div class="head">
        <Glyph name={GROUP_GLYPHS[props.group]} />
        <h2>{groupName(props.group, isApprover())}</h2>
        <span>{rows().length}</span>
      </div>
      <ul>
        <For each={rows()} keyed={(row) => row.id}>
          {(row) => (
            <li>
              <a class="row fix-row" href={fixHash(row().id)}>
                <Glyph name={FIX_WORDS[row().state][2]} />
                <span class="name">
                  <bdi>{row().server}</bdi>
                </span>
                <span class="what">
                  {fixFor(row())}
                  <Show when={rowText(row())}>{(text) => <span class="fix-text">{text()}</span>}</Show>
                </span>
                <time>{row().time === null ? "not known" : when(row().time!)}</time>
              </a>
            </li>
          )}
        </For>
      </ul>
    </section>
  );
}

/** The list of fixes by group. */
export function Fixes() {
  let list!: HTMLDivElement;
  const groups = createMemo(() => FIX_GROUPS.filter((name) => fixes().some(({ group }) => group === name)), {
    equals: (a, b) => a.join() === b.join(),
  });
  // On the way back from a fix, its row gets the focus, unless the person has gone on already.
  createEffect(
    () => {},
    () => {
      const from = placeBefore();
      if (from?.fix === undefined || !document.activeElement?.matches("main h1")) return;
      [...list.querySelectorAll("a")].find((link) => link.hash === from.hash)?.focus();
    },
  );
  return (
    <div class="fixes scroll" ref={list} role="region" aria-label="Fixes">
      <For each={groups()}>{(group) => <Group group={group} />}</For>
      <Show when={shared()?.fixes && groups().length === 0}>
        <div class="none">
          <p>
            <b>No fix is in the record yet</b>
          </p>
          <p>A fix begins with a plan that somebody asks for in the terminal.</p>
        </div>
      </Show>
      <Show when={shared()?.fixes?.older}>
        {(older) => <p class="after">{count(older(), "older fix", "older fixes")} with an end are not shown here. The record has them.</p>}
      </Show>
      <Show when={shared()?.fixes && !shared()?.whole}>
        <p class="after">Older lines are still being read, so an older fix can be missing.</p>
      </Show>
    </div>
  );
}

function FixStage(props: { of: FixDetail }) {
  let stage!: HTMLElement;
  const width = widthOf(() => stage);
  const shapes = createMemo(() => (width() === 0 ? [] : fixStage(props.of, width())));
  const words = () => caption(props.of, hasRole());
  return (
    <section class="stage way" aria-label="The way of this fix" ref={stage}>
      <Lane width={width()} height={FIX_STAGE_HEIGHT} shapes={shapes} />
      <div class="caption">
        <p class={["large", { dim: props.of.state === "waiting" }]}>{largeWord(props.of)}</p>
        <div>
          <b>
            <bdi>{words()[0]}</bdi>
          </b>
          <p>
            <bdi>{words()[1]}</bdi>
          </p>
        </div>
      </div>
    </section>
  );
}

const ProblemLink = (props: { of: FixDetail }) => (
  <Show when={props.of.in_scope}>
    <p>
      <a class="link" href={problemHash(props.of.server, props.of.check)}>
        Go to the problem
      </a>
      , which has the steps by hand.
    </p>
  </Show>
);

function Health(props: { of: FixDetail }) {
  return (
    <Show when={props.of.health.length > 0}>
      <h3>What Seawall tested after the change</h3>
      <For each={props.of.health} keyed={false}>
        {(check) => (
          <div class="fact">
            <Sign name={check().passed ? "clean" : "check_failed"} />
            <div>
              <b>
                <bdi>{healthText(check())}</bdi>
              </b>
              <p>
                {check().passed ? "Passed" : "Not passed"}
                <Show when={check().reason}>
                  {(reason) => (
                    <>
                      , <bdi>{reason()}</bdi>
                    </>
                  )}
                </Show>
                <Show when={check().item}>
                  {(item) => (
                    <>
                      , <bdi>{item()}</bdi>
                    </>
                  )}
                </Show>
                . <From of={check()} />
              </p>
            </div>
          </div>
        )}
      </For>
    </Show>
  );
}

function Do(props: { title: string; children: JSX.Element }) {
  return (
    <li>
      <b>{props.title}</b>
      {props.children}
    </li>
  );
}

const SettleCommand = (props: { server: string }) => (
  <>
    <Copy text={`seawall fix settle ${props.server}`} label="Find out how it ended" />
    <p>
      It looks for the end. It never applies a fix, and it never undoes one. If the end is still not known, its answer
      says what to repair, or how long to wait.
    </p>
  </>
);

/** The condition for each start of the gateway. A person reads it before the command. */
const WholeRecord = () => (
  <p>
    <b>Never restart the gateway while the record is missing or incomplete.</b> It then starts without the lines that are
    gone, and can forget that somebody stopped it. When the gateway cannot write a line, the journal of seawall-gatewayd
    names the cause. "Requests and responses" in docs/agents.md says how to bring the record back.
  </p>
);

/** A running gateway settles only an end that it calls unknown. A start of it looks for every other one. */
const Restart = () => (
  <>
    <WholeRecord />
    <p>
      First let the running fixes end, because a restart of the gateway interrupts them. It also drops every waiting
      plan, so ask for those again. After it, only root on the server can undo a fix that is kept now.
    </p>
    <Copy text="sudo systemctl restart seawall-gatewayd.service" label="Restart the gateway" />
    <p>
      Run it on the machine of Seawall. The gateway looks for the end when it starts, and writes what it finds into the
      record. If the end is still not known then, "Recovery at start" in docs/agents.md says what to repair.
    </p>
  </>
);

/** The steps for a fix whose end nobody knows, also after an undo that failed. No step says which way the server went, before a command showed it. */
function FindOut(props: { of: FixDetail }) {
  const undoNext = () => props.of.first === "undo";
  const failed = () => props.of.state === "undo_failed";
  return (
    <>
      <h2>Find out how it ended</h2>
      <Show when={failed()}>
        <p class="say">Nobody can say that the old settings are back.</p>
      </Show>
      <Show when={failed() || (props.of.state === "unknown" && props.of.first !== "repair")}>
        <Reason of={props.of.ended?.reason} />
      </Show>
      <Show when={props.of.unread}>
        <p class="say">The lines of this fix cannot be read now, so a step can be missing here. The page asks again.</p>
      </Show>
      <Show when={!props.of.in_scope}>
        <PutBack server={props.of.server} />
      </Show>
      <ol class="by-hand">
        <Do title={`On ${props.of.server}: does it hold a saved state?`}>
          <Copy text="sudo /usr/local/sbin/seawall-helper inspect pending" label="The saved states on the server" />
          <p>
            "none": the server holds no saved state and no timer of a fix.{" "}
            {props.of.in_scope ? "Go on with the last step, which looks for the end." : "The end is still not known."}
          </p>
          <p>
            An error: the server says nothing about its saved states. "A lost folder of the names" in helper/install.md
            says how to repair it.
          </p>
          <p>
            <span class="mono">{props.of.id}</span> is listed: the server still holds its saved state, or only its name. The
            fix can be there, confirmed or not.{" "}
            {props.of.guard_delay
              ? `Its timer can still undo it, so look once more after ${delayWords(props.of.guard_delay)}.`
              : "It has no timer, so do not wait for one."}
          </p>
          <Show when={props.of.in_scope}>
            <p>
              {props.of.guard_delay ? "Still listed after that: do not wait longer." : "Listed:"} An approver runs{" "}
              {undoNext() ? "the command of the next step" : "this command"}, which undoes the fix if it is there. Then ask
              for a new plan.
            </p>
            <Show when={!undoNext()}>
              <UndoCommand id={props.of.id} />
              <p>When that changes nothing, go on with the last step.</p>
            </Show>
          </Show>
        </Do>
        <Show when={props.of.in_scope && undoNext()}>
          <Do title="An approver undoes it">
            <UndoCommand id={props.of.id} />
            <p>When that changes nothing, go on with the next step.</p>
          </Do>
        </Show>
        <Show when={props.of.first === "repair"}>
          <Do title="Repair what stopped Seawall">
            <p>
              Seawall looked for the end and stopped with the reason <bdi class="mono">{props.of.ended?.reason}</bdi>. "Recovery
              at start" in docs/agents.md says what to repair.
            </p>
          </Do>
        </Show>
        <Show when={props.of.in_scope}>
          <Do title="Let Seawall find the end">
            <Show when={props.of.first === "repair"}>
              <p>Run it after that repair.</p>
            </Show>
            <Show when={failed()} fallback={<SettleCommand server={props.of.server} />}>
              <Restart />
            </Show>
          </Do>
        </Show>
      </ol>
    </>
  );
}

function Missed(props: { of: FixDetail }) {
  const kept = () => props.of.missed?.kept === true;
  /** Neither an undo nor a settle works. */
  const over = () => !props.of.missed?.undo && !props.of.missed?.settle;
  const restarts = () => props.of.in_scope && over() && !kept();
  return (
    <>
      <h2>{kept() ? "The record misses the undo" : "The record misses the end"}</h2>
      <p class="say">
        {kept()
          ? "The record says that this fix was kept. After that, the gateway undid it or tried to, and could not write that into the record. So this page does not say how the undo ended."
          : "The gateway knows an end of this fix and could not write it into the record. This page shows only what the record says, so it does not say which end."}
      </p>
      <p>
        Find out why the gateway cannot write the record, and repair that first. The disk can be full, or the record
        folder can be another one than before. The gateway does not write the missing end after the repair, so take the
        next step too.
      </p>
      <Show when={!restarts()}>
        <WholeRecord />
      </Show>
      <Show when={props.of.in_scope} fallback={<PutBack server={props.of.server} />}>
        <Show when={props.of.missed?.undo}>
          <h3>After the repair: undo the fix</h3>
          <p>An approver undoes it, and the record gets that end. Then ask for a new plan.</p>
          <UndoCommand id={props.of.id} />
          <Show when={!props.of.missed?.settle && !kept()}>
            <p>A restart of the gateway does not bring the end, as long as the server holds the saved state of the fix.</p>
          </Show>
        </Show>
        <Show when={props.of.missed?.settle}>
          <h3>Or let Seawall find the end</h3>
          <SettleCommand server={props.of.server} />
        </Show>
        <Show when={restarts()}>
          <h3>After the repair: restart the gateway</h3>
          <Restart />
        </Show>
        <Show when={kept() && over()}>
          <h3>After the repair: check the server again</h3>
          <Copy text={`seawall check --target ${props.of.server}`} label="Check the server again" />
          <p>
            No command writes this undo into the record any more. The check says whether the problem is there again. If it
            is, ask for a new plan.
          </p>
        </Show>
        <Show when={kept()}>
          <p>
            A restart of the gateway does not write the undo. The gateway then forgets it, and this page shows the fix as
            kept again.
          </p>
        </Show>
      </Show>
    </>
  );
}

const Reason = (props: { of: string | null | undefined }) => (
  <Show when={props.of}>
    {(reason) => (
      <p>
        Reason: <bdi>{reason()}</bdi>
      </p>
    )}
  </Show>
);

/** The text below the stage. */
function Text(props: { of: FixDetail }) {
  const state = () => props.of.state;
  const waits = () => state() === "waiting" || state() === "maybe_waits";
  const never = () => ["expired", "forgotten", "not_made"].includes(state());
  return (
    <>
      <Show when={waits()}>
        <h2>What happens after the approval</h2>
        <p class="say">
          Seawall makes one change on <bdi>{props.of.server}</bdi> and then tests the server. If a test does not pass,
          Seawall undoes the change.
        </p>
        <Show when={props.of.guard_delay}>
          {(delay) => (
            <p>
              The server has its own timer. When no proof comes in {delayWords(delay())}, it puts the old settings back by
              itself, also without Seawall.
            </p>
          )}
        </Show>
        <p>This page does not show the exact change yet. The terminal shows the whole plan before an approver signs it.</p>
      </Show>
      <Show when={state() === "running" || state() === "undoing"}>
        <h2>
          {state() === "running" ? "What happens on" : "The old settings come back on"} <bdi>{props.of.server}</bdi>
        </h2>
        <p class="say">You do not have to do anything. This page shows the end as soon as the record has it.</p>
      </Show>
      <Show when={state() === "maybe_runs"}>
        <h2>Does it still run?</h2>
        <p class="say">
          {hasRole()
            ? "You do not have to do anything now. The page asks the gateway, and the answer usually comes in a few seconds."
            : NOT_ASKED}
        </p>
      </Show>
      <Show when={["unknown", "open", "undo_failed"].includes(state())}>
        <FindOut of={props.of} />
      </Show>
      <Show when={state() === "missed"}>
        <Missed of={props.of} />
      </Show>
      <Show when={state() === "kept"}>
        <h2>The change stays</h2>
        <p class="say">
          It is still there after a restart of the server. "Kept" does not say that the problem is gone: the next check
          says that.
        </p>
      </Show>
      <Show when={state() === "undone"}>
        <h2>The problem is open again</h2>
        <p class="say">
          <bdi>{undoneBy(props.of)}</bdi>
        </p>
      </Show>
      <Show when={state() === "not_applied"}>
        <h2>The problem is still open</h2>
        <p class="say">The fix failed, or the server undid it. The next check says how the server is.</p>
        <Reason of={props.of.ended?.reason} />
      </Show>
      <Show when={state() === "declined"}>
        <h2>The problem stays open</h2>
        <p class="say">An approver decided against this plan.</p>
        <Show when={props.of.declined?.reason} fallback={<Show when={!props.of.unread}><p>The record has no reason.</p></Show>}>
          <Reason of={props.of.declined?.reason} />
        </Show>
      </Show>
      <Show when={never()}>
        <h2>The problem stays open</h2>
        <p class="say">This plan can never run. A new fix needs a new plan.</p>
      </Show>
      <Show when={never() || ["undone", "not_applied", "declined"].includes(state())}>
        <ProblemLink of={props.of} />
      </Show>
      <Show when={props.of.unread && !["unknown", "open", "undo_failed"].includes(state())}>
        <p>The lines of this fix cannot be read now, so something is missing here. The page asks again.</p>
      </Show>
      <Health of={props.of} />
    </>
  );
}

/** Who can undo a kept fix, for a person who cannot. */
const whoUndoes = (of: FixDetail) =>
  of.undo === "held"
    ? "An approver can undo it in the terminal."
    : of.undo === "lost"
      ? `The gateway no longer has this plan, so only root on ${of.server} can undo it.`
      : "Nobody knows yet whether the undo command can work.";

/** What a person can do now. */
function Decide(props: { of: FixDetail }) {
  const own = () => panelOf(props.of);
  const waits = () =>
    ["unknown", "open", "undo_failed"].includes(props.of.state) || (props.of.missed?.settle ?? false) || (props.of.missed?.kept && props.of.missed.undo);
  return (
    <>
      <Show when={own()}>
        {(name) => (
          <button class={["button opens", { quiet: name() === "undo" }]} type="button" onClick={() => openPanel(name())}>
            {PANEL_TITLES[name()]}
            <Keys of={[name() === "approve" ? "A" : "U"]} />
          </button>
        )}
      </Show>
      <Show when={!isApprover() && props.of.state === "waiting"}>
        <p class="note-text">
          <b>An approver decides.</b> You can read the plan here.
        </p>
      </Show>
      <Show when={!isApprover() && props.of.state === "kept"}>
        <Show when={props.of.undo === "held" && !props.of.in_scope} fallback={<p class="note-text">{whoUndoes(props.of)}</p>}>
          <div class="note-text">
            <PutBack server={props.of.server} />
          </div>
        </Show>
      </Show>
      <Show when={waits()}>
        <p class="note-text">
          <b>
            No other fix on <bdi>{props.of.server}</bdi> for now.
          </b>{" "}
          Seawall allows one only when it knows how this one ended.
        </p>
      </Show>
    </>
  );
}

const Who = (props: { name: string; of: FixDetail["asked"] }) => (
  <Show when={props.of}>
    {(act) => (
      <Term name={props.name} of={act()}>
        <bdi>{act().who ?? "not known"}</bdi>, {momentOr(act().time)}
      </Term>
    )}
  </Show>
);

/** The facts about the fix, each with its line. */
function Side(props: { of: FixDetail }) {
  const ended = () =>
    props.of.missed?.kept || ["unknown", "undo_failed", "kept", "undone", "not_applied"].includes(props.of.state) ? props.of.ended : undefined;
  const waits = () => ["waiting", "maybe_waits", "expired"].includes(props.of.state);
  return (
    <aside class="props" aria-label="About this fix">
      <div class="decide">
        <Decide of={props.of} />
      </div>
      <dl>
        <Term name="Server">
          <Show when={props.of.in_scope} fallback={<><bdi>{props.of.server}</bdi>, not in the scope file</>}>
            <a class="link" href={serverHash(props.of.server)}>
              {props.of.server}
            </a>
          </Show>
        </Term>
        <Term name="Problem">
          <Show when={props.of.in_scope} fallback={props.of.problem ?? props.of.check}>
            <a class="link" href={problemHash(props.of.server, props.of.check)}>
              {props.of.problem ?? props.of.check}
            </a>
          </Show>
        </Term>
        <Show when={props.of.argument}>
          {(argument) => (
            <Term name="About">
              <bdi class="mono">{argument()}</bdi>
            </Term>
          )}
        </Show>
        <Term name="Plan">
          <span class="mono">{props.of.id}</span>
        </Term>
        <Term name="Timer">{props.of.guard_delay === null ? "none" : delayWords(props.of.guard_delay)}</Term>
        <Who name="Asked by" of={props.of.asked} />
        <Who name="Approved by" of={props.of.approved} />
        <Who name="Declined by" of={props.of.declined} />
        <Show when={waits()}>
          <Term name={props.of.state === "expired" ? "Plan ended" : "Plan ends"}>{momentOr(props.of.expires)}</Term>
        </Show>
        <Show when={props.of.started}>{(line) => <TimeTerm name="Started" of={line()} />}</Show>
        <Show when={props.of.undo_started}>{(line) => <TimeTerm name="Undo began" of={line()} />}</Show>
        <Show when={ended()}>{(line) => <TimeTerm name="Last result" of={line()} />}</Show>
        <Show when={props.of.before}>
          {(before) => (
            <Term name="Last time">
              <a class="link" href={fixHash(before().id)}>
                An earlier fix for this problem on <bdi>{before().server}</bdi> was undone
              </a>
            </Term>
          )}
        </Show>
      </dl>
    </aside>
  );
}

/** The screen of one fix. */
export function Fix(props: { of: FixDetail }) {
  return (
    <div class="screen">
      <FixStage of={props.of} />
      <div class={["two fix", { wide: panel() !== undefined }]}>
        <div class="col">
          <Text of={props.of} />
        </div>
        <Show when={panel()} fallback={<Side of={props.of} />}>
          {(name) => <Panel name={name()} of={props.of} />}
        </Show>
      </div>
    </div>
  );
}

/** The link to the newest fix of a check, for the screen of the problem. */
export function FixLink(props: { server: string; check: string }) {
  const newest = () => fixes().find((fix) => fix.server === props.server && fix.check === props.check);
  return (
    <Show when={newest()}>
      {(fix) => (
        <Term name="Last fix">
          <a class="link" href={fixHash(fix().id)}>
            {FIX_WORDS[fix().state][0]}
          </a>
        </Term>
      )}
    </Show>
  );
}
