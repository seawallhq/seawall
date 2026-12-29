import { For, Show } from "@solidjs/web";
import { createEffect, createMemo } from "solid-js";
import { changed, look, PEEK_MS, seen, wanted } from "./detail";
import { Icon, Keys, Sign } from "./icon";
import { forgetLayer, layerLeft, MENU_KEY, onKey, onList, openLayer, waiting } from "./keys";
import { Layers } from "./layers";
import { RecordLead, RecordScreen, RecordState } from "./lines";
import { peekLeft, setPeek } from "./list";
import { changeMode, mode, otherMode } from "./mode";
import { type Asked, onRecord, type Place, PLACES, place, RECORD, SERVERS, serverHash } from "./places";
import { Peek, peekHides } from "./peek";
import { CheckTitle, Problem } from "./problem";
import { lookAtRecord, recordChanged, wantedRecord } from "./record";
import { Server, serverState } from "./server";
import { focusRow, keepFocus, Lead, Narrow, Patterns, RangeButtons, Servers, Strips } from "./servers";
import { end, session } from "./session";
import { shared, version } from "./state";
import { footText, NO_ANSWER, troubleText } from "./words";

/** The person is on a screen that belongs to this place. */
const below = (item: Place) => (item === SERVERS && place().of !== undefined) || (item === RECORD && place().before !== undefined);

function SideBar() {
  return (
    <aside class="side" inert={peekHides()}>
      <a class="brand" href="#/servers">
        <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
          <path class="mark-low" d="M1 15.5h18" />
          <path class="mark-high" d="M3 15.5 11.5 5H19" />
        </svg>
        <span class="word">Seawall</span>
      </a>
      <Show when={session().is === "open"}>
        <button class="find" type="button" onClick={() => openLayer("menu")}>
          <Icon name="search" />
          <span class="word">Search or do</span>
          <Keys of={[MENU_KEY]} />
        </button>
      </Show>
      <nav aria-label="Main">
        <For each={PLACES}>
          {(item) => (
            <a href={item.hash} aria-current={place() === item ? "page" : below(item) ? "true" : undefined}>
              <Icon name={item.icon} />
              <span class="word">{item.title}</span>
            </a>
          )}
        </For>
      </nav>
      <div class="grow" />
      <Show when={session().is === "open" && shared()}>
        <p class={["foot", { bad: footText().sign === "problem" || footText().sign === "not_checked" }]}>
          <Sign name={footText().sign} />
          <span class="word">{footText().text}</span>
        </p>
      </Show>
      <div class="tools">
        <button
          class="mode"
          type="button"
          aria-label={`Change to ${otherMode()}`}
          title="Light or dark  T"
          onClick={changeMode}
        >
          <Icon name={mode() === "dark" ? "sun" : "moon"} />
        </button>
        <Show when={session().is === "open"}>
          <button class="mode help" type="button" aria-label="All keys" title="All keys  ?" onClick={() => openLayer("keys")}>
            <Icon name="keys" />
          </button>
        </Show>
      </div>
    </aside>
  );
}

/** Who the person is, when the session is open. */
function Person() {
  const open = () => {
    const now = session();
    return now.is === "open" ? now : undefined;
  };
  return (
    <Show when={open()}>
      {(now) => (
        <>
          <p class="person">
            <bdi>{now().user}</bdi>, {now().role ?? "no role"}
          </p>
          <button class="tb" type="button" onClick={() => void end()}>
            End this session
          </button>
        </>
      )}
    </Show>
  );
}

const shown = () => {
  const now = seen();
  return now.is === "shown" ? now.detail : undefined;
};

/** Where the screen stands: the way back, and its title. */
function Crumb(props: { of: Asked }) {
  const problem = () => shown()?.problem;
  const state = () => {
    const now = shown();
    return now && props.of.check === undefined ? serverState(now) : undefined;
  };
  return (
    <>
      <nav class="crumb" aria-label="Where you are">
        <a
          class="back"
          href={props.of.check === undefined ? SERVERS.hash : serverHash(props.of.server)}
          aria-label={`Back to ${props.of.check === undefined ? SERVERS.title : props.of.server}`}
        >
          <Icon name="back" />
        </a>
        <a href={SERVERS.hash}>{SERVERS.title}</a>
        <i aria-hidden="true">/</i>
        <Show when={props.of.check !== undefined}>
          <a href={serverHash(props.of.server)}>{props.of.server}</a>
          <i aria-hidden="true">/</i>
        </Show>
      </nav>
      <h1 class="small" tabindex="-1">
        <Show when={props.of.check !== undefined} fallback={props.of.server}>
          <Show when={problem()} fallback={props.of.check}>
            {(problem) => <CheckTitle of={problem()} />}
          </Show>
        </Show>
      </h1>
      <Show when={state()}>
        {(state) => (
          <p class="state-word">
            <Sign name={state().sign} />
            {state().word}
          </p>
        )}
      </Show>
    </>
  );
}

/** What stands below the header when no state can be shown. */
function Nothing() {
  const text = (): string => {
    const now = seen();
    if (now.is === "trouble") return troubleText(now.trouble)?.join(" ") ?? `Reading the record.`;
    if (now.is === "silent") return NO_ANSWER.silent;
    if (now.is === "hidden") return shared()?.trouble?.kind === "reading" ? "The record is being read." : "No state can be shown.";
    return "";
  };
  return (
    <div class="empty" role="status">
      <Show when={seen().is === "unknown"} fallback={<p>{text()}</p>}>
        <p>
          <b>{NO_ANSWER.unknown}</b>
        </p>
        <p>
          The scope file has no such server, or there is no such check. <a class="link" href={SERVERS.hash}>See all servers</a>
        </p>
      </Show>
    </div>
  );
}

/** The screen of one server, or of one check on it. */
function Detail() {
  return (
    <>
      <Patterns />
      <Strips />
      <Show when={shown()} fallback={<Nothing />}>
        {(detail) => (
          <div class="screen">
            <Show when={detail().problem} fallback={<Server of={detail()} />}>
              {(problem) => <Problem server={detail()} of={problem()} />}
            </Show>
          </div>
        )}
      </Show>
    </>
  );
}

/** The places that wait for a second key. */
const Hint = () => (
  <Show when={waiting()}>
    <div class="hint" aria-hidden="true">
      <Keys of={["G"]} /> then <Keys of={["S"]} /> Servers <Keys of={["F"]} /> Fixes <Keys of={["R"]} /> Record
    </div>
  </Show>
);

/** Gives the focus back when a change of the page takes away what has it. A click beside a control takes it away
 * too, and then it stays away. */
function keepFocusOnPage(): () => void {
  const own = new AbortController();
  let held = false;
  const on = (name: string, now: boolean) => addEventListener(name, () => void (held = now), { capture: true, signal: own.signal });
  on("focusin", true);
  on("pointerdown", false);
  const changes = new MutationObserver(() => held && keepFocus());
  changes.observe(document.body, { childList: true, subtree: true });
  return () => {
    own.abort();
    changes.disconnect();
  };
}

const TEXTS = {
  starting: "",
  open: "This place is still empty. The states of your servers stand under Servers.",
  closed: "This session is over. Get a new address in the terminal.",
  silent:
    "Seawall gives no answer, and this session can still be open. To end it for sure, press Ctrl-C in the terminal of seawall web. If it runs in the background, run fg first. Then close this tab.",
};

export function App() {
  const open = () => session().is === "open";
  const list = () => open() && place() === SERVERS;
  const record = () => open() && onRecord();
  const detail = () => (open() ? place().of : undefined);
  createEffect(createMemo(wanted), (path) => void look(path, place().of ? 0 : PEEK_MS));
  createEffect(createMemo(wantedRecord), (path) => void lookAtRecord(path));
  createEffect(layerLeft, (left) => void (left && forgetLayer()));
  createEffect(peekLeft, (left) => void (left && setPeek(false)));
  createEffect(
    () => {},
    () => {
      addEventListener("keydown", onKey);
      const stop = keepFocusOnPage();
      return () => {
        removeEventListener("keydown", onKey);
        stop();
      };
    },
  );
  createEffect(version, () => {
    changed();
    recordChanged();
  });
  createEffect(mode, (now) => {
    document.documentElement.dataset.theme = now;
  });
  createEffect(
    () => place().title,
    (title) => {
      document.title = `${title}, Seawall`;
    },
  );
  let header!: HTMLElement;
  let before = place().hash;
  // A new screen begins at its title, for the keyboard and for a screen reader. The list goes on at the row that the
  // person left.
  createEffect(
    () => place().hash,
    (hash) => {
      if (hash !== before && onList()) focusRow(false);
      else if (hash !== before) header.querySelector<HTMLElement>("h1")?.focus({ preventScroll: true });
      before = hash;
    },
  );
  return (
    <>
      <SideBar />
      <main inert={peekHides()}>
        <header class="top" ref={header}>
          <Show when={detail()} fallback={<h1 tabindex="-1">{place().title}</h1>}>
            {(of) => <Crumb of={of()} />}
          </Show>
          <Show when={list()}>
            <Lead />
          </Show>
          <Show when={record()}>
            <RecordLead />
          </Show>
          <div class="grow" />
          <Show when={record()}>
            <RecordState />
          </Show>
          <Show when={onList()}>
            <Narrow onFilter={() => openLayer("filter")} />
          </Show>
          <Show when={place().of ? shown() : list()}>
            <RangeButtons />
          </Show>
          <Person />
        </header>
        <Show when={list()}>
          <Servers />
        </Show>
        {/* A new address begins a new screen, at its top. */}
        <Show when={detail() && place().hash} keyed>
          <Detail />
        </Show>
        {/* A new part of the record begins at its top too. */}
        <Show when={record() && place().hash} keyed>
          <RecordScreen />
        </Show>
        <p class={["empty", { none: list() || record() || detail() !== undefined }]} role="status">
          <span>{list() || record() || detail() ? "" : TEXTS[session().is]}</span>
        </p>
      </main>
      <Peek />
      <Layers />
      <Hint />
    </>
  );
}
