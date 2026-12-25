import { For, Show } from "@solidjs/web";
import { createEffect } from "solid-js";
import { Icon, Sign } from "./icon";
import { changeMode, mode, otherMode } from "./mode";
import { PLACES, place, SERVERS } from "./places";
import { Lead, RangeButtons, Servers } from "./servers";
import { end, session } from "./session";
import { shared } from "./state";
import { footText } from "./words";

function SideBar() {
  return (
    <aside class="side">
      <a class="brand" href="#/servers">
        <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
          <path class="mark-low" d="M1 15.5h18" />
          <path class="mark-high" d="M3 15.5 11.5 5H19" />
        </svg>
        <span class="word">Seawall</span>
      </a>
      <nav aria-label="Main">
        <For each={PLACES}>
          {(item) => (
            <a href={item.hash} aria-current={place() === item ? "page" : undefined}>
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
      <button
        class="mode"
        type="button"
        aria-label={`Change to ${otherMode()}`}
        title="Light or dark"
        onClick={changeMode}
      >
        <Icon name={mode() === "dark" ? "sun" : "moon"} />
      </button>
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

const TEXTS = {
  starting: "",
  open: "This place is still empty. The states of your servers stand under Servers.",
  closed: "This session is over. Get a new address in the terminal.",
  silent:
    "Seawall gives no answer, and this session can still be open. To end it for sure, press Ctrl-C in the terminal of seawall web. If it runs in the background, run fg first. Then close this tab.",
};

export function App() {
  const list = () => session().is === "open" && place() === SERVERS;
  createEffect(mode, (now) => {
    document.documentElement.dataset.theme = now;
  });
  createEffect(
    () => place().title,
    (title) => {
      document.title = `${title}, Seawall`;
    },
  );
  return (
    <>
      <SideBar />
      <main>
        <header class="top">
          <h1>{place().title}</h1>
          <Show when={list()}>
            <Lead />
          </Show>
          <div class="grow" />
          <Show when={list()}>
            <RangeButtons />
          </Show>
          <Person />
        </header>
        <Show when={list()}>
          <Servers />
        </Show>
        <p class={["empty", { none: list() }]} role="status">
          <span>{list() ? "" : TEXTS[session().is]}</span>
        </p>
      </main>
    </>
  );
}
