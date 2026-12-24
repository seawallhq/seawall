import { For } from "@solidjs/web";
import { createEffect } from "solid-js";
import { Icon } from "./icon";
import { changeMode, mode, otherMode } from "./mode";
import { PLACES, place } from "./places";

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

export function App() {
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
        </header>
        <p class="empty">This page does not read the record yet, so it shows no state.</p>
      </main>
    </>
  );
}
