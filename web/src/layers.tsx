import { For, type JSX, Show } from "@solidjs/web";
import { createEffect, createMemo, createSignal } from "solid-js";
import { Icon, type IconName, Keys, Sign, type SignName } from "./icon";
import { type Command, commands, find, PROBLEMS } from "./commands";
import { closeLayer, forgetLayer, KEYS, layer } from "./keys";
import { filter, toggleFilter } from "./list";
import { GROUPS, groups } from "./state";
import { WORD } from "./words";

// The layers over the page: the command menu, the filter and the list of all keys. Each one is a dialog of the
// browser, which keeps the focus inside, makes the page behind it inert and gives the focus back at the end.

/** The shell of a layer. `onKey` says whether it took the key. */
function Layer(props: {
  class: string;
  label: string;
  onKey: (event: KeyboardEvent) => boolean;
  place?: (dialog: HTMLDialogElement) => void;
  children: JSX.Element;
}) {
  let dialog!: HTMLDialogElement;
  let pressed = false;
  createEffect(
    () => {},
    () => {
      dialog.showModal();
      const move = () => props.place?.(dialog);
      move();
      addEventListener("resize", move);
      return () => removeEventListener("resize", move);
    },
  );
  // The ground beside the layer belongs to the dialog too.
  const beside = (event: MouseEvent) => {
    const { left, right, top, bottom } = dialog.getBoundingClientRect();
    return event.clientX < left || event.clientX > right || event.clientY < top || event.clientY > bottom;
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.isComposing || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeLayer();
    } else if (props.onKey(event)) event.preventDefault();
  };
  return (
    <dialog
      class={["layer", props.class]}
      aria-label={props.label}
      ref={dialog}
      onKeyDown={onKeyDown}
      onMouseDown={(event) => (pressed = beside(event))}
      onClick={(event) => pressed && beside(event) && closeLayer()}
      // The browser can close it too. Without this layer on the page, another one can be open already.
      onClose={() => dialog.isConnected && closeLayer()}
    >
      {props.children}
    </dialog>
  );
}

const upDown = (key: string) => (key === "ArrowDown" ? 1 : key === "ArrowUp" ? -1 : 0);

function CommandLine(props: { of: Command; on: boolean; onPoint: () => void; onRun: () => void }) {
  return (
    <div
      class={["option", { on: props.on }]}
      role="option"
      id={`do-${props.of.id}`}
      aria-selected={props.on ? "true" : "false"}
      onPointerMove={() => props.onPoint()}
      onClick={() => props.onRun()}
    >
      <span class="option-sign">
        <Show when={props.of.sign} fallback={<Icon name={props.of.icon as IconName} />}>
          {(sign) => <Sign name={sign() as SignName} />}
        </Show>
      </span>
      <bdi class="option-title">{props.of.title}</bdi>
      <Show when={props.of.more}>{(more) => <bdi class={["option-more", { whole: props.of.group === PROBLEMS }]}>{more()}</bdi>}</Show>
      <Show when={props.of.keys}>{(keys) => <Keys of={keys()} />}</Show>
    </div>
  );
}

function Menu() {
  const [text, setText] = createSignal("");
  const [chosen, setChosen] = createSignal<string | undefined>(undefined);
  let list!: HTMLDivElement;
  const found = createMemo(() => find(commands(), text()));
  // The chosen line stays the same one when an answer of the program changes the list.
  const at = createMemo(() => Math.max(found().findIndex(({ id }) => id === chosen()), 0));
  const run = (command: Command | undefined) => {
    if (!command) return;
    closeLayer();
    command.run();
  };
  const onKey = (event: KeyboardEvent) => {
    const by = upDown(event.key);
    const all = found();
    if (by !== 0 && all.length > 0) setChosen(all[(at() + by + all.length) % all.length]!.id);
    if (event.key === "Enter" && !event.repeat) run(all[at()]);
    return by !== 0 || event.key === "Enter";
  };
  createEffect(at, (at) => {
    if (at === 0) list.scrollTop = 0;
    else list.querySelector(".option.on")?.scrollIntoView({ block: "nearest" });
  });
  return (
    <Layer class="menu" label="Command menu" onKey={onKey}>
      <label class="menu-field">
        <Icon name="search" />
        <input
          type="text"
          placeholder="Type a server, a problem or an action"
          role="combobox"
          aria-expanded="true"
          aria-controls="menu-list"
          aria-autocomplete="list"
          aria-activedescendant={found()[at()] && `do-${found()[at()]!.id}`}
          aria-label="Search or do"
          autocomplete="off"
          spellcheck="false"
          onInput={(event) => {
            setText(event.currentTarget.value);
            setChosen(undefined);
          }}
        />
        <Keys of={["Esc"]} />
      </label>
      {/* A press on a line leaves the focus in the field. */}
      <div class="menu-list" id="menu-list" role="listbox" aria-label="Results" ref={list} onMouseDown={(event) => event.preventDefault()}>
        <For each={found()} keyed={(command) => command.id}>
          {(command, index) => (
            <>
              <Show when={command().group !== found()[index() - 1]?.group}>
                <div class="menu-group" role="presentation">
                  {command().group}
                </div>
              </Show>
              <CommandLine
                of={command()}
                on={index() === at()}
                onPoint={() => setChosen(command().id)}
                onRun={() => run(command())}
              />
            </>
          )}
        </For>
      </div>
      <div role="status">
        <Show when={found().length === 0}>
          <div class="none">
            <p>
              <b>Nothing fits.</b>
            </p>
            <p>Try the name of a server, such as web-01.</p>
          </div>
        </Show>
      </div>
    </Layer>
  );
}

function Filter() {
  const [at, setAt] = createSignal(0);
  const toggle = (index: number) => {
    setAt(index);
    toggleFilter(GROUPS[index]!);
  };
  const onKey = (event: KeyboardEvent) => {
    const key = event.key.toLowerCase();
    const by = upDown(event.key) || (key === "j" ? 1 : key === "k" ? -1 : 0);
    if (by !== 0) setAt((at() + by + GROUPS.length) % GROUPS.length);
    else if (key === "enter" || key === " ") {
      if (!event.repeat) toggle(at());
    } else if (key === "f") {
      // The key that opened the menu can still be down.
      if (!event.repeat) closeLayer();
    } else return false;
    return true;
  };
  /** Below the button, at its right end. The policy of the page allows a place only from a script. */
  const place = (dialog: HTMLDialogElement) => {
    const button = document.querySelector(".tb.filter")?.getBoundingClientRect();
    if (!button) return;
    dialog.style.top = `${button.bottom + 6}px`;
    dialog.style.right = `${Math.min(Math.max(12, innerWidth - button.right), innerWidth - dialog.offsetWidth - 12)}px`;
  };
  // A chip that comes can move the button on a narrow page.
  createEffect(filter, () => {
    const dialog = document.querySelector<HTMLDialogElement>("dialog.pop");
    if (dialog) place(dialog);
  });
  return (
    <Layer class="pop" label="Filter" onKey={onKey} place={place}>
      <div class="pop-list" role="menu" aria-label="Filter" tabindex="0" aria-activedescendant={`only-${GROUPS[at()]}`}>
        <For each={GROUPS}>
          {(word, index) => (
            <div
              class={["option", { on: index() === at() }]}
              role="menuitemcheckbox"
              id={`only-${word}`}
              aria-checked={filter().has(word) ? "true" : "false"}
              onPointerMove={() => setAt(index())}
              onClick={() => toggle(index())}
            >
              <span class={["box", { in: filter().has(word) }]}>
                <Show when={filter().has(word)}>
                  <Icon name="tick" />
                </Show>
              </span>
              <Sign name={word} />
              <span class="option-title">{WORD[word]}</span>
              <span class="option-more">{groups().find(({ group }) => group === word)?.names.length ?? 0}</span>
            </div>
          )}
        </For>
      </div>
      <p class="pop-foot">
        <kbd>↵</kbd> choose <kbd>Esc</kbd> done
      </p>
    </Layer>
  );
}

/** What a screen reader says for a sign on a key. */
const SPOKEN: Readonly<Record<string, string>> = { "↵": "Enter", "→": "Right", "←": "Left", "⌘K": "Command K", "/": "Slash", "?": "Question mark" };

function AllKeys() {
  let list!: HTMLDivElement;
  const onKey = (event: KeyboardEvent) => {
    const by = upDown(event.key) || (event.key === "j" ? 1 : event.key === "k" ? -1 : 0);
    if (by !== 0) list.scrollBy(0, by * 60);
    if (event.key === "?" && !event.repeat) closeLayer();
    return by !== 0 || event.key === "?";
  };
  return (
    <Layer class="menu all-keys" label="All keys" onKey={onKey}>
      <header>
        <h2>All keys</h2>
        <button class="ib" type="button" aria-label="Close" onClick={closeLayer}>
          <Icon name="close" />
        </button>
      </header>
      <div class="key-groups" ref={list}>
        <For each={KEYS}>
          {({ name, keys }) => (
            <section>
              <h3>{name}</h3>
              <dl>
                <For each={keys}>
                  {({ shows, says }) => (
                    <div>
                      <dt>{says}</dt>
                      <dd>
                        <Keys of={shows} />
                        <span class="sr">{shows.map((key) => SPOKEN[key] ?? key).join(" ")}</span>
                      </dd>
                    </div>
                  )}
                </For>
              </dl>
            </section>
          )}
        </For>
      </div>
    </Layer>
  );
}

export function Layers() {
  return (
    <>
      <Show when={layer() === "menu"}>
        <Menu />
      </Show>
      <Show when={layer() === "filter"}>
        <Filter />
      </Show>
      <Show when={layer() === "keys"}>
        <AllKeys />
      </Show>
    </>
  );
}
