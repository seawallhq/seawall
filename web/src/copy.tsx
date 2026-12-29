import { Show } from "@solidjs/web";
import { createSignal } from "solid-js";
import { Icon } from "./icon";

/** How long "Copied" stays. */
const SHOWN_MS = 4000;

/** A command or a fingerprint that a person takes to another place. The page runs nothing. */
export function Copy(props: { text: string; label: string }) {
  const [said, setSaid] = createSignal("");
  let timer = 0;
  const say = (text: string) => {
    clearTimeout(timer);
    setSaid(text);
    timer = setTimeout(() => setSaid(""), SHOWN_MS);
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(props.text);
      say("Copied");
    } catch {
      // The browser can refuse it, and then nothing is in the clipboard.
      say("Select the text and copy it");
    }
  };
  return (
    <div class="cmd">
      <pre tabindex="0" aria-label={props.label}>
        {props.text}
      </pre>
      <button class="ib copy" type="button" title="Copy" aria-label={`Copy: ${props.label}`} onClick={() => void copy()}>
        <Icon name="copy" />
      </button>
      <p class="copied" role="status">
        <Show when={said()}>{said()}</Show>
      </p>
    </div>
  );
}
