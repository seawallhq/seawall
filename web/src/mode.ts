import { createSignal } from "solid-js";

export type Mode = "light" | "dark";

const KEY = "seawall-mode";

/** The choice of the person in this tab. Any other value, or a storage that throws, is no choice. */
function savedChoice(): Mode | undefined {
  try {
    const value = sessionStorage.getItem(KEY);
    return value === "light" || value === "dark" ? value : undefined;
  } catch {
    return undefined;
  }
}

const system = matchMedia("(prefers-color-scheme: light)");
const systemMode = (): Mode => (system.matches ? "light" : "dark");

const [choice, setChoice] = createSignal(savedChoice());
const [fallback, setFallback] = createSignal(systemMode());
system.addEventListener("change", () => setFallback(systemMode()));

export const mode = (): Mode => choice() ?? fallback();
export const otherMode = (): Mode => (mode() === "dark" ? "light" : "dark");

export function changeMode(): void {
  const next = otherMode();
  setChoice(next);
  try {
    sessionStorage.setItem(KEY, next);
  } catch {
    // The choice then holds until the page is loaded again.
  }
}
