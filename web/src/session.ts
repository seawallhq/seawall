import { createSignal } from "solid-js";

// The page's half of the contract in crates/web/README.md: a code from the address becomes a key, and the
// key goes with each request.

export type Session =
  | { readonly is: "starting" | "closed" | "silent" }
  | { readonly is: "open"; readonly user: string; readonly role: string | null };

const KEY = "seawall-key";

/** Longer than the server takes for one request. A program that is stopped, but not gone, never answers. */
const LIMIT_MS = 30_000;

function savedKey(): string | null {
  try {
    return sessionStorage.getItem(KEY);
  } catch {
    return null;
  }
}

let key = savedKey();

function keep(next: string | null): void {
  key = next;
  try {
    if (next === null) sessionStorage.removeItem(KEY);
    else sessionStorage.setItem(KEY, next);
  } catch {
    // The key then holds until the page is loaded again.
  }
}

const [session, setSession] = createSignal<Session>({ is: "starting" });
export { session };

/** The number of the newest call. An answer to an older one comes too late and changes nothing. */
let newest = 0;

/** Runs the requests of one call. `undefined` from `requests` means a 403: the key is worthless. */
async function run(requests: () => Promise<Session | undefined>): Promise<void> {
  const own = ++newest;
  let next: Session | undefined;
  try {
    next = await requests();
  } catch {
    next = { is: "silent" };
  }
  if (own !== newest) return;
  if (next === undefined) keep(null);
  setSession(next ?? { is: "closed" });
}

/** The answer to a request, or `undefined` for a 403. Every other refusal throws. */
async function ask(method: string, path: string, body?: string): Promise<Response | undefined> {
  const headers: Record<string, string> = body === undefined ? { Authorization: `Bearer ${key}` } : {};
  // The limit also holds while the body of the answer is read.
  const signal = AbortSignal.timeout(LIMIT_MS);
  const answer = await fetch(path, { method, headers, body, signal });
  if (answer.status === 403) return undefined;
  if (!answer.ok) throw new Error(`${path} gave ${answer.status}`);
  return answer;
}

const codeInAddress = () => new URLSearchParams(location.hash.slice(1)).get("code");

/** Opens the session with the code in the address, or with the key that this tab has kept. */
export function start(): Promise<void> {
  const code = codeInAddress();
  if (code !== null) {
    // At once, so that the code does not stay in the address or in the history.
    history.replaceState(null, "", location.pathname);
    keep(null);
    // Without a user and a button: an end in the middle would not reach the session that begins now.
    setSession({ is: "starting" });
  }
  return run(async () => {
    if (code !== null) {
      const own = newest;
      const answer = await ask("POST", "/api/session", JSON.stringify({ code }));
      if (answer === undefined) return undefined;
      const given = ((await answer.json()) as { key: string }).key;
      if (own !== newest) return undefined;
      keep(given);
    }
    if (key === null) return undefined;
    const answer = await ask("GET", "/api/state");
    if (answer === undefined) return undefined;
    const { user, role } = (await answer.json()) as { user: string; role: string | null };
    return { is: "open", user, role };
  });
}

/** Ends the session, for this tab and in the program. */
export function end(): Promise<void> {
  return run(async () => {
    await ask("POST", "/api/end");
    return undefined;
  });
}

/** A new address in the same tab changes only the part after "#", and the browser loads nothing. */
export function startAtNewAddress(): void {
  if (codeInAddress() !== null) void start();
}
