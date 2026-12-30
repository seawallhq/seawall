import { createSignal } from "solid-js";

// The page's half of the contract in crates/web/README.md: a code from the address becomes a key, and the
// key goes with each request.

export type Session =
  | { readonly is: "starting" | "closed" | "silent" }
  | { readonly is: "open"; readonly user: string; readonly role: string | null };

const KEY = "seawall-key";

/** Longer than the server takes for one request, also for one that waits for news. A program that is stopped, but not gone, never answers. */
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

/** What the program answers about the person. The list of servers comes in the same answer (state.ts). */
export interface Person {
  readonly user: string;
  readonly role: string | null;
}

/** Gets the first answer of each session that opens. */
let opened: (answer: Person) => void = () => {};
export function onOpen(take: (answer: Person) => void): void {
  opened = take;
}

/** Runs the requests of one call, and says whether the session is open after it. `undefined` from `requests` means a 403: the key is worthless. */
async function run(requests: () => Promise<Session | undefined>): Promise<boolean> {
  const own = ++newest;
  let next: Session | undefined;
  try {
    next = await requests();
  } catch {
    next = { is: "silent" };
  }
  if (own !== newest) return false;
  if (next === undefined) keep(null);
  setSession(next ?? { is: "closed" });
  return next?.is === "open";
}

class Refused extends Error {
  constructor(readonly status: number) {
    super(`the program gave ${status}`);
  }
}

/** The answer to a request, or `undefined` for a 403. Every other refusal throws. */
async function ask(method: string, path: string, body?: string, stop?: AbortSignal): Promise<Response | undefined> {
  const headers: Record<string, string> = body === undefined ? { Authorization: `Bearer ${key}` } : {};
  // The limit also holds while the body of the answer is read.
  const limit = AbortSignal.timeout(LIMIT_MS);
  const signal = stop ? AbortSignal.any([limit, stop]) : limit;
  const answer = await fetch(path, { method, headers, body, signal });
  if (answer.status === 403) return undefined;
  if (!answer.ok) throw new Refused(answer.status);
  return answer;
}

const codeInAddress = () => new URLSearchParams(location.hash.slice(1)).get("code");

/** Opens the session with the code in the address, or with the key that this tab has kept. */
export async function start(): Promise<void> {
  const code = codeInAddress();
  if (code !== null) {
    // At once, so that the code does not stay in the address or in the history.
    history.replaceState(null, "", location.pathname);
    keep(null);
    // Without a user and a button: an end in the middle would not reach the session that begins now.
    setSession({ is: "starting" });
  }
  let first: Person | undefined;
  const open = await run(async () => {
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
    first = (await answer.json()) as Person;
    return { is: "open", user: first.user, role: first.role };
  });
  if (open && first) opened(first);
}

/** The answer to a request for news, or why there is none: the session is over or another one began
 * (`over`), too many requests wait already (`busy`), or no whole answer came (`silent`). */
export async function news<T extends Person>(version: string): Promise<T | "over" | "busy" | "silent"> {
  // A new address is being opened. A question without a key would only get a 403, which can come after the
  // new key and end the new session.
  if (key === null) return "over";
  const own = newest;
  let answer: T | undefined;
  try {
    const response = await ask("GET", `/api/state?since=${encodeURIComponent(version)}`);
    answer = response && ((await response.json()) as T);
  } catch (error) {
    if (own !== newest) return "over";
    return error instanceof Refused && error.status === 503 ? "busy" : "silent";
  }
  if (own !== newest) return "over";
  if (answer === undefined) {
    keep(null);
    setSession({ is: "closed" });
    return "over";
  }
  const known = session();
  const { user, role } = answer;
  if (known.is !== "open" || known.user !== user || known.role !== role) {
    setSession({ is: "open", user, role });
  }
  return answer;
}

/** The answer to one question, or why there is none: the session is over (`over`), the program does not know
 * the address (`unknown`), or it gave no whole answer in time (`none`). */
export async function get<T extends object>(path: string, stop: AbortSignal): Promise<T | "over" | "unknown" | "none"> {
  if (key === null) return "over";
  const own = newest;
  try {
    const response = await ask("GET", path, undefined, stop);
    if (response) return (await response.json()) as T;
  } catch (error) {
    if (own !== newest) return "over";
    return error instanceof Refused && error.status === 404 ? "unknown" : "none";
  }
  if (own === newest) {
    keep(null);
    setSession({ is: "closed" });
  }
  return "over";
}

/** Asks for an action. `none`: no answer came, so nobody knows whether the program did it. */
export async function post(path: string): Promise<"done" | "over" | "none"> {
  if (key === null) return "over";
  const own = newest;
  try {
    if (await ask("POST", path)) return "done";
  } catch {
    return own === newest ? "none" : "over";
  }
  if (own === newest) {
    keep(null);
    setSession({ is: "closed" });
  }
  return "over";
}

/** Says that the program does not answer. The key stays, because the session can still be open. */
export function silent(): void {
  setSession({ is: "silent" });
}

/** Ends the session, for this tab and in the program. */
export async function end(): Promise<void> {
  await run(async () => {
    await ask("POST", "/api/end");
    return undefined;
  });
}

/** A new address in the same tab changes only the part after "#", and the browser loads nothing. */
export function startAtNewAddress(): void {
  if (codeInAddress() !== null) void start();
}
