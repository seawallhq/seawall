import { createSignal } from "solid-js";
import type { IconName } from "./icon";

export interface Place {
  /** The part of the address after "#". */
  readonly hash: string;
  readonly title: string;
  readonly icon: IconName;
  /** The server that the place is about, and the check on it. */
  readonly of?: Asked;
  /** The plan id of the fix that the place is about. */
  readonly fix?: string;
  /** The lines of the record before this one. */
  readonly before?: number;
}

export interface Asked {
  readonly server: string;
  readonly check?: string;
}

export const SERVERS: Place = { hash: "#/servers", title: "Servers", icon: "servers" };

export const FIXES: Place = { hash: "#/fixes", title: "Fixes", icon: "fixes" };

export const RECORD: Place = { hash: "#/record", title: "Record", icon: "record" };

export const PLACES: readonly Place[] = [
  SERVERS,
  FIXES,
  RECORD,
  { hash: "#/add", title: "Add a server", icon: "add" },
];

export const serverHash = (server: string) => `#/server/${server}`;
export const problemHash = (server: string, check: string) => `#/problem/${server}/${check}`;
export const fixHash = (id: string) => `#/fix/${id}`;
export const recordHash = (before: number) => `#/record/${before}`;

/** The forms that the program takes. No other text of an address goes into a question. */
const SERVER = /^#\/server\/([a-z0-9][a-z0-9.-]{0,62})$/;
const PROBLEM = /^#\/problem\/([a-z0-9][a-z0-9.-]{0,62})\/([a-z0-9][a-z0-9.-]{0,63})$/;
const FIX = /^#\/fix\/([A-Za-z_][A-Za-z0-9_-]{0,63})$/;
/** Fewer digits than the program takes, so that a number of the page is always exact. */
const BEFORE = /^#\/record\/([1-9][0-9]{0,14})$/;

/** The place of an address. An unknown one is Servers. */
export function placeOf(hash: string): Place {
  const [, server] = SERVER.exec(hash) ?? [];
  if (server !== undefined) return { hash, title: server, icon: "servers", of: { server } };
  const [, on, check] = PROBLEM.exec(hash) ?? [];
  if (on !== undefined && check !== undefined) {
    return { hash, title: `${check} on ${on}`, icon: "servers", of: { server: on, check } };
  }
  const [, fix] = FIX.exec(hash) ?? [];
  if (fix !== undefined) return { hash, title: `Fix ${fix}`, icon: "fixes", fix };
  const [, before] = BEFORE.exec(hash) ?? [];
  if (before !== undefined) return { ...RECORD, hash, before: Number(before) };
  return PLACES.find((place) => place.hash === hash) ?? SERVERS;
}

const [place, setPlace] = createSignal<Place>(placeOf(location.hash));
const [placeBefore, setBefore] = createSignal<Place | undefined>(undefined);
addEventListener("hashchange", () => {
  const next = placeOf(location.hash);
  if (next.hash !== place().hash) setBefore(place());
  setPlace(next);
});

/** The place that the address names, and the one that the person came from. */
export { place, placeBefore };

/** The newest lines of the record, or older ones. */
export const onRecord = () => place() === RECORD || place().before !== undefined;

export function go(hash: string): void {
  location.hash = hash;
}
