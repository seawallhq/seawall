import { createSignal } from "solid-js";
import type { IconName } from "./icon";

export interface Place {
  /** The part of the address after "#". */
  readonly hash: string;
  readonly title: string;
  readonly icon: IconName;
  /** The server that the place is about, and the check on it. */
  readonly of?: Asked;
}

export interface Asked {
  readonly server: string;
  readonly check?: string;
}

export const SERVERS: Place = { hash: "#/servers", title: "Servers", icon: "servers" };

export const PLACES: readonly Place[] = [
  SERVERS,
  { hash: "#/fixes", title: "Fixes", icon: "fixes" },
  { hash: "#/record", title: "Record", icon: "record" },
  { hash: "#/add", title: "Add a server", icon: "add" },
];

export const serverHash = (server: string) => `#/server/${server}`;
export const problemHash = (server: string, check: string) => `#/problem/${server}/${check}`;

/** The forms that the program takes. No other text of an address goes into a question. */
const SERVER = /^#\/server\/([a-z0-9][a-z0-9.-]{0,62})$/;
const PROBLEM = /^#\/problem\/([a-z0-9][a-z0-9.-]{0,62})\/([a-z0-9][a-z0-9.-]{0,63})$/;

/** The place of an address. An unknown one is Servers. */
export function placeOf(hash: string): Place {
  const [, server] = SERVER.exec(hash) ?? [];
  if (server !== undefined) return { hash, title: server, icon: "servers", of: { server } };
  const [, on, check] = PROBLEM.exec(hash) ?? [];
  if (on !== undefined && check !== undefined) {
    return { hash, title: `${check} on ${on}`, icon: "servers", of: { server: on, check } };
  }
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

export function go(hash: string): void {
  location.hash = hash;
}
