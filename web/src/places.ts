import { createSignal } from "solid-js";
import type { IconName } from "./icon";

export interface Place {
  /** The part of the address after "#". */
  readonly hash: string;
  readonly title: string;
  readonly icon: IconName;
}

export const SERVERS: Place = { hash: "#/servers", title: "Servers", icon: "servers" };

export const PLACES: readonly Place[] = [
  SERVERS,
  { hash: "#/fixes", title: "Fixes", icon: "fixes" },
  { hash: "#/record", title: "Record", icon: "record" },
  { hash: "#/add", title: "Add a server", icon: "add" },
];

const fromAddress = (): Place => PLACES.find((place) => place.hash === location.hash) ?? SERVERS;

const [place, setPlace] = createSignal<Place>(fromAddress());
addEventListener("hashchange", () => setPlace(fromAddress()));

/** The place that the address names. An unknown one is Servers. */
export { place };
