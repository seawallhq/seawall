import { render, setTrustedTypesPolicy } from "@solidjs/web";
import { App } from "./app";
import { onOpen, start, startAtNewAddress } from "./session";
import { follow, tick } from "./state";

onOpen((answer) => void follow(answer));
setInterval(tick, 1000);
void start();
addEventListener("hashchange", startAtNewAddress);

// SolidJS makes its elements from markup that is fixed at build time. The policy of the page lets only
// the policy with this name write markup, so it has to exist before the first render.
if (window.trustedTypes) {
  setTrustedTypesPolicy(window.trustedTypes.createPolicy("seawall", { createHTML: (html) => html }));
}

const root = document.getElementById("app");
if (!root) throw new Error("index.html has no element #app");
render(() => <App />, root);
