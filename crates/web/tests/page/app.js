// The test page: the smallest page that keeps the contract of crates/web/README.md.
"use strict";

const KEY = "key";
const text = document.getElementById("text");
const button = document.getElementById("end");

function show(message, signedIn) {
  text.textContent = message;
  button.hidden = !signedIn;
}

function closed() {
  sessionStorage.removeItem(KEY);
  show("This session is over. Get a new address in the terminal.", false);
}

// Sends a request with the key. A 403 ends the session of this tab.
async function ask(method, path) {
  const headers = { Authorization: "Bearer " + sessionStorage.getItem(KEY) };
  const answer = await fetch(path, { method, headers });
  if (answer.status === 403) {
    closed();
    return null;
  }
  if (!answer.ok) throw new Error(path + " gave " + answer.status);
  return answer;
}

async function start() {
  const code = new URLSearchParams(location.hash.slice(1)).get("code");
  if (code !== null) {
    history.replaceState(null, "", location.pathname);
    sessionStorage.removeItem(KEY);
    const answer = await fetch("/api/session", { method: "POST", body: JSON.stringify({ code }) });
    if (!answer.ok) return closed();
    sessionStorage.setItem(KEY, (await answer.json()).key);
  }
  if (sessionStorage.getItem(KEY) === null) return closed();
  const answer = await ask("GET", "/api/state");
  if (answer === null) return;
  const { user, role } = await answer.json();
  show("You are " + user + ". Your role: " + (role ?? "none") + ".", true);
}

function run(step) {
  step().catch(() => show("Seawall does not answer.", false));
}

button.addEventListener("click", () => run(async () => {
  if (await ask("POST", "/api/end")) closed();
}));
// A new address in the same tab changes only the part after #, and the browser loads nothing.
addEventListener("hashchange", () => run(start));
run(start);
