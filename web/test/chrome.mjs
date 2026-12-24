// Finds the Chrome that the browser test starts. As a program it prints the path, and ends with 1 when
// there is none: node test/chrome.mjs

import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PLACES = [
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/opt/google/chrome/chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/google-chrome",
];

/** The path of an installed Chrome, or `undefined`. */
export const chrome = () => PLACES.find((path) => existsSync(path));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const path = chrome();
  console.log(path ?? "no Chrome at its usual places");
  process.exit(path ? 0 : 1);
}
