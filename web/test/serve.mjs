// A stand-in for seawall web: it serves a built page with a saved answer, and with the headers of the real
// server. The browser test uses it. To look at a page by hand, run from web/:
//
//   node test/serve.mjs dist fleet
//
// The first word is the folder of the built page, the second one is a name in test/answers/, or `many` for
// 200 servers. A third word names a state in test/answers/record.json. It has no user check and no real key, so
// it serves only the made-up servers of those files.

import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = import.meta.dirname;
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
};

/** The policy of the real server, from its source, so that a test never passes under a weaker one. */
export function policy() {
  const source = readFileSync(join(HERE, "../../crates/web/src/server.rs"), "utf8");
  const found = /const CONTENT_POLICY: &str = "([^"]+)";/.exec(source);
  if (!found) throw new Error("crates/web/src/server.rs has no CONTENT_POLICY");
  return found[1].replace(/\\\n\s*/g, "");
}

/** One of the answers that the test `the_saved_answers_are_what_the_program_answers` of crates/web writes. */
export const saved = (name) => JSON.parse(readFileSync(join(HERE, "answers", `${name}.json`), "utf8"));

/** A saved answer about the record for each of these states. */
export const records = () => saved("record");

/** The saved details of the servers of an answer, by what stands after `/api/server/`, or none. */
export function details(name) {
  try {
    return saved(`${name}-details`);
  } catch (error) {
    if (error.code === "ENOENT") return {};
    throw error;
  }
}

/** An answer with 200 made-up servers, 180 of them clean, each with 30 days of four checks a day. The rows
 * are the ones of `fleet` with other names. */
export function many() {
  const fleet = saved("fleet");
  const clean = fleet.servers.find((server) => server.name === "app-01");
  const other = fleet.servers.filter((server) => server.word !== "clean");
  const servers = Array.from({ length: 200 }, (_, i) => ({
    ...(i < 20 ? other[i % other.length] : clean),
    name: `made-up-${String(i + 1).padStart(3, "0")}`,
  }));
  return { ...fleet, servers, names: servers.map((server) => server.name) };
}

/** Serves the page in `dist` with `answer`, the details of its servers and fixes, and `lines`: answers about a record by what
 * stands after `/api/record`. `send` gives the next answer to the page that waits for news. */
export async function serve(dist, answer, servers = {}, lines = records().complete) {
  const headers = {
    "Content-Security-Policy": policy(),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
  };
  let turn = 1;
  let now = answer;
  let record = lines;
  let checks = 0;
  let other;
  const waiting = new Set();
  const give = (response) => {
    response.writeHead(200, { ...headers, "Content-Type": "application/json" });
    response.end(JSON.stringify({ ...now, version: `saved-${turn}` }));
  };
  const server = createServer((request, response) => {
    const { pathname, searchParams } = new URL(request.url, "http://127.0.0.1");
    if (other !== undefined) {
      response.writeHead(other, { "Content-Type": "text/html" });
      response.end("<p>The page of another program</p>");
      return;
    }
    if (pathname === "/api/state") {
      if (searchParams.get("since") !== `saved-${turn}`) return give(response);
      waiting.add(response);
      response.on("close", () => waiting.delete(response));
      return;
    }
    if (pathname === "/api/session") {
      response.writeHead(200, { ...headers, "Content-Type": "application/json" });
      response.end('{"key":"made-up"}');
      return;
    }
    if (pathname === "/api/record/check") {
      checks += 1;
      response.writeHead(204, headers);
      response.end();
      return;
    }
    if (pathname === "/api/record") {
      const part = record?.[request.url.slice("/api/record".length)];
      response.writeHead(part ? 200 : 503, { ...headers, "Content-Type": "application/json" });
      response.end(part && JSON.stringify(part));
      return;
    }
    const about = /^\/api\/(?:server|fix)\//.exec(pathname);
    if (about) {
      const detail = servers[request.url.slice(about[0].length)];
      response.writeHead(detail ? 200 : 404, { ...headers, "Content-Type": "application/json" });
      response.end(detail && JSON.stringify(detail));
      return;
    }
    const file = normalize(pathname === "/" ? "/index.html" : pathname);
    const type = TYPES[/\.\w+$/.exec(file)?.[0]];
    let body;
    try {
      body = type && readFileSync(join(dist, file));
    } catch {
      // Not a file of the page.
    }
    response.writeHead(body ? 200 : 404, body ? { ...headers, "Content-Type": type } : headers);
    response.end(body);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    url: `http://127.0.0.1:${server.address().port}/#code=made-up`,
    send(next) {
      now = next;
      turn += 1;
      for (const response of waiting) give(response);
      waiting.clear();
    },
    /** The next answers about the record. Without one, the program is silent about it. */
    lines(next) {
      record = next;
    },
    /** The program ends, and another one gives this status on the same port. The port is never free in between. */
    takeOver(status) {
      other = status;
      server.closeAllConnections();
    },
    /** How often the page asked for a new check of the record. */
    checks: () => checks,
    close() {
      server.closeAllConnections();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [dist, name, state] = process.argv.slice(2);
  if (!dist || !name) throw new Error("usage: node test/serve.mjs <folder of the page> <name in test/answers> [state of the record]");
  const lines = records()[state ?? "complete"];
  console.log((await serve(dist, ...(name === "many" ? [many(), {}, lines] : [saved(name), details(name), lines]))).url);
}
