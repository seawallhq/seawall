// Bundles modules of src/ for a test in Node, so that a test runs them as they are.

import { join } from "node:path";
import { build } from "esbuild";

/** The source of a module with these exports, as a `data:` address. Each address with another end is a new
 * copy of the module, as a page that is loaded again. */
export async function bundle(contents) {
  const bundled = await build({
    stdin: { contents, resolveDir: join(import.meta.dirname, "..") },
    write: false,
    bundle: true,
    format: "esm",
    conditions: ["browser"],
    define: { "process.env.NODE_ENV": '"production"' },
  });
  return `data:text/javascript;base64,${Buffer.from(bundled.outputFiles[0].contents).toString("base64")}`;
}
