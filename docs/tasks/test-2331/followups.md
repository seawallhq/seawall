# Follow-ups: TEST-2331

*   [P2] From the build step: `scripts/verify_chain.py` prints text only. Add a `--json` output with the result, the last fingerprint, the anchor result and the failing file and line, so an agent reads its result without parsing text. [docs/agents.md](../../agents.md) "Output for people only" names it.
*   [P2] From the build step: a usage error of `seawall`, and its `--help`, print the text of the argument parser also with `--json`. Add a JSON object for a usage error, with `ok` false, `error` `usage` and exit 2, when `--json` is on the command line.
*   [P3] From the build step: `seawall-gatewayd` prints its start errors as text. Add a machine-readable form, or document the start errors in the install page that the design plans (`docs/install.md`).
