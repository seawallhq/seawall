# Diff review: TEST-2340

## Round 1

Reviewed head: bffbb5a2228cbc7441e0f92529e2d745955cd50e

[✅ LGTM]

[P2] crates/cli/src/main.rs lines 60-66 (CHECK_LIMITS), docs/agents.md line 127, docs/designs/seawall.md line 521: the 16 MiB bound counts 64 KiB of raw read output per read, but the response carries that output JSON-escaped. The output can be in `value` (a successful read) or `detail` (a failed read), and `crates/gateway/src/read.rs` caps only the raw bytes (MAX_OUTPUT, line 24). A quote or a backslash doubles in JSON, and a control byte becomes six bytes (`\u001f`). So a target that answers with output full of such bytes can push a response for 20 targets past 16 MiB. The command then exits 1 with `bad_response` and prints none of the states. The record keeps them all, and `seawall status` shows them, so nothing is lost and the exit code is still 1. The claim "That limit holds 20 targets with 12 reads each" is still wrong for that input. Fix: either raise the limit to cover the escaped worst case, or keep 16 MiB and change the docs and the design to say that it holds the raw 64 KiB per read and that a response past it is `bad_response`, with `seawall status` as the way to read the states.

[P3] crates/cli/tests/cli_tests.rs: no test covers the two new per-command values of `exchange` for `check`: the `bad_response` text "longer than 16777216 bytes" for a response over 16 MiB, and the timeout hint that names `seawall status`. The over-1-MiB case shows that the limit was raised, but not that it holds at 16 MiB. Fix: add a unit test that builds a `Response::TooLong` outcome through `ask` with `CHECK_LIMITS`, or a fake gateway that sends 16 MiB without a line feed, and check the detail text. Testing the timeout hint end to end is not practical because of the 7260-second timeout, so this is optional.

[P3] crates/evidence/src/lib.rs lines 145-151 (`read_chain`): `walk_chain` already parses each line in `parse_line` (line 279), and `read_chain` parses the same raw line again with `serde_json::from_str`. That doubles the JSON work of `seawall status` on a large record. Fix: have `walk_chain` pass the parsed object that `parse_line` built to `f`, or accept the cost and leave it as it is.

### Triage

*   [1] [P2] PROPOSE FIX. Evidence: `CHECK_LIMITS` in crates/cli/src/main.rs (lines 60 to 66) sets 16 MiB from 20 × 12 × 64 KiB of raw output, and `MAX_OUTPUT` in crates/gateway/src/read.rs (line 24) caps only the raw bytes, so JSON escaping can push a full response past the limit. The result is `bad_response` with exit 1, and the record and `seawall status` keep every state. Not fixed in this round: the round passed (rule 5). Written to followups.md.
*   [2] [P3] PROPOSE FIX. Evidence: no test in crates/cli/tests/cli_tests.rs or crates/cli/src/main.rs names the 16777216-byte detail or the `seawall status` hint of `CHECK_LIMITS` (crates/cli/src/main.rs line 65). Not fixed in this round. Written to followups.md.
*   [3] [P3] PROPOSE FIX. Evidence: `read_chain` (crates/evidence/src/lib.rs line 146) calls `serde_json::from_str` on each raw line, and `parse_line` (line 279) has already parsed it in `walk_chain`. A cost only, no wrong result. Not fixed in this round. Written to followups.md.

Final verdict: findings 1 P2, 2 P3
