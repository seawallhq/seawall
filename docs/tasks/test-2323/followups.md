# Follow-ups: TEST-2323

## Spec review round 2

*   [P3] `scope check` read timeout: the 660 seconds rest on a design size of 20 targets, but the scope file has no limit on the number of targets. With a larger scope, the CLI reports `gateway_unreachable` while the gateway goes on checking and writing record lines. Either state the 20-target assumption next to the timeout in section 7 of the design, or make the `detail` of a read timeout say that the gateway can still be checking and that `evidence verify` shows the record.

## Diff review round 1

*   [P3] `exchange` length test (contested, no change): the reviewer proposed `line.len() as u64 >= MAX_RESPONSE`. The `line.pop()` before the test already removes the last byte, so the current `+ 1 >= MAX_RESPONSE` is right. See "Contested findings" in the checklist.

## Code review

*   [nit] `evidence anchor` removes any existing `<file>.tmp`, also one the operator made (crates/cli/src/main.rs, `write_anchor`). Use a temporary name that only this command makes, or refuse when the file exists.
*   [nit] An `init` killed part way leaves `<keys>/gw` without `<etc>/installation`, and every rerun refuses with `already_initialised`. Document the cleanup, or name the partial state in the detail.
*   [nit] A usage error, `--help` or `--version` prints clap's text with no fingerprint line and no JSON object, even with `--json`. Say so in the module doc of crates/cli/src/main.rs and in section 7 of the design.
