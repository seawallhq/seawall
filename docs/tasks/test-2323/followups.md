# Follow-ups: TEST-2323

## Spec review round 2

*   [P3] `scope check` read timeout: the 660 seconds rest on a design size of 20 targets, but the scope file has no limit on the number of targets. With a larger scope, the CLI reports `gateway_unreachable` while the gateway goes on checking and writing record lines. Either state the 20-target assumption next to the timeout in section 7 of the design, or make the `detail` of a read timeout say that the gateway can still be checking and that `evidence verify` shows the record.
