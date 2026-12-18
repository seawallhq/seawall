# Follow-ups: TEST-2336

*   [P3] From diff review round 1: README.md "State of the project" says that `seawall scope check` checks each target, but the command also takes one target name (`scope check [<name>]`, `crates/cli/src/main.rs` line 95). Fix: "asks the gateway to check each target, or the one named, over SSH".
