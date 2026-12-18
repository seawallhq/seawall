# Follow-ups: TEST-2336

*   [P3] From diff review round 1: README.md "State of the project" says that `seawall scope check` checks each target, but the command also takes one target name (`scope check [<name>]`, `crates/cli/src/main.rs` line 95). Fix: "asks the gateway to check each target, or the one named, over SSH".
*   [nit] From the code review: README.md "State of the project" lists the helper's `apply` mode as an M0 part (line 43), then says that the tool does not yet fix weaknesses (line 44). Fix: "The command line does not yet check targets for weaknesses or fix them".
