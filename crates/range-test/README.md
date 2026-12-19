# crates/range-test

This crate is `seawall-range-test`, the Rust range test. It runs its cases over SSH against the machines of one run of `range/up.sh`. It uses the keys and the pinned host keys of the run folder.

It implements CL0 task 10 of [docs/designs/check_library.md](../../docs/designs/check_library.md), with the interfaces of "CL0 Rust helper". "Testing", "On the range", gives the cases. This crate has one of them, `refused-forced`. CL1 and CL2 add the others, and CL2 ports the cases of `range/test-m1.sh` and `range/test-m2.sh` into it.

## Run

Run it on Linux, from the repository root, after `range/up.sh`:

```sh
cargo run --locked --release -p range-test -- --run <run folder> [--case <name>]
```

The run folder is `<dir>/run/` of `range/up.sh`. It must hold `scope.toml`, `read_key` and `write_key`. The test never writes to it. Without `--case`, the program runs every case, which is `refused-forced` alone for now. `scripts/check-integration.sh` runs `--case refused-forced` after `range/test-m2.sh`, as [AGENTS.md](../../AGENTS.md) "The integration check" says.

Each case that passes prints `ok <case>`. The first failure prints `FAIL <case>: <what differed>` and stops the run. The last line is `range-test: PASS` or `range-test: FAIL <case>`.

| Exit | Meaning |
| --- | --- |
| 0 | Every case passed |
| 1 | A case failed |
| 2 | A usage error. `--run` is missing, a flag is unknown or given twice, or the case is unknown. Or the run folder lacks a readable `scope.toml`, `read_key` or `write_key`. The program prints one line on standard error, then the usage line |
| 64 | Not Linux. The program prints `seawall-range-test: Linux only` on standard error |

## The case refused-forced

The case sends every refused case of `crates/helper/tests/refused_input.rs` through the forced commands of the range machines. It sends each case as `seawall-read` and as `seawall-write`, on every `[[target]]` of `scope.toml`.

### Which cases it sends

The forced command, `set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND`, splits the command on blanks. A case with no words, with an empty word, or with whitespace inside a word reaches the helper as other words. The case sends only the other cases, each as its words joined by one space. It prints how many cases it sends and how many it does not send, and fails when it sends none.

### What passes

The sudoers rule of each account, `helper/sudoers.d/seawall`, decides who refuses. The rule of `seawall-read` covers `inspect` with any words. The rule of `seawall-write` covers `apply`, `confirm` and `reverse` with any words, and `inspect helper_checksum` exactly.

When the rule covers the words, the helper refuses them. The call passes on exit 64, no standard output, and a standard error of exactly `seawall-helper: <reason>`, the reason of the case. When the rule does not cover the words, `sudo` refuses them. The call passes on exit 1, no standard output, and a standard error that starts with `sudo: `.

### The pending state

Before the first case, the case reads `inspect pending` as `seawall-read` on each machine. After the last case, it reads it again and requires the same answer.

### The connections

The SSH client accepts only the `host_key` of the target in `scope.toml`. It signs in with `read_key` or `write_key`, with no agent and no other key. It opens one session for each machine and account, and one channel for each call. A connection has 10 seconds, and a call has 120 seconds.

A different host key, a timeout, a lost session or a call with no exit status fails the case. The message names the machine, the account and the words.

## Files

*   [src/main.rs](src/main.rs): the program. Four parts run on every host: the argument parsing, the filter of the cases that the forced command can carry, the expected refusal and the loader of `scope.toml`. Their unit tests run in `scripts/check.sh`. The SSH client and the case are Linux only.

`src/main.rs` reads the refused cases from `crates/helper/tests/common/mod.rs`, with `#[path]`. The helper's tests `refused_input.rs` and `binary.rs` read the same file, so the three runs use one list.

That module uses only `protocol` and the standard library. A dev-dependency of `crates/helper` that this crate lacks breaks the build here. A unit test checks that the list holds `REFUSED_COUNT` cases.

The SSH client follows `connect` and `run_command` of [crates/gateway/src/read.rs](../gateway/src/read.rs), but does not link `gateway`. Later cases test the gateway from this program, so the test does not link the code it tests.

## Test

```sh
cargo test -p range-test --locked
```
