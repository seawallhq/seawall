# crates/range-test

This crate is `seawall-range-test`, the Rust range test. It runs its cases over SSH against the machines of one run of `range/up.sh`. It uses the keys and the pinned host keys of the run folder. It reads machine state through the admin channel, the QEMU guest agent of each machine.

"Testing", "On the range", in [docs/designs/check_library.md](../../docs/designs/check_library.md), gives the range cases. This crate has two of them, `refused-forced` and `signed-plans`. The other cases are not built yet, and the cases of `range/test-inspect.sh` and `range/test-fixes.sh` are still shell scripts.

## Run

Run it on Linux, from the repository root, after `range/up.sh`:

```sh
cargo run --locked --release -p range-test -- --run <run folder> [--case <name>] [--out <folder>]
```

The run folder is `<dir>/run/` of `range/up.sh`. It must hold `scope.toml`, `read_key`, `write_key` and `approver_ed25519`. The case `signed-plans` also needs the socket `debian-planted.qga` of the admin channel, and checks it itself. The test never writes to the run folder.

With `--out <folder>`, the case `signed-plans` writes its call lines to `<folder>/signed-plans.jsonl` ("The call lines" below). The case creates the folder when it is missing, and starts the file empty. The case `refused-forced` writes nothing there. Without `--out`, the program writes no file.

Without `--case`, the program runs every case: `refused-forced`, then `signed-plans`. `scripts/check-integration.sh` runs `--case refused-forced` and then `--case signed-plans --out <dir>/signed-plans-record` after `range/test-fixes.sh`, as [AGENTS.md](../../AGENTS.md) "The integration check" says.

Each case that passes prints `ok <case>`. The first failure prints `FAIL <case>: <what differed>` and stops the run. The last line is `range-test: PASS` or `range-test: FAIL <case>`.

| Exit | Meaning |
| --- | --- |
| 0 | Every case passed |
| 1 | A case failed |
| 2 | A usage error. `--run` is missing, a flag is unknown, given twice or has no value, or the case is unknown. Or the run folder lacks a readable `scope.toml`, `read_key`, `write_key` or `approver_ed25519`. The program prints one line on standard error, then the usage line |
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

## The case signed-plans

The case sends plans of the step `account_lock guest` to `debian-planted`, as `seawall-write`, through the forced command. Each plan has a plan id and a nonce of its own, and no guard delay. The case builds each plan block as the gateway does, with `PlanBlock::to_bytes` of `crates/protocol`. A block names the target, the SHA-256 fingerprint of the target's `host_key` in `scope.toml`, the plan id, and the step with its words. Its `not-after` time is one hour ahead of the range host's clock. The case signs it with `approver_ed25519` in the namespace `seawall-plan`, with `sha512`. It sends the block and the signature on the standard input of `apply`, in the executor's form. That form is the nine lines of the block, then the armored signature, which ends in one line feed. After the input, the case sends the end of input.

The step's object is `/etc/shadow`. Before the first plan, the case reads the object's SHA-256, mode, owner and inode through the admin channel. It never writes the file's content into a message.

The plans, in order:

| Plan | What passes |
| --- | --- |
| No standard input | Refused with `signature_missing` |
| A signed block for `guest`, sent as `apply account_lock user <plan id>` | Refused with `plan_mismatch` |
| A signed block whose `not-after` time is one day in the past | Refused with `plan_expired` |
| A block signed by an Ed25519 key from a fixed seed, which no approvers file enrolls | Refused with `key_unknown` |
| A signed block with the host key of `debian-clean` | Refused with `host_key_mismatch` |
| A signed block | Exit 0 with no standard output and no standard error. `inspect account_state guest` as `seawall-read` reads `locked`. Then `reverse <plan id>` exits 0 with no output |
| The same signed block again, after its reverse | Refused with `plan_replayed` |

A refusal passes on exit 64, no standard output, and a standard error of exactly `seawall-helper: refused: <reason>`. After each refusal, the object's SHA-256, mode, owner and inode equal what the case read before the first plan. After the reverse, its SHA-256, mode and owner equal them too. The reverse can give the file a new inode.

After `plan_replayed`, all four equal their values after the reverse. When the SHA-256 differs, the message names the fields of the `guest` line that differ, or says that another line differs.

The case reads `inspect pending` before and after, as `refused-forced` does, and requires the same answer. When the read of `account_state` fails, the case still sends the reverse, so that `guest` is not left locked.

### The call lines

With `--out`, the case writes one JSON object per helper call to `signed-plans.jsonl`, in the order sent. It writes each line as soon as it has the fields of the call, before it checks the call. So a failed run keeps the lines up to the failure. The case empties the file before its first check, so a run that fails early leaves no lines of an earlier run.

A call that returns no result, such as a timeout, writes no line. `seawall-record-trace --signed-plans` converts the file into a trace of `specs/SignedPlans.tla` ([specs/README.md](../../specs/README.md), "The signed-plans trace").

| Field | Value |
| --- | --- |
| `plan` | The plan id of the call |
| `role` | The reason of a refused plan (`signature_missing`, `plan_mismatch`, `plan_expired`, `key_unknown` or `host_key_mismatch`), `signed` for the signed plan and its reverse, or `replayed` for the signed plan sent again |
| `call` | `apply` or `reverse` |
| `exit` | The exit status, or null when the call gave none |
| `stdout_empty` | Whether the standard output was empty. The line never holds the output itself |
| `stderr` | The standard error, without its last line feed |
| `changed` | Whether the object differs from its state before the call: true, false, or null when the case did not read it |

How the case gets `changed`:

*   A refusal: the object after the call against the object before the first plan, or after the reverse for `replayed`. Equal gives false. The comparison takes the SHA-256, mode, owner and inode, as the check of the refusal does.
*   The signed apply: `inspect account_state guest` after it. `locked` gives true, any other state false. When the apply fails, the case skips the read. Then, and when the read fails, the line holds null.
*   The reverse: the object after it against the object before the first plan. Equal gives true, because the object left the locked state.

The lines hold no content of `/etc/shadow`.

## The admin channel

`range/up.sh` gives each machine a `virtio-serial` port `org.qemu.guest_agent.0` on the Unix socket `<run folder>/<machine>.qga`, and `range/provision.sh` installs `qemu-guest-agent`. The agent runs as root. The case reads the object with `guest-exec` of `sha256sum` and `stat`, and reads the file into memory with `guest-file-open`, `guest-file-read` and `guest-file-close`. Before that, it writes a probe file with `guest-file-write`, reads it back and removes it, which checks the channel.

The agent answers one JSON object per line. The client first sends `guest-sync` with a random id. It drops every line until the answer with that id, so bytes that an earlier client left behind do no harm.

It tries to connect and sync for up to 60 seconds, for an agent that is still starting. A connect has 5 seconds, a command 30 seconds, and a program of `guest-exec` 60 seconds. The client reads at most 4 MiB for one command. A timeout, too many bytes, or an `error` answer of the agent fails the case. The message names the machine and the command.

## Files

*   [src/main.rs](src/main.rs): the program. These parts run on every host: the argument parsing, the filter of the cases that the forced command can carry, the expected refusal, the loader of `scope.toml`, the plan blocks, signed inputs and call lines of `signed-plans`, and the object checks. Their unit tests run in `scripts/check.sh`. The SSH client and the cases are Linux only.
*   [src/agent.rs](src/agent.rs): the client of the admin channel. The JSON commands and answers, the base64 of the agent and the match of the `guest-sync` answer run on every host, with unit tests. The socket part is Linux only.

`src/main.rs` reads the refused cases from `crates/helper/tests/common/mod.rs`, with `#[path]`. The helper's tests `refused_input.rs` and `binary.rs` read the same file, so the three runs use one list.

That module uses only `protocol` and the standard library. A dev-dependency of `crates/helper` that this crate lacks breaks the build here. A unit test checks that the list holds `REFUSED_COUNT` cases.

The SSH client follows `connect` and `run_command` of [crates/gateway/src/read.rs](../gateway/src/read.rs), but does not link `gateway`. Later cases test the gateway from this program, so the test does not link the code it tests.

## Test

```sh
cargo test -p range-test --locked
```

A unit test builds the eight call lines of a CI run with the case's line writer. It compares them with the fixture `crates/record-trace/tests/fixtures/signed-plans.jsonl`, so the case and the converter read one format. Another checks that `--out` creates a missing folder.
