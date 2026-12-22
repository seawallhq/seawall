# crates/lookup

This crate is `seawall-lookupd`, the lookup service of domain assessment. It asks the DNS servers of the internet, parses their answers and gives checked results over a Unix socket. It holds no key, opens no file of Seawall and writes no record line. "The lookup service" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design.

Its socket is for the gateway only. The gateway has a client for it ([src/lookup_client.rs](../gateway/src/lookup_client.rs)). No operation uses the client yet, so no part of Seawall sends the service a request. The service answers `resolve`, `proof_dns` and `end_run`. The other operations of the design are not built yet, and a request for one gets `bad_request`.

## Run

```text
seawall-lookupd --socket <path>
```

| Argument | Meaning |
| --- | --- |
| `--socket` | The Unix socket to listen on, mode 0660. Required. |
| `--root-hints` | A file of root servers in place of the built-in ones. Only a build with the feature `test-ranges` has it. |

The service exits 2 for a usage error. It exits 1 when it cannot start, and prints one line to standard error. A socket that another process listens on, or another kind of file at the path, stops the start. The check never waits. On Linux, a process that accepts nothing and has a full backlog counts as listening. The service replaces a socket that refuses connections, which a killed instance leaves behind.

[packaging/seawall-lookupd.service](../../packaging/seawall-lookupd.service) runs it as the user `seawall-lookup`, with no access to `/etc/seawall` or `/var/lib/seawall`. The unit denies the reserved address blocks. It also hides `/run`, except the folder of the service's own socket. So the service cannot ask a daemon with a socket there to reach a private address. A socket in the abstract namespace stays reachable. So does a socket file outside `/run` and `/tmp` that the user `seawall-lookup` can open. [docs/install.md](../../docs/install.md) installs it.

## The socket

A connection carries one JSON request line and one JSON response line. [crates/domain/src/lookup.rs](../domain/src/lookup.rs) has the messages and their limits.

*   The service serves at most 16 connections at once. More callers wait.
*   A caller has 10 seconds to send its whole line, and 10 seconds to take the response. After that, the service closes the connection.
*   A caller keeps its side open until it has the response. When it closes, or sends anything after its line, the service drops the request and its DNS queries.
*   A line that is not a valid request gets `bad_request`. For a line over 64 KiB, a caller that is still writing can see a closed connection instead.
*   All requests together start at most 20 DNS queries a second.

`proof_dns` asks every authoritative name server of a domain for its proof record:

*   The response lists each address of each name server with its answer. The caller gets the verdict from it with `domain::proof::proved`.
*   When `error` is set, the list can be incomplete, and the domain is not proved.
*   One request sends at most 64 queries to find the servers and their addresses, and at most 32 TXT queries. It ends within 80 seconds.

The service works for one run at a time, and keeps the zone cuts that it found for that run:

*   The requests of one run share the cache and run at the same time. The cache holds at most 10,000 zones and 32 MiB.
*   A `resolve` or a `proof_dns` of another run gets `busy` while the current run has an open request. Otherwise the other run takes over, with an empty cache.
*   A request with `run` null belongs to no run. It keeps no cache, and never gets or causes `busy`.
*   `end_run` drops the cache of the current run. For any other run it changes nothing. It always answers `{"ok":true}`. Requests of the run that are still open finish.

The service logs start errors and socket errors to standard error, and never a name or an answer.

## Files

*   [Cargo.toml](Cargo.toml): the crate, its binary `seawall-lookupd` and the feature `test-ranges`. The feature turns on the test hooks of [crates/domain](../domain/README.md#the-feature-test-ranges).
*   [src/lib.rs](src/lib.rs): `bind`, `Service` with the run and its cache, and `serve` with the connections and their limits.
*   [src/main.rs](src/main.rs): the arguments, the root servers and the start.
*   [tests/service_tests.rs](tests/service_tests.rs): the start of the program, a socket in use, the socket mode, refused lines and early closes, on a socket in a temporary folder.
*   [tests/lookup_tests.rs](tests/lookup_tests.rs): `resolve`, `proof_dns`, the runs and the limits, against scripted DNS servers on 127.0.0.1. It runs only with the feature.
*   [tests/test_hooks_off.rs](tests/test_hooks_off.rs): a build without the feature has no `--root-hints` and refuses 10.0.0.1.
*   [tests/common/mod.rs](tests/common/mod.rs): what the test files share.

## Test

Run the tests of this crate from the repository root, without the feature and with it. No test sends a packet off the machine:

```sh
cargo test -p lookup --locked
cargo test -p lookup --locked --features test-ranges
```
