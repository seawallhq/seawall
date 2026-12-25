# crates/lookup

This crate is `seawall-lookupd`, the lookup service of domain assessment. It asks the DNS servers of the internet, the certificate search service crt.sh and the address registries. With `--certspotter`, it also asks a second certificate search service, Cert Spotter. It parses their answers and gives checked results over a Unix socket. At its start, the service reads the certificate store of the system. It holds no key, opens no file of Seawall and writes no record line. "The lookup service" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design.

Its socket is for the gateway only. The gateway asks it through a client ([src/lookup_client.rs](../gateway/src/lookup_client.rs)), for the operations `domain_prove`, `discover` and `domain_daily`. The service answers `resolve`, `resolve_agreed`, `proof_dns`, `ct`, `rdap` and `end_run`. No operation of the gateway sends `ct` or `rdap` yet. The operation `proof_file` of the design is not built yet, and a request for it gets `bad_request`.

## Run

```text
seawall-lookupd --socket <path> [--certspotter]
```

| Argument | Meaning |
| --- | --- |
| `--socket` | The Unix socket to listen on, mode 0660. Required. |
| `--certspotter` | Ask Cert Spotter too in a certificate search. Without it, the service sends nothing to Cert Spotter. |
| `--root-hints` | A file of root servers in place of the built-in ones. Only a build with the feature `test-ranges` has it. |
| `--ct-crtsh-url` | The base address of a server in place of crt.sh. Only a build with the feature has it. |
| `--ct-certspotter-url` | The base address of a server in place of Cert Spotter. It needs `--certspotter`. Only a build with the feature has it. |
| `--rdap-url` | The base address of one server in place of all address registries, also for a reserved address. Only a build with the feature has it. |

The host in the last three must be a DNS name. The test range has no DNS name for its stub server yet, so these arguments cannot reach the stub.

The service trusts the authorities of the system's certificate store. If it cannot read the store at its start, it prints one line to standard error and runs. `ct` and `rdap` then give `source_unavailable`, and the other operations work. To repair this, install the package `ca-certificates` and restart the service. Without `--certspotter`, a `ct` still gives `off` for Cert Spotter.

The service exits 2 for a usage error. It exits 1 when it cannot start, and prints one line to standard error. A socket that another process listens on, or another kind of file at the path, stops the start. The check never waits. On Linux, a process that accepts nothing and has a full backlog counts as listening. The service replaces a socket that refuses connections, which a killed instance leaves behind.

[packaging/seawall-lookupd.service](../../packaging/seawall-lookupd.service) runs it as the user `seawall-lookup`, with no access to `/etc/seawall` or `/var/lib/seawall`. The unit denies the reserved address blocks. It also hides `/run`, except the folder of the service's own socket. So the service cannot ask a daemon with a socket there to reach a private address. A socket in the abstract namespace stays reachable. So does a socket file outside `/run` and `/tmp` that the user `seawall-lookup` can open. The unit does not pass `--certspotter`. [docs/install.md](../../docs/install.md) installs it, and says how an operator turns Cert Spotter on.

## The socket

A connection carries one JSON request line and one JSON response line. [crates/domain/src/lookup.rs](../domain/src/lookup.rs) has the messages and their limits.

*   The service serves at most 16 connections at once. More callers wait.
*   A caller has 10 seconds to send its whole line, and 10 seconds to take the response. After that, the service closes the connection.
*   A caller keeps its side open until it has the response. When it closes, or sends anything after its line, the service drops the request with its DNS queries and its HTTPS request.
*   A line that is not a valid request gets `bad_request`. For a line over 64 KiB, a caller that is still writing can see a closed connection instead.
*   All requests together start at most 20 DNS queries a second.

`resolve` asks for the records of a name and takes the first usable answer. `resolve_agreed` asks every authoritative name server of the name for its records of one type:

*   It gives the records only when all servers agree on them. When two servers hold different records, the error is `disagree`.
*   A server without a usable answer fails the request.
*   One request sends at most 64 queries to find the servers and their addresses, and at most 32 queries for the records. It ends within 80 seconds.

`proof_dns` asks every authoritative name server of a domain for its proof record:

*   The response lists each address of each name server with its answer. The caller gets the verdict from it with `domain::proof::proved`.
*   When `error` is set, the list can be incomplete, and the domain is not proved.
*   One request sends at most 64 queries to find the servers and their addresses, and at most 32 TXT queries. It ends within 80 seconds.

`ct` searches crt.sh for the names under a domain that certificates hold. With `--certspotter`, it then searches Cert Spotter too:

*   The response has one list of at most 10,000 names. Each name has the services that gave it, and `wildcard_below` when a certificate names `*.<name>`.
*   Each service has a state. A `failed` service has a reason, and the names of its earlier pages stay. A failure does not stop the other service.
*   Without `--certspotter`, the state of Cert Spotter is `off`, with no reason. The service sends Cert Spotter no request, so `off` is neither a failure nor a complete answer. The names then come from crt.sh alone. crt.sh is often not available, and the search then gives no name.
*   `truncated` names the limit that cut a service: `names`, `pages` (10 pages) or `bytes` (a later page over 16 MiB). A first answer over 16 MiB is a failure with `too_large`.
*   One search runs at a time. It ends within 80 seconds, and this time includes the wait for the search before it. The names found by then come back. crt.sh alone gets all of this time. With `--certspotter`, it gets at most 60 seconds, and at least 20 stay for Cert Spotter.
*   The vendor of Cert Spotter allows a limited number of queries "per hour without an account, for personal or evaluation purposes" ([vendor's page](https://sslmate.com/ct_search_api/), read on 2026-12-25). `seawall-lookupd` has no setting for an account, so Cert Spotter is off by default.
*   The vendor gives no number for this limit. On 2026-12-24, the answers showed a limit of 10. The vendor's free plan allows 10 full-domain queries an hour, the kind that the service sends.
*   Each page of Cert Spotter is one request, so a search that needs 10 pages can use up the hour. The next domain then gets `http_429` for Cert Spotter, and only the names from crt.sh. The service never waits for the next hour and never tries again.

`rdap` asks the registry of an address for the name of its network and its owner:

*   One request to a registry runs at a time, for at most 10 seconds and 1 MiB. Two requests start at least 1 second apart. `rdap` ends within 80 seconds, and this time includes the wait.
*   An address in a reserved block, or one that no registry has, gives `no_registry`. The service sends nothing for it.
*   The service follows no redirect. Some registries redirect to another one, as LACNIC does for Brazilian addresses. Such an address gives `http_<status>` and no owner.

The service works for one run at a time. For that run, it keeps the zone cuts that it found and the addresses of the services that it asked over HTTPS:

*   The requests of one run share the cache and run at the same time. The cache holds at most 10,000 zones and 32 MiB.
*   A request of another run gets `busy` while the current run has an open request. Otherwise the other run takes over, with an empty cache.
*   A request with `run` null belongs to no run. It keeps no cache, and never gets or causes `busy`.
*   `end_run` drops the cache of the current run. For any other run it changes nothing. It always answers `{"ok":true}`. Requests of the run that are still open finish.

The service logs start errors and socket errors to standard error, and never a name or an answer.

## Files

*   [Cargo.toml](Cargo.toml): the crate, its binary `seawall-lookupd` and the feature `test-ranges`. The feature turns on the test hooks of [crates/domain](../domain/README.md#the-feature-test-ranges).
*   [src/lib.rs](src/lib.rs): `bind`, `Service` with the run and its cache, and `serve` with the connections and their limits.
*   [src/sources.rs](src/sources.rs): `ct` and `rdap`, with their turns, time limits and requests.
*   [src/main.rs](src/main.rs): the arguments, the root servers, the certificate store and the start.
*   [tests/service_tests.rs](tests/service_tests.rs): the start of the program, a refused certificate store, a socket in use, the socket mode, refused lines and early closes, on a socket in a temporary folder.
*   [tests/lookup_tests.rs](tests/lookup_tests.rs): `resolve`, `resolve_agreed`, `proof_dns`, the runs and the limits, against scripted DNS servers on 127.0.0.1. It runs only with the feature.
*   [tests/source_tests.rs](tests/source_tests.rs): `ct` and `rdap` against a scripted DNS server and local HTTPS servers on 127.0.0.1. It runs only with the feature. It shares the HTTPS server with the tests of [crates/fetch](../fetch/README.md).
*   [tests/test_hooks_off.rs](tests/test_hooks_off.rs): a build without the feature has none of the test arguments and refuses 10.0.0.1.
*   [tests/common/mod.rs](tests/common/mod.rs): what the test files share.

## Test

Run the tests of this crate from the repository root, without the feature and with it. No test sends a packet off the machine:

```sh
cargo test -p lookup --locked
cargo test -p lookup --locked --features test-ranges
```
