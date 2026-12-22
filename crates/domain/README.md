# crates/domain

This crate is the shared library of domain assessment. It holds what the programs that look at a domain from the outside must agree on. [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design, and "Overview" there says which parts are built.

The lookup service, [crates/lookup](../lookup/README.md), and the gateway, [crates/gateway](../gateway/README.md), call it. The gateway uses the messages, the line reader and the address policy, and never the resolver. Nothing uses the verdict on a proof or the domain state yet. `crates/cli` depends on it only for the feature `test-ranges`.

The crate opens no file and writes no record line. Only the resolver opens a network connection, and it asks the address policy first. An input from the network never causes a panic: every failure is a value.

## Files

*   [src/lib.rs](src/lib.rs): the modules and the contract of the crate.
*   [src/net.rs](src/net.rs): the reserved address blocks and `Policy`. `Policy::allows` says whether the tool can connect to an address. `Policy::overlaps_reserved` says whether a range shares an address with a reserved block. It exports the crate `ipnet` as `domain::net::ipnet`.
*   [src/dns.rs](src/dns.rs): `Resolver`, which asks the authoritative servers itself, from the root servers down. `resolve` gives the values of one `resolve` response. A caller creates one resolver for each run, and can send it several requests at the same time. The resolver keeps the zone cuts that it finds until `clear`, and never an answer. `ResolverConfig::with_pace` sets the least time between two queries, for all resolvers with a clone of the configuration. The module exports the crate `hickory-proto` as `domain::dns::proto`.
*   [src/lookup.rs](src/lookup.rs): the messages `resolve`, `proof_dns` and `end_run` of the lookup socket, with their limits. `parse_request` is for the side of the lookup service, and `parse_response` for the side that asked. Each refuses an unknown key and a value outside its form.
*   [src/proof.rs](src/proof.rs): the proof that the operator controls a domain, by the TXT record `_seawall-proof.<domain>`. `new_token`, `record_name` and `record_value` make the record. `prove` asks every address of every authoritative name server for it, and gives their answers. `proved` is the verdict: every name server must give the token. `without_token` names the servers that fail.
*   [src/state.rs](src/state.rs): `Domains`, which folds the `proof` lines of the record into the token, the latest result and the lapse of each domain. The caller reads the record and hands over each line. A `proof` line that the fold does not know is an error with its `seq`.
*   [src/line.rs](src/line.rs): `read_line` and `write_line`, one line of a socket within a byte limit.
*   [src/runs.rs](src/runs.rs): `new_run_id` and `valid_run_id`. A run id is `r` and 16 lower-case hex digits.
*   [src/reasons.rs](src/reasons.rs): `Reason`, the names that say why something did not happen.
*   [src/data.rs](src/data.rs): the built-in root hints from [checks-library/providers/](../../checks-library/README.md#provider-files), their parser, and `data_sha256` over data files.
*   [tests/dns_tests.rs](tests/dns_tests.rs): the resolver against scripted DNS servers on 127.0.0.1 and ::1, for each rule and each limit. It runs only with the feature.
*   [tests/proof_tests.rs](tests/proof_tests.rs): the proof against scripted DNS servers on 127.0.0.1 and ::1, and the verdict. It runs only with the feature.
*   [tests/state_tests.rs](tests/state_tests.rs): the domain state from the sample records of [crates/evidence](../evidence/README.md) and from made lines, with and without the feature.
*   [tests/net_tests.rs](tests/net_tests.rs): the edges of each reserved block, with and without the feature.
*   [tests/policy_use.rs](tests/policy_use.rs): fails when a program of the workspace names `Policy::loopback_for_tests`.

## The feature `test-ranges`

The Cargo feature `test-ranges` turns on every test hook. A normal build never has it. With the feature:

*   The policy allows the private IPv4 blocks and the documentation blocks.
*   `Policy::loopback_for_tests` exists, which also allows 127.0.0.1 and ::1.
*   `ResolverConfig` accepts root servers with a port, another socket for a server address, and shorter time limits.

Only a `[features]` table of a manifest names the feature. The step `feature-leak` of `scripts/check.sh` fails when a dependency entry or another feature turns it on.

## Test

Run the tests of this crate from the repository root, without the feature and with it:

```sh
cargo test -p domain --locked
cargo test -p domain --locked --features test-ranges
```
