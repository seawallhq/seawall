# crates/domain

This crate is the shared library of domain assessment. It holds what the programs that look at a domain from the outside must agree on. [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design, and "Overview" there says which parts are built.

The lookup service, [crates/lookup](../lookup/README.md), and the gateway, [crates/gateway](../gateway/README.md), call it. The lookup service uses the resolver, the messages and the readers of certificate and registry answers. The gateway uses the messages, the line reader, the address policy, the verdict on a proof, the proof state, the class of an address, the hosts of a domain and the mail rules. It never uses the resolver. [crates/https](../https/README.md) and [crates/data-tool](../data-tool/README.md) use the resolver. Nothing uses the rules of the proof file, the signed state of a domain, the probe allowlist or the probe messages yet. The command line, [crates/cli](../cli/README.md), uses the run ids and the hosts of a domain.

The crate opens no file and writes no record line. Only the resolver opens a network connection, and it asks the address policy first. An input from the network never causes a panic: every failure is a value.

## Files

*   [src/lib.rs](src/lib.rs): the modules and the contract of the crate.
*   [src/net.rs](src/net.rs): the reserved address blocks and `Policy`. `Policy::allows` says whether the tool can connect to an address. `Policy::overlaps_reserved` says whether a range shares an address with a reserved block. It exports the crate `ipnet` as `domain::net::ipnet`.
*   [src/dns.rs](src/dns.rs): `Resolver`, which asks the authoritative servers itself, from the root servers down. `resolve` gives the values of one `resolve` response. A caller creates one resolver for each run, and can send it several requests at the same time. The resolver keeps the zone cuts that it finds until `clear`, and never an answer. `ResolverConfig::with_pace` sets the least time between two queries, for all resolvers with a clone of the configuration. The module exports the crate `hickory-proto` as `domain::dns::proto`.
*   [src/lookup.rs](src/lookup.rs): the messages of the lookup socket, with their limits. `proof_file` is not built yet. `parse_request` is for the side of the lookup service, and `parse_response` for the side that asked. Each refuses an unknown key and a value outside its form. `Certificates::wildcard_covers` says whether a certificate for `*.<name>` covers a host.
*   [src/ct.rs](src/ct.rs): the addresses of a certificate search at crt.sh and Cert Spotter, and `Names`, which reads their answers. It keeps only names under the domain, in lower case, and at most 10,000 over both services. The caller sends the requests.
*   [src/rdap.rs](src/rdap.rs): `Registries` finds the registry of an address in the built-in tables. `parse_answer` reads the network and the owner from the registry's answer.
*   [src/servers.rs](src/servers.rs): the search for every authoritative name server of a name, and `resolve_agreed`, which asks them all for the records of one type. It gives the records only when all servers agree.
*   [src/proof.rs](src/proof.rs): the proof that the operator controls a domain, by the TXT record `_seawall-proof.<domain>`. `new_token`, `record_name` and `record_value` make the record. `prove` asks every address of every authoritative name server for it, and gives their answers. `proved` is the verdict: every name server must give the token. `without_token` names the servers that fail. For the proof of one web host by a file, `file_url` gives the address of the file, and `file_proves` judges its content. The caller fetches the file.
*   [src/state.rs](src/state.rs): `Domains`, which folds the `proof` lines of the record into the token, the latest result and the lapse of each domain. The caller reads the record and hands over each line. A `proof` line that the fold does not know is an error with its `seq`.
*   [src/decision.rs](src/decision.rs): `State`, the standing decisions about a domain as the text that an approver signs. `decide` makes the next state from the latest one and a `Decision`. `State::to_bytes` writes the text, and `State::parse` accepts only the bytes that `to_bytes` writes. `verify` checks an approver's signature over the bytes through [crates/protocol](../protocol/README.md). "Signed domain decisions" of the design gives the form and the rules.
*   [src/allowlist.rs](src/allowlist.rs): the probe allowlist, the file that carries the latest signed state of each domain to the probe. `Decisions` takes the signed states in the order of the record and renders the file. Its `review` finds the decisions that an installed section lacks. `parse` reads a file one section at a time, with the hash of each section. The module does not verify the signatures.
*   [src/protocol.rs](src/protocol.rs): the messages between the gateway and the probe, with their limits. `parse_request` is for the side of the probe, and `parse_reply` for the side of the gateway, against the request that it sent. `to_line` refuses a value that breaks a rule of the messages.
*   [src/line.rs](src/line.rs): `read_line` and `write_line`, one line of a socket within a byte limit.
*   [src/runs.rs](src/runs.rs): `new_run_id` and `valid_run_id`. A run id is `r` and 16 lower-case hex digits.
*   [src/reasons.rs](src/reasons.rs): `Reason`, the names that say why something did not happen.
*   [src/data.rs](src/data.rs): the built-in files of [checks-library/providers/](../../checks-library/README.md#provider-files), their parsers, and `data_sha256` over data files. `providers` gives the built-in provider list, and `parse_providers` reads another one.
*   [src/classify.rs](src/classify.rs): `classify`, which gives an address of a host its class: `reserved`, `third_party`, `declared` or `unconfirmed`. The caller gives every CNAME target of the host that it knows. A later target can be the one at a provider.
*   [src/hosts.rs](src/hosts.rs): the hosts of a domain. `Host` is the content of a `discovery` line of the record, and `Host::change` says whether a host needs a new line. `Hosts` keeps the last line of each host and whether the wildcard record was an alias, and refuses a `discovery` line that it does not know.
*   [src/mail.rs](src/mail.rs): the rules for the mail and DNS settings of a domain. A function such as `spf_all` or `spoofing_level` gives the value of one passive observation, from DNS answers that are already parsed. The module sends no query. `spf_names_needed` gives the names of SPF records that the caller must still ask for. A failed answer gives `Judged::Failed`, never a value. "Outside checks" of the design gives the rules.
*   [tests/dns_tests.rs](tests/dns_tests.rs): the resolver against scripted DNS servers on 127.0.0.1 and ::1, for each rule and each limit. It runs only with the feature.
*   [tests/proof_tests.rs](tests/proof_tests.rs): the proof and `resolve_agreed` against scripted DNS servers on 127.0.0.1 and ::1, and the verdict. It runs only with the feature.
*   [tests/ct_tests.rs](tests/ct_tests.rs): both forms of a certificate answer, the names that stay, the limit of names and the next page. It runs with and without the feature.
*   [tests/rdap_tests.rs](tests/rdap_tests.rs): the registry of an address, and the network and the owner from an answer. It runs with and without the feature.
*   [tests/state_tests.rs](tests/state_tests.rs): the domain state from the sample records of [crates/evidence](../evidence/README.md) and from made lines, with and without the feature.
*   [tests/hosts_tests.rs](tests/hosts_tests.rs): the last line of each host, and each refused form of a line. It runs with and without the feature.
*   [tests/decision_tests.rs](tests/decision_tests.rs): the `ssh-keygen` signatures over a state, the exact text after each action, each refused form and each refused decision. It runs with and without the feature.
*   [tests/allowlist_tests.rs](tests/allowlist_tests.rs): the tests of the probe allowlist. It runs with and without the feature.
*   [tests/fixtures/decision/](tests/fixtures/decision/): a state, three signatures over it and the public keys `approver.pub` and `second.pub`. `ssh-keygen -Y sign -n seawall-domain` made `range.test.1.state.sig` with the first key and `second.sig` with the second. The first key also made `other-namespace.sig`, with `-n seawall-plan`. The repository holds no private key, so a change to the state needs new keys and new signatures.
*   [tests/classify_tests.rs](tests/classify_tests.rs): the classes, their order, and which range or suffix gives the provider. It runs with and without the feature.
*   [tests/generated_tests.rs](tests/generated_tests.rs): the readers of states, the probe allowlist, the messages of the lookup service and of the probe, the certificate and registry answers, and root hints on generated input. It also runs the mail rules, on edited records and on built ones. The readers of DNS messages are private, so their tests are in [src/dns/generated_tests.rs](src/dns/generated_tests.rs).
*   [tests/mail_tests.rs](tests/mail_tests.rs): the mail rules on answers made by hand. It compares their values with the closed list of [crates/checks](../checks/README.md). It runs with and without the feature.
*   [tests/fixtures/mail/](tests/fixtures/mail/): public DKIM keys in base64, one key in each file. `openssl` made them. Each RSA key has one file for each encoding, `spki` and `pkcs1`. The repository holds no private key.
*   [tests/net_tests.rs](tests/net_tests.rs): the edges of each reserved block, with and without the feature.
*   [tests/policy_use.rs](tests/policy_use.rs): fails when a program of the workspace names `Policy::loopback_for_tests`.

## The feature `test-ranges`

The Cargo feature `test-ranges` turns on every test hook. A normal build never has it. With the feature:

*   The policy allows the private IPv4 blocks and the documentation blocks.
*   `Policy::loopback_for_tests` exists, which also allows 127.0.0.1 and ::1.
*   `ResolverConfig` accepts root servers with a port, another socket for a server address, and shorter time limits.
*   `Domains::with_lapse` takes another lapse interval in place of one hour.

Only a `[features]` table of a manifest names the feature. The step `feature-leak` of `scripts/check.sh` fails when a dependency entry or another feature turns it on.

## Test

Run the tests of this crate from the repository root, without the feature and with it:

```sh
cargo test -p domain --locked
cargo test -p domain --locked --features test-ranges
```
