# crates

This folder holds the Rust workspace of Seawall: one crate for each part of the tool. The workspace is [Cargo.toml](../Cargo.toml) at the repository root.

| Crate | Kind | Holds | Design section |
| --- | --- | --- | --- |
| [advisories/](advisories/README.md) | Library | What each distribution says it fixed, and in which version: the converters of the feeds, the form of the data, the releases, the `[advisories]` table and the index. `checks` uses the releases, `fetch` uses the converters, `library-tool` uses the form, and `gateway` uses the table, the form and the index | "Seawall's form", "The index and the evaluators" and "Fetch and conversion" of [check_library_advisories.md](../docs/designs/check_library_advisories.md) |
| [checks/](checks/README.md) | Library | The check library: the area-file format, the state of a check on a target, the plan of a finding, the built-in and custom profiles, and draft checks from advisory records. For domain assessment, it holds the outside check files, and the form and the rules of the nuclei template set. No program uses the custom profiles or the outside check files yet | "Check files" and "4. `crates/checks/`", "Check format" of [check_library.md](../docs/designs/check_library.md), and "Outside checks" and "Nuclei in the probe (part two)" of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [cli/](cli/README.md) | Program `seawall` | The command line | "7. `crates/cli/`", also of [models_local_operation.md](../docs/designs/models_local_operation.md) for `model statement` |
| [data-tool/](data-tool/README.md) | Program `seawall-data` and library | The maintainer tool of the data files of domain assessment. It downloads the published address ranges of large providers, checks them and writes the provider list. It also fills in and checks the hashes of the nuclei template set | "Host classes and the provider list" and "Nuclei in the probe (part two)" of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [domain/](domain/README.md) | Library | The shared library of domain assessment: the address policy, the DNS resolver, the messages of the lookup socket, the DNS proof of a domain and its state, the signed decisions about a domain, the probe allowlist, the messages between the gateway and the probe, the class of an address, and the built-in provider list and root hints | "The lookup service", "Signed domain decisions", "Host classes and the provider list" and "4. `crates/domain/`" of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [evidence/](evidence/README.md) | Library | The record: write, read and verify | "Record" and "3. `crates/evidence/`" |
| [executor/](executor/README.md) | Program `seawall-executord` | The executor service and its socket | "Processes on the tool's machine" and "6. `crates/executor/`" |
| [fetch/](fetch/README.md) | Program `seawall-fetch` and library | Downloads the security feeds of Debian and Ubuntu, converts them and writes one checked generation of the data. No service runs it yet | "Fetch and conversion" of [check_library_advisories.md](../docs/designs/check_library_advisories.md) |
| [gateway/](gateway/README.md) | Program `seawall-gatewayd` and library | The gateway service, its socket, its import of the security data and its client of the lookup service, and the scope and SSH modules that the executor uses | "Processes on the tool's machine" and "5. `crates/gateway/`", and "Import" of [check_library_advisories.md](../docs/designs/check_library_advisories.md) |
| [generated-input/](generated-input/README.md) | Library for tests | Runs a reader of server text on generated input, within limits of time and memory. Only tests use it | "Testing" of [check_library.md](../docs/designs/check_library.md) |
| [helper/](helper/README.md) | Program `seawall-helper` and library | The helper that runs on a target, read and write sides, built as a static binary for each architecture | "The Rust helper" of [check_library.md](../docs/designs/check_library.md) |
| [https/](https/README.md) | Library | The HTTPS client for public services, which connects only to an address that Seawall's own resolver found. `data-tool` uses it | "Dependencies" ("One HTTPS client setup") of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [library-tool/](library-tool/README.md) | Program `seawall-library` | A build-time tool of the check library: writes the plant script of a range machine from `range/plants.toml`, and a fixed set of advisory data for the range | "Range formats" of [check_library.md](../docs/designs/check_library.md), and "Testing" of [check_library_advisories.md](../docs/designs/check_library_advisories.md) |
| [lookup/](lookup/README.md) | Program `seawall-lookupd` and library | The lookup service, which asks the DNS servers of the internet, and its socket | "The lookup service" and "5. `crates/lookup/`" of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [model/](model/README.md) | Library | What the gateway and the model service share: the settings file, the messages, the prompt with its filter, the reading of an answer, the statement of what Seawall can send and the list of open-weight models. `cli` uses the statement. The gateway does not use the crate yet | "The model service" and "4. `crates/model/`" of [models_local_operation.md](../docs/designs/models_local_operation.md) |
| [modeld/](modeld/README.md) | Programs `seawall-modeld` and `seawall-model-stub`, and library | The model service, which passes the calls of the gateway to the model on the same machine. It also holds a stand-in for the model in tests. The gateway does not call the service yet | "The model service" and "5. `crates/modeld/`" of [models_local_operation.md](../docs/designs/models_local_operation.md) |
| [protocol/](protocol/README.md) | Library | The lists, forms, exit codes and fact parsers that the helper and the tool share | "The Rust helper" of [check_library.md](../docs/designs/check_library.md) |
| [range-stubs/](range-stubs/README.md) | Program `seawall-stub-ct` and library | The stub servers of the domain range, which answer as crt.sh, Cert Spotter and an address registry do | "Test range for domain assessment" of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [range-test/](range-test/README.md) | Program `seawall-range-test` | The range test, run on the machines of a range run or on the containers of the domain range | "Testing" of [check_library.md](../docs/designs/check_library.md), and "Test range for domain assessment" of [domain_assessment.md](../docs/designs/domain_assessment.md) |
| [record-trace/](record-trace/README.md) | Program `seawall-record-trace` | A build-time converter from the record of a run to traces for `everystate conform`, which the integration job checks against the TLA+ specs of [specs/](../specs/README.md) | "Verification Plan" |
| [web/](web/README.md) | Library | The page of `seawall web`: the server that shows it to one person. It also reads and follows the record, checks every line, and folds the lines into the states of servers, runs and plans. The page does not show these states yet | "11. `crates/web/`" |
| [xtask/](xtask/README.md) | Program `xtask` | The build tool: builds and tests the static helper, writes `helper/SHA256SUMS`, compares a build with `helper/SHA256SUMS.release`, and builds the page of [web/](../web/README.md) | "The Rust helper" of [check_library.md](../docs/designs/check_library.md), and "Verification Plan" |

The design sections are in [docs/designs/seawall.md](../docs/designs/seawall.md), except where a row links another design. The commands and the socket protocol, for an agent that runs the tool, are in [docs/agents.md](../docs/agents.md).

## Test

Run every test of the workspace from the repository root:

```sh
cargo test --workspace --locked
```

`scripts/check.sh` runs this command, with `cargo fmt` and `cargo clippy` before it. [xtask](xtask/README.md#test-run) makes sure that no test runs twice.

Its step `test-faults` runs clippy on `gateway` with the feature `test-faults`, and the tests that only this build has. Its step `test-ranges` then builds `domain`, `https`, `lookup`, `gateway`, `cli` and `range-stubs` with the feature `test-ranges`. It runs clippy on them and the tests that only this build has.
