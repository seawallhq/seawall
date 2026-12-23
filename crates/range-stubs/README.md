# crates/range-stubs

This crate holds the stub servers of the domain range. Its one program, `seawall-stub-ct`, gives the answers of the certificate-transparency services crt.sh and Cert Spotter from saved files. So no test asks the real services. "Test range for domain assessment" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design, and [range/domain/README.md](../../range/domain/README.md) describes the range.

The other stubs of the design are not built yet. These are RDAP, the switch files that change an answer, and `seawall-stub-echo`.

## Run

```text
seawall-stub-ct --fixtures <folder> --cert <file> --key <file> [--crtsh <address>] [--certspotter <address>]
```

| Argument | Meaning |
| --- | --- |
| `--fixtures` | The folder with `crtsh/<domain>.json` and `certspotter/<domain>.json`. Required |
| `--cert` | The certificate chain, a PEM file. Required |
| `--key` | The private key, a PEM file. Required |
| `--crtsh` | The address and port of the crt.sh stub. The default is `[::]:8441` |
| `--certspotter` | The address and port of the Cert Spotter stub. The default is `[::]:8442` |

The program reads every fixture at its start. A fixture that is not a JSON array in the form of its service stops the start with exit 1. So does a certificate file that is not valid, or a port in use. A usage error exits 2.

## The answers

Both services speak HTTPS and take one GET request for each connection.

| Service | Request | Answer |
| --- | --- | --- |
| crt.sh | `/?q=%25.<domain>&output=json` | The fixture of the domain |
| Cert Spotter | `/v1/issuances?domain=<domain>`, with `after=<id>` for the entries after an id | The entries of the fixture, and a `Link` header for the next request |

The `Link` header names the path `/issuances` without `/v1`, as the real service does. The stub answers both paths.

A domain with no fixture gets `[]`. Another path gets 404, and another method 405. A request that the program cannot read gets 400, and a request head over 8 KiB gets 431.

A connection ends after 10 seconds. The program serves at most 32 connections at once, and more callers wait.

## Files

*   [Cargo.toml](Cargo.toml): the crate, its program and the feature `test-ranges`, which it passes on to [crates/domain](../domain/README.md#the-feature-test-ranges).
*   [src/lib.rs](src/lib.rs): the fixtures, the TLS setup and the two services.
*   [src/bin/seawall-stub-ct.rs](src/bin/seawall-stub-ct.rs): the arguments and the start.
*   [tests/stub_ct_tests.rs](tests/stub_ct_tests.rs): both services over TLS, the limits and the start errors.
*   [tests/range_files_tests.rs](tests/range_files_tests.rs): the root hints and the provider list of the range parse, and the list holds the addresses of `shop.range.test`. It runs only with the feature, because the parsers refuse the addresses of the range without it.

## Test

Run the tests from the repository root, without the feature and with it. They make a test certificate with `openssl`, and fail when it is not installed:

```sh
cargo test -p range-stubs --locked
cargo test -p range-stubs --locked --features test-ranges
```
