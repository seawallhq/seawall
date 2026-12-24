# crates/range-stubs

This crate holds the stub servers of the domain range. Its one program, `seawall-stub-ct`, gives the answers of the certificate-transparency services crt.sh and Cert Spotter, and of an address registry (RDAP), from saved files. So no test asks the real services. "Test range for domain assessment" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design, and [range/domain/README.md](../../range/domain/README.md) describes the range.

The other stub of the design, `seawall-stub-echo`, is not built yet.

## Run

```text
seawall-stub-ct --fixtures <folder> --cert <file> --key <file> [--crtsh <address>] [--certspotter <address>] [--rdap <address>] [--switches <folder>] [--many <domain>]
```

| Argument | Meaning |
| --- | --- |
| `--fixtures` | The folder with `crtsh/<domain>.json`, `certspotter/<domain>.json` and `rdap/<name>.json`. Required |
| `--cert` | The certificate chain, a PEM file. Required |
| `--key` | The private key, a PEM file. Required |
| `--crtsh` | The address and port of the crt.sh stub. The default is `[::]:8441` |
| `--certspotter` | The address and port of the Cert Spotter stub. The default is `[::]:8442` |
| `--rdap` | The address and port of the RDAP stub. The default is `[::]:8443` |
| `--switches` | The folder with the switch files ("The switches"). Without it, every answer is normal |
| `--many` | A domain that gets made-up certificate names ("Many names") |

The program reads every fixture at its start. A fixture that is not in the form of its service stops the start with exit 1. So does a certificate file that is not valid, a missing folder of `--switches`, or a port in use. A usage error exits 2.

## The answers

All three services speak HTTPS and take one GET request for each connection.

| Service | Request | Answer |
| --- | --- | --- |
| crt.sh | `/?q=%25.<domain>&output=json` | The fixture of the domain |
| Cert Spotter | `/v1/issuances?domain=<domain>`, with `after=<id>` for the entries after an id | The entries of the fixture, and a `Link` header for the next request |
| RDAP | `/ip/<address>` | The fixture of the narrowest network that holds the address, as `application/rdap+json` |

The `Link` header names the path `/issuances` without `/v1`, as the real service does. The stub answers both paths.

A domain with no fixture gets `[]`, and an address in no saved network gets 404. Another path gets 404, and another method 405. A request that the program cannot read gets 400, and a request head over 8 KiB gets 431.

A caller has 10 seconds for the handshake and its request, and the answer has 10 seconds more. The program serves at most 32 connections at once, and more callers wait.

## The switches

Each service has a switch file in the folder of `--switches`: `crtsh.mode`, `certspotter.mode` or `rdap.mode`. The program reads the file at each request, so a test can change an answer while the program runs. The file holds one word:

| Word | Answer |
| --- | --- |
| `ok` | The normal answer, as without a file |
| `fail` | 503 to every request |
| `slow` | The normal answer after 90 seconds. When the caller closes before that, the wait ends |
| `huge` | The normal answer, filled with spaces to 17 MiB, or to 2 MiB for RDAP. It stays valid JSON with the same content |
| `paged` | At most 125 entries in an answer. Only Cert Spotter has pages |

Any other content gives 500 and a line in the log. This includes an empty file, and `paged` for crt.sh or RDAP. So a typing error in a test never looks like `ok`.

## Many names

With `--many <domain>`, both certificate services get 1,000 made-up certificates for the domain. They hold the 10,000 names `h00001.<domain>` to `h10000.<domain>`, the same at each start. With `paged`, Cert Spotter gives them in 8 full pages and an empty one.

crt.sh gives one more certificate, with the name `h10001.<domain>`. So the two services together give one name more than the 10,000 that the design lets the lookup service keep.

A domain with a certificate fixture cannot get made-up names, and stops the start.

## Files

*   [Cargo.toml](Cargo.toml): the crate, its program and the feature `test-ranges`, which it passes on to [crates/domain](../domain/README.md#the-feature-test-ranges).
*   [src/lib.rs](src/lib.rs): the fixtures, the made-up names, the switches, the TLS setup and the services.
*   [src/bin/seawall-stub-ct.rs](src/bin/seawall-stub-ct.rs): the arguments and the start.
*   [tests/stub_ct_tests.rs](tests/stub_ct_tests.rs): each service and each switch over TLS, the limits and the start errors.
*   [tests/range_files_tests.rs](tests/range_files_tests.rs): the root hints and the provider list of the range parse, and the list holds the addresses that `shop` has in the zone file of `range.test`. It runs only with the feature, because the parsers refuse the addresses of the range without it.

## Test

Run the tests from the repository root, without the feature and with it. They make a test certificate with `openssl`, and fail when it is not installed:

```sh
cargo test -p range-stubs --locked
cargo test -p range-stubs --locked --features test-ranges
```
