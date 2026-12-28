# crates/https

This crate is the HTTPS client for public services. It connects only to an address that Seawall's own resolver found and that the address policy allows. "One HTTPS client setup" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design.

[crates/data-tool](../data-tool/README.md), the lookup service in [crates/lookup](../lookup/README.md), and the package shelf in [crates/copy-fetch](../copy-fetch/README.md) use it.

## Use

A caller first resolves the host, then sends the request:

*   `Checked::resolve` asks the resolver of [crates/domain](../domain/README.md) for the A and AAAA records of a host. It keeps at most 16 addresses that the policy allows, IPv4 first. In a normal build, this is the only way to make a `Checked`.
*   `Client::new` takes the trusted authorities, the largest body in bytes and the longest time of a request. `system_roots` gives the authorities of the system's certificate store.
*   `Client::get` takes an `https` address and the `Checked` of its host, and gives the body.
*   `Client::request` makes the same request with limits of its own. `Request::send` sends it. Another thread can end it by dropping the `Aborter` that `Request::aborter` gives. A request that runs then ends with an error. One that has not started sends nothing.
*   `Client::session` gives a `Session` for many requests to the one host of a `Checked`. It keeps the connection open between them. `Session::get` takes the limits of the request and a writer, writes the body to it and gives the number of bytes. After an error, the writer can hold a part of the body.

`Client::get`, `Request::send` and `Session::get` block. An async caller must run them on a blocking thread, such as with `tokio::task::spawn_blocking`. An `Aborter` does not interrupt a TCP connect. The connect ends by its own time limit, and then nothing is sent.

## Rules

*   If the lookup of a host fails, `Checked::resolve` gives `NoAddress`. A host without an allowed address gives the same error.
*   A URL whose host is not the name in `Checked` gives `NoAddress`, and the client sends nothing. An IP address as host gives the same error.
*   Only status 200 is a success. `Client::get` and `Client::request` follow no redirect: a redirect gives `Status` with its number.
*   A `Session` follows one redirect for each request, to the same host only. For another host, it gives `NoAddress` and sends nothing there. A second redirect gives `Status`.
*   The client takes no proxy from the environment.
*   If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, `system_roots` gives an error, because each one replaces the system's store.
*   If an answer has neither a content length nor chunks, the client refuses it with `Failed`. Without them, a cut body looks complete.
*   A body over the limit gives `TooLarge`, and a request over its time gives `Timeout`. Every other error is `Failed` with the reason.

## Why `ureq`

The client is built on `ureq`, as [crates/fetch](../fetch/README.md) is. `ureq` accepts a resolver of our own, and it can turn redirects and proxies off. It also adds no crate to the workspace.

`crates/fetch` has a client of its own. It follows redirects and uses the system's resolver, because the operator chooses its sources.

The resolver interface of `ureq` is outside its promise of stable versions. A change there stops the build, and `Cargo.lock` holds the version.

## The feature `test-ranges`

The feature turns on the test hooks of [crates/domain](../domain/README.md#the-feature-test-ranges). It also adds `Checked::for_tests`, which takes addresses without a lookup and without the policy.

## Files

*   [Cargo.toml](Cargo.toml): the crate and the feature `test-ranges`.
*   [src/lib.rs](src/lib.rs): the client, the checked addresses and the certificate store.
*   [tests/client_tests.rs](tests/client_tests.rs): the client against a local HTTPS server, which it shares with the tests of `crates/fetch` and `crates/lookup`. It runs only with the feature.

## Test

Run the tests from the repository root, without the feature and with it:

```sh
cargo test -p https --locked
cargo test -p https --locked --features test-ranges
```
