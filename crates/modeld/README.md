# crates/modeld

This crate is `seawall-modeld`, the model service, the only part of Seawall that talks to a model. It takes requests from the gateway on a Unix socket and checks each one against the settings file. It passes the body unchanged to the model runtime on the same machine. The crate also has `seawall-model-stub`, a stand-in for the runtime, so that the tests need no model, no secret and no network.

The crate implements these sections of [docs/designs/models_local_operation.md](../../docs/designs/models_local_operation.md): "Arguments", "Wire protocol between the gateway and the model service" and "5. `crates/modeld/`". The gateway does not call the service yet, and no install step or unit runs it yet. The hosted route is not built yet.

## Run

```text
seawall-modeld --socket <path> --config <file> [--gateway-user <name>]
```

| Argument | Meaning |
| --- | --- |
| `--socket` | The Unix socket to listen on, mode 0666. Required |
| `--config` | The settings file, read at each request. [crates/model](../model/README.md#settings) has its keys. Required |
| `--gateway-user` | The only user that the service answers. Default `seawall-gw` |

The service exits 2 for a usage error. It exits 1 when it cannot start, and prints one line to standard error. These cases stop the start:

*   The gateway user does not exist.
*   Another process listens on the socket, or does not answer a connect within 5 seconds.
*   Another kind of file is at the path of the socket. The service leaves it there.
*   The service cannot create the socket.

The service replaces a socket that refuses connections, which a killed service leaves behind. Start one service only. When two start at the same moment over such a socket, neither finds it in use. One can then remove the socket of the other, and no caller reaches that other service.

A settings file with an error does not stop the start. The service prints the error, and each request is refused until the file is right.

## Requests

[crates/model/src/wire.rs](../model/src/wire.rs) has the messages. A connection carries one request, `status` or `call`, and one response.

*   A caller of another user gets `not_gateway`, and the connection closes before the service reads a byte.
*   The service serves at most 4 connections at once. It closes a further one with no answer.
*   A whole request must arrive within 60 seconds of the connect. The caller has 60 seconds to take the response. After either limit, the service closes the connection.

The service checks a `call` in the order of this table and refuses it with the first reason that holds:

| Reason | Cause |
| --- | --- |
| `line_too_long` | The header is over 4096 bytes |
| `malformed_request` | The header is not a JSON object with an operation |
| `unknown_operation` | The operation is not `status` or `call` |
| `malformed_request` | Another key of the header is wrong |
| `config_invalid` | The settings file or the key file is invalid. `detail` names the key of the settings |
| `model_off` | The settings turn models off, or there is no settings file |
| `route_off` | The call asks for the hosted route |
| `config_changed` | The settings file is not the one that the caller read |
| `body_too_large` | The body is over 64 KiB |
| `malformed_request` | The body is cut short |
| `request_fields_invalid` | The body asks for another model or another output limit than the settings |
| `busy` | Another call runs, the check of the model file runs, or the model file changed in the last 2 seconds |
| `model_digest_mismatch` | The model file has another digest than the settings, or the service cannot read it |

## The call to the runtime

The service sends `POST <url>/chat/completions` with the bytes of the body as they came. It sends a call once. It uses no proxy, also when the environment names one, and it follows no redirect.

The service returns every HTTP status from 100 to 599 with its body. The reply must show where its body ends, by a `Content-Length` or by chunks. Only a 1xx, 204 or 304 reply needs neither. It cuts the body of a 2xx status at 256 KiB and any other body at 4 KiB, and sets `truncated`. A call without an answer has one of these reasons:

| Reason | Cause |
| --- | --- |
| `unreachable` | No connection to the runtime within 5 seconds |
| `timeout` | No whole reply within `local.timeout_seconds` |
| `bad_response` | The reply is not valid HTTP, is cut short or does not show where its body ends, its status is outside 100 to 599, or its head is over 64 KiB |

A runtime or a proxy in front of it can end a body only by closing the connection. The service refuses each reply of this kind with `bad_response`, because a cut reply looks the same as a whole one. If every call gets this reason, make sure that the runtime or the proxy sends a `Content-Length` or chunks.

One call runs at a time. When the gateway closes its connection during a call, the call still runs to its end or its time limit. Another call gets `busy` until then.

## The model file

With `local.model_path` in the settings, the service compares the SHA-256 of the file with `local.model_sha256`. It does this at the start, and again at the first request after the file or one of these settings changes. The check has no time limit, and a large file takes minutes. During the check, a call gets `busy`, and `status` shows a null `model_file`.

The service finds a change by the file's identity, size and change time. Two writes in quick succession can leave the same change time. So the service checks a file only when its last change is at least 2 seconds old. Until then, a call gets `busy` too, and the next request looks again.

The service does not check the mode of the file. Give write access only to root or the owner of the file.

## The key and the log

With `local.api_key_file` in the settings, the service sends the key as `Authorization: Bearer <key>`. The file holds one line of visible ASCII characters and has at most 4096 bytes. The service reads it at each request.

The service writes start errors and socket errors to standard error. It never writes a key, a prompt or an answer there.

## The stand-in

```text
seawall-model-stub --answer <file> --bodies <dir> [--port <n>]
```

The stand-in listens on 127.0.0.1 only. Without `--port`, the system picks a free port. The first line of its output is `listening on 127.0.0.1:<port>`. `--bodies` names an empty folder. The stand-in stores each request there before it answers: `000001.head` has the request line and the headers, and `000001.body` has the body.

The path of a request is `/<mode>/v1/chat/completions`, so `http://127.0.0.1:<port>/<mode>/v1` in `local.url` picks the mode:

| Mode | Reply |
| --- | --- |
| `ok` | A chat completion with the text of the `--answer` file |
| `schema_break` | A chat completion whose text is JSON of another form |
| `bad_json` | A chat completion whose text is not JSON |
| `server_error` | HTTP 500 with a body over 4 KiB |
| `slow` | None. It holds the connection until the caller closes it |
| `huge` | A body of 300 KiB |
| `close` | None. It closes the connection |

Any other path or method gets HTTP 404, and the stand-in stores that request too.

## Files

*   [Cargo.toml](Cargo.toml): the crate and its two programs.
*   [src/main.rs](src/main.rs): the arguments, the lookup of the gateway user and the start.
*   [src/lib.rs](src/lib.rs): the socket, the check of the caller, the limits of a connection, and the answers to `status` and `call`.
*   [src/forward.rs](src/forward.rs): the key file, the call to the runtime and the reasons of its failures.
*   [src/digest.rs](src/digest.rs): the check of the model file.
*   [src/bin/seawall-model-stub.rs](src/bin/seawall-model-stub.rs): the stand-in.
*   [tests/modeld_tests.rs](tests/modeld_tests.rs): the service and the stand-in over their sockets.
*   [tests/common/mod.rs](tests/common/mod.rs): what the tests share, such as the programs and a client of the socket.

## Test

Run the tests of this crate from the repository root. They use loopback addresses and a temporary folder only:

```sh
cargo test -p modeld --locked
```
