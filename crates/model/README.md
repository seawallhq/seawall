# crates/model

This crate holds what the gateway and the model service share: the settings file, their messages, the check of a request body and the list of open-weight models. It implements "Configuration", "Wire protocol between the gateway and the model service" and the built part of "4. `crates/model/`" of [docs/designs/models_local_operation.md](../../docs/designs/models_local_operation.md).

No program uses the crate yet. The model service, the prompt and the hosted route are not built yet. The crate opens no network connection, and it reads one file, the settings file.

## Settings

The settings file is `/etc/seawall/model.toml`. A missing file means that models are off. This file allows a model on the same machine:

```toml
mode = "local"

[local]
url = "http://127.0.0.1:8080/v1"
model = "gpt-oss-120b"
model_sha256 = "<64 lower-case hex digits>"
```

| Key | Value | Default |
| --- | --- | --- |
| `mode` | `"off"` or `"local"` | `"off"` |
| `default_route` | `"local"`, which needs a `[local]` table | `"local"` in mode `local` |
| `local.url` | `http://`, a loopback address written as a number, an optional port and a path that ends in `/v1` | Required |
| `local.model` | The name that the runtime serves, 1 to 256 bytes | Required |
| `local.model_sha256` | The SHA-256 of the model file | Required |
| `local.model_path` | The absolute path of the model file | None |
| `local.api_key_file` | The absolute path of the file with the runtime's key | None |
| `local.timeout_seconds` | 1 to 900 | 600 |
| `local.max_output_tokens` | 1 to 16384 | 4096 |

The crate refuses a model name or a path that has a control character.

The `[local]` table is required in mode `local` and optional in mode `off`. Its rules hold in both modes.

The crate refuses every setting that sends a prompt to another machine: the mode `"hosted-and-local"`, the default route `"hosted"` and a `[hosted]` table. It also refuses an unknown key. An error names the key and never repeats the value.

`config::load` also gives the SHA-256 of the file. A `call` message carries this digest, so the model service can refuse a call when the file changed.

## Contract for callers

*   Only a missing file means off. A caller refuses a `ConfigError` with the reason `config_invalid`.
*   The functions of `wire` block and set no time limit. The caller holds a deadline for the whole message. A socket timeout alone is not enough, because it covers one read or one write and a message can take many.
*   When `wire::write_request` fails with `BrokenPipe` or `ConnectionReset`, the caller still reads the response. The service can refuse a call from its header and close the connection before the body arrives.
*   `wire::write_response` refuses an HTTP status outside 100 to 599. The service answers `bad_response` for a reply with such a status.
*   `wire::parse_request` accepts a `body_bytes` over the limit of a prompt. The service checks its settings first, and then `wire::read_body` refuses the body.
*   `chat::check_request_fields` reads the body and never changes it.

## Files

*   [src/lib.rs](src/lib.rs): the contract of the crate, the routes and the closed list of reasons.
*   [src/config.rs](src/config.rs): the settings file, its rules and its digest.
*   [src/wire.rs](src/wire.rs): the messages for `status` and `call`, their limits, and the functions that read and write them.
*   [src/chat.rs](src/chat.rs): the check that a request body has the model name and the output limit of the settings.
*   [src/open_models.rs](src/open_models.rs): the built-in list of open-weight models, each with its license and its model card. The local route does not use it.
*   [tests/](tests/): one test file each for the settings, the messages and the body check.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p model --locked
```
