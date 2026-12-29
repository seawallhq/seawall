# crates/model

This crate holds what the gateway and the model service share. It has the settings file, the messages between them, the prompt with its filter, the reading of an answer, the statement of what Seawall can send and the list of open-weight models. It implements these sections of [docs/designs/models_local_operation.md](../../docs/designs/models_local_operation.md): "Configuration", "Wire protocol between the gateway and the model service", "What goes into a prompt", "The egress statement", the answer form of "Model drafts" and the built part of "4. `crates/model/`".

The model service [crates/modeld](../modeld/README.md) uses the crate, and so does the command line [crates/cli](../cli/README.md) for `seawall model statement`. The gateway does not use it yet, and the hosted route is not built yet. The crate opens no network connection and starts no program. It reads one file, the settings file.

## Settings

The settings file is `/etc/seawall/model.toml`. A missing file means that models are off. The crate refuses a path that is not a regular file, such as a folder or a FIFO. This file allows a model on the same machine:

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

## Prompt and answer

A prompt asks a model for the packages, the distributions and the fixed versions of one security advisory. `chat::build` makes its bytes from a model name, an output limit, the stand-in names and a filtered advisory. The instructions and the form of the answer are built in. The same inputs always give the same bytes.

`filter::check` refuses the whole advisory for one of these reasons, in this order:

| Reason | The text holds |
| --- | --- |
| `private_key` | An age identity, the option `PrivateKey` of WireGuard or DNSSEC with a key, or the first line of a private key in the PEM, OpenSSH, SSH2, PuTTY or DNSSEC form |
| `scope_value` | A target name, a host, a host key, a domain or an address range of the scope file, as a whole word |
| `installation_id` | The installation identifier |
| `key_like` | A string that starts like a provider key (`sk-`, `sk-ant-`, `sk-or-` or `AKIA`) and is long enough to be one |

A refusal never repeats the text that the filter found. A target with a common name, such as `web`, refuses every advisory that holds this word. The filter does not know every form of a secret. "What goes into a prompt" of the design gives the exact rules and the known limits.

`chat::parse` reads the reply of the runtime. It gives the packages, the token counts and the model name that the runtime reports. An empty list of packages is a valid answer. It means that the advisory names no supported package.

In two cases, the packages are an `AnswerError`, and the counts and the model name stay:

| Error | The answer |
| --- | --- |
| `BadOutput` | Does not have the exact form |
| `TooManyPackages` | Has 45 entries or more. The runtime cuts a longer list at 45, so a full list can lack packages |

## Statement

`statement::Statement` says what the programs of Seawall can send. It takes the path of the settings file, the settings and the unit of the model service. It gives the lines of `seawall model statement` and the fields of its JSON. [docs/model.md](../../docs/model.md) explains each line.

`statement::Unit::parse` reads the output of `systemctl show`. The caller runs that program, with the properties of `statement::PROPERTIES`. When the output is not whole, `parse` gives nothing, and the statement makes the weaker claim about the unit.

The connections in the statement are a fixed text. A change to what a program of Seawall sends also changes `src/statement.rs`.

## Contract for callers

*   Only a missing file means off. A caller refuses a `ConfigError` with the reason `config_invalid`.
*   The service reads the user of a caller with `wire::peer_uid` before it reads a byte.
*   The functions of `wire` block and set no time limit. The caller holds a deadline for the whole message. A socket timeout alone is not enough, because it covers one read or one write and a message can take many.
*   When `wire::write_request` fails with `BrokenPipe` or `ConnectionReset`, the caller still reads the response. The service can refuse a call from its header and close the connection before the body arrives.
*   `wire::write_response` refuses an HTTP status outside 100 to 599. The service answers `bad_response` for a reply with such a status.
*   `wire::parse_request` accepts a `body_bytes` over the limit of a prompt. The service checks its settings first, and then `wire::read_body` refuses the body.
*   `chat::check_request_fields` reads the body and never changes it.
*   `chat::build` takes only an advisory that passed `filter::check`. The caller fills `ScopeValues` from the scope file, because this crate does not read that file. The filter cannot find a value that the caller leaves out.
*   `chat::build` sets no size limit. The caller refuses a body over `wire::MAX_PROMPT` with `input_too_large`.
*   The package names and the versions of an `Answer` are untrusted text. `checks::draft::render` checks them and refuses a bad one.
*   An empty list of packages gives no draft. `checks::draft::render` refuses it with `NoTriple`, and the caller records `no_supported_package`.
*   The caller records an `AnswerError` under its own word, `bad_output` or `too_many_packages`. The model service never sends these reasons.

## Files

*   [src/lib.rs](src/lib.rs): the contract of the crate, the routes and the closed list of reasons.
*   [src/config.rs](src/config.rs): the settings file, its rules and its digest, and the open of a regular file, which the model service also uses.
*   [src/wire.rs](src/wire.rs): the messages for `status` and `call`, their limits, the functions that read and write them, and the user of a caller.
*   [src/chat.rs](src/chat.rs): the request body, its check against the settings, and the reading of the reply.
*   [src/schema.rs](src/schema.rs): the form of an answer, as the JSON schema of a request and as the strict reading of an answer.
*   [src/filter.rs](src/filter.rs): the filter of an advisory. Its check for a private key is the one of [crates/copy-rules](../copy-rules/README.md).
*   [src/pseudonym.rs](src/pseudonym.rs): the stand-in names that replace target names in the target fields of a hosted prompt. No prompt has a target field yet.
*   [src/statement.rs](src/statement.rs): the statement of what Seawall can send, the reading of the unit and the choice of the claims.
*   [src/templates.rs](src/templates.rs): the built-in instructions with their digest, and the test advisory with its expected answer.
*   [templates/](templates/): the text of the instructions. A change of this text changes its digest in the tests of `src/templates.rs` and the body in `tests/fixtures/`.
*   [fixtures/](fixtures/): the test advisory and its expected answer, both made up.
*   [src/open_models.rs](src/open_models.rs): the built-in list of open-weight models, each with its license and its model card. The local route does not use it.
*   [tests/](tests/): one test file each for the settings, the messages, the request and its answer, the filter, the stand-in names and the statement. `tests/fixtures/statement/` holds the whole text for each claim, and `tests/fixtures/systemctl/` the printed form of systemd on each distribution.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p model --locked
```
