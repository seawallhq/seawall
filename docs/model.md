# What Seawall sends, and the model settings

This page is for the operator who installs Seawall. It explains the command `seawall model statement`, which prints what the programs of Seawall can send. It also explains the settings file that allows a model.

Seawall makes no model call by default. You can allow only a model on the same machine. The gateway does not call the model service yet, and no install step or unit runs the service (not built yet).

## Print the statement

```sh
seawall model statement
```

Any user can run the command. It reads the settings file, then asks systemd for the settings of the unit `seawall-modeld.service` and waits at most 10 seconds. It sends nothing to another machine, and it reads and writes no record.

| Option | Default | Meaning |
| --- | --- | --- |
| `--config` | `/etc/seawall/model.toml` | The settings file. Give the file that the model service reads. When the file is missing, models are off |
| `--json` | Off | One JSON object in place of the text. [docs/agents.md](agents.md), "seawall model statement", gives its fields |

The command exits with 0 when the settings file is missing or valid. The same holds when systemd does not answer. An invalid file gives `config_invalid`, exit 1 and no statement. The error names the key at fault and never repeats its value.

If you mistype the path, the command finds no file and prints the statement for mode `off`. The first line then says `not found at` and gives the path. Read this line before you rely on the claims.

This is the statement for a model on the same machine, with a unit that allows loopback addresses only:

```text
settings file: found at "/etc/seawall/model.toml"
mode: local
default route: local
local route: http://127.0.0.1:8080/v1
model: gpt-oss-120b
model file sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
model file check: none, because local.model_path is not set
runtime key: none
limits: timeout_seconds=600 max_output_tokens=4096
unit: seawall-modeld.service state=active user=seawall-model
unit denies: 0.0.0.0/0 ::/0
unit allows: 127.0.0.0/8 ::1/128
a prompt holds: the model name, the output limit, the built-in instructions, the form of the answer, the advisory text after the filter
Seawall itself never puts into a prompt: the scope file, the keys, the record, target names
limit of the filter: it refuses an advisory with a key or a scope value in a form that it knows. Another form passes.
connection: the gateway and the executor connect to the targets of the scope file over SSH
connection: the gateway opens TCP connections to ports of a target as health checks of a fix, and sends nothing on them
connection: the gateway and the executor look up the host name of a target with the resolver of this machine
connection: seawall-lookupd sends DNS queries to servers of the internet, and HTTPS requests to a certificate search service, to a second one with --certspotter, and to the address registries
connection: seawall-fetch looks up the servers of the security feeds with the resolver of this machine, and downloads the feeds over HTTPS
claim: Seawall's model service sends prompts only to a loopback address on this machine. Its configuration allows no other address, and its unit denies every other address.
claim: Seawall does not control what the runtime or endpoint, or any other program on this machine, sends.
config_sha256: a945bedf9f898f761c8a381d795bd184d7c363864b500ed8b087545612daeff9
fingerprint: unknown
```

## What each line says

| Line | Meaning |
| --- | --- |
| `settings file` | The path of the settings file, in quotation marks, and whether the command found a file there |
| `mode` | `off` or `local` |
| `default route` | The route of a call that names none, or `none` in mode `off` |
| `local route` | The address of the runtime, the program that serves the model |
| `model`, `model file sha256` | The model name and the digest of the model file, both from the settings file |
| `model file check` | The file that the model service compares with the digest. Without `local.model_path`, nothing checks the digest |
| `runtime key` | The file with the key that the model service sends to the runtime. The command never opens this file |
| `limits` | The longest time of one call, and the most output of one call |
| `unit` | The state and the user of the unit, or why there is no such information |
| `unit denies`, `unit allows` | The address ranges of `IPAddressDeny=` and `IPAddressAllow=` in the unit, or `none` |
| `a prompt holds`, `Seawall itself never puts into a prompt` | What Seawall puts into a prompt, and what it leaves out |
| `limit of the filter` | What the filter of the advisory text can miss |
| `connection` | A connection to another machine, or a name lookup, that a program of Seawall makes |
| `claim` | What Seawall claims, as the next section explains |
| `config_sha256` | The digest of the settings file, or `none` when there is no file |
| `fingerprint` | Always `unknown`, because the command reads no record |

In mode `off`, the lines from `local route` to `limits` are left out, also when the file still has a `[local]` table.

The `unit` line has another form in two cases:

*   `not read`: systemd gave no whole answer in 10 seconds, or the machine has no systemd. If the machine has systemd, run the command again with `sudo`.
*   A word such as `not-found` or `masked`: systemd has no usable unit of this name. The unit does not ship with Seawall yet, so `not-found` is the normal answer.

The filter reads the advisory text before it goes into a prompt. It refuses a text with a key or a value of the scope file in a form that it knows. "What goes into a prompt" in [docs/designs/models_local_operation.md](designs/models_local_operation.md) lists the forms that pass.

The `connection` lines leave out two things:

*   The maintainer tool `seawall-data` runs only from a checkout of the repository. [docs/threat-model.md](threat-model.md), "What leaves the tool's machine", describes its traffic.
*   Programs of the system that Seawall starts or asks, such as the resolver, follow their own settings.

## The claims

The first claim depends on the mode and on the unit:

| Mode | Unit | First claim |
| --- | --- | --- |
| `off` | Any | Seawall makes no model call. |
| `local` | Denies every address and allows only loopback addresses | Seawall's model service sends prompts only to a loopback address on this machine. Its configuration allows no other address, and its unit denies every other address. |
| `local` | Any other, or not read | Seawall's model service sends prompts only to a loopback address on this machine. Its configuration allows no other address. Its unit's address settings were not read or allow more. |

In the last case, the model service still refuses a settings file with an address of another machine. The limit that systemd adds is missing or not confirmed. To find the cause:

1.  Read the `unit` line. If it says `not read` and the machine has systemd, run the command again with `sudo`.
2.  If the unit is loaded, make sure that `unit denies` has both `0.0.0.0/0` and `::/0`.
3.  Make sure that `unit allows` has only ranges inside `127.0.0.0/8` and `::1/128`.
4.  If a list differs, run `systemctl cat seawall-modeld.service` to find the file that sets it.

Every statement ends its claims with the same sentence, because Seawall does not control what the runtime or another program on the machine sends.

### What the unit lines do not prove

The statement reports the settings of the unit. It does not test that the kernel applies them. The claim about the unit is wrong in two cases:

*   A slice above the unit has an address list of its own. systemd adds the two lists together, and an allowed address wins over a denied one. The statement reads only the lists of the unit.
*   The kernel or the container manager does not support eBPF for control groups. systemd still prints the lists, and they deny nothing.

The model service refuses an address of another machine in both cases, because that limit is in its own code.

### The file that the service reads

The statement describes the settings file that the command reads. The model service gets the path of its own file from the option `--config` in its unit, and the command does not compare the two paths. If the paths differ, the lines on the settings and the first claim can be wrong for the service. The same holds in mode `off`.

To compare the paths after the unit is installed:

1.  Run `systemctl cat seawall-modeld.service`, and find the path after `--config` in the last `ExecStart=` line.
2.  Run `seawall model statement --config <path>` with that path.

## The settings file

The file is `/etc/seawall/model.toml`. This file allows a model on the same machine:

```toml
mode = "local"

[local]
url = "http://127.0.0.1:8080/v1"
model = "gpt-oss-120b"
model_sha256 = "<64 lower-case hex digits>"
```

[crates/model/README.md](../crates/model/README.md), "Settings", lists every key with its values and its default. To turn models off, set `mode = "off"` or remove the file.

Every setting for a model on another machine makes the file invalid, because the hosted route is not built yet.
