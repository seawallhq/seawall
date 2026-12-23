# crates/data-tool

This crate builds `seawall-data`, the maintainer tool of the data files of domain assessment. Seawall does not need it to run, and the tool does not ship with Seawall. It has two commands:

*   `providers` downloads the address ranges that large hosting, cloud and CDN providers publish, and writes one checked list. "Host classes and the provider list" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design.
*   `nuclei-templates` fills in and checks the nuclei template set, [checks-library/nuclei/templates.toml](../../checks-library/nuclei/templates.toml). The section "Nuclei template set" of [checks-library/README.md](../../checks-library/README.md) says what the set holds and which rules it follows.

## providers

Run the command from the repository root:

```sh
cargo run --locked -p data-tool -- providers [--offline <folder>] [--out <folder>]
```

| Argument | Meaning |
| --- | --- |
| `--offline` | A folder with saved copies. The tool then uses no network |
| `--out` | The folder to write to. The default is `checks-library/providers/` of the workspace |

The folder of `--out` must hold `cname-suffixes.txt`, which a person keeps by hand. For another folder than the default, copy that file into it first.

The tool prints the date of the list, then each provider with its number of ranges. Compare the numbers with the last list, and read the diff before you commit it. A file that lost its last lines can still have a valid form.

### Exit codes of providers

| Code | Meaning |
| --- | --- |
| 0 | The list is written |
| 1 | The run failed. One line `seawall-data: <reason>` goes to standard error |
| 2 | The arguments are wrong |

After a failure, the old list stays as it was, except when the tool cannot replace a file. Then some files can be new and others old, and the message says so. `date` shows the older day of the two lists. Correct the cause and run the tool again.

### Sources

The tool downloads each file once, with no key. A download has at most 32 MiB and 5 minutes. For `--offline`, save each file under the name in the last column.

| Provider or file | Address | Saved copy |
| --- | --- | --- |
| `aws` | <https://ip-ranges.amazonaws.com/ip-ranges.json> | `aws.json` |
| `azure` | The file that [the download page](https://www.microsoft.com/en-us/download/details.aspx?id=56519) names | `azure.json` |
| `cloudflare` | <https://www.cloudflare.com/ips-v4> | `cloudflare-ipv4.txt` |
| `cloudflare` | <https://www.cloudflare.com/ips-v6> | `cloudflare-ipv6.txt` |
| `digitalocean` | <https://www.digitalocean.com/geo/google.csv> | `digitalocean.csv` |
| `fastly` | <https://api.fastly.com/public-ip-list> | `fastly.json` |
| `github` | <https://api.github.com/meta> | `github.json` |
| `google-cloud` | <https://www.gstatic.com/ipranges/cloud.json> | `google-cloud.json` |
| `oracle-cloud` | <https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json> | `oracle-cloud.json` |
| `root-hints.txt` | <https://www.internic.net/domain/named.root> | `named.root` |
| `rdap-ipv4.json` | <https://data.iana.org/rdap/ipv4.json> | `rdap-ipv4.json` |
| `rdap-ipv6.json` | <https://data.iana.org/rdap/ipv6.json> | `rdap-ipv6.json` |

The folder of saved copies also needs a file `date`: one line `YYYY-MM-DD` with the day on which you made the copies. The tool writes that day into the list, and it refuses a day after today. An online run writes the UTC day of the run.

The download page of Azure can refuse a request. If it does, download the files by hand and use `--offline`.

### Checks

The tool reads every file before it writes one. A file that is missing, that did not download or that has another form stops the run. The message names the saved copy and the place in the file, and it never quotes the file.

*   Each range must be in network form, and each source must have at least one.
*   A range of a provider must not overlap a reserved block.
*   Of GitHub's file, every list counts except the two lists of keys. So a new list of ranges is not lost.
*   Of Azure's file, the ranges of every service tag count.
*   `named.root` must have 13 servers, each with one IPv4 and one IPv6 address.

The tool merges the ranges of one provider where they touch or overlap. The same saved copies always give the same bytes.

The tool resolves each name with Seawall's own resolver and downloads through [crates/https](../https/README.md). It ends before the first request when `SSL_CERT_FILE` or `SSL_CERT_DIR` is set.

## nuclei-templates

Run the command from the repository root:

```sh
cargo run --locked -p data-tool -- nuclei-templates <release folder> [--set <file>]
```

`<release folder>` is the folder of the unpacked nuclei-templates release that `templates` in the set names. `--set` names another set file. The default is `checks-library/nuclei/templates.toml`.

Unpack each release into a new folder, and never edit its files. The command compares only `templates-checksum.txt` with the pinned release. So it cannot see an edited template whose `sha256` is empty.

Run it at these times:

*   After a review adds or changes an entry. Leave the `sha256` of a new entry empty.
*   When the set moves to a new templates release. First write the new release in `templates`, and the SHA-256 of its file `templates-checksum.txt` in `templates_sha256`. The command then names the first file that changed or is gone. Review a changed template again, empty its `sha256` and run the command again.

The command reads the set and refuses one that breaks a rule. It refuses a release folder whose `templates-checksum.txt` does not have the SHA-256 in `templates_sha256`. It then reads the file of each entry, in the order of the paths:

1.  It fills an empty `sha256` with the SHA-256 of the file. It compares any other value with that SHA-256.
2.  It searches the file for the callback server of nuclei, in upper or lower case. It looks for the word `interactsh` and for the public hosts `interact.sh`, `oast.fun`, `oast.live`, `oast.me`, `oast.online`, `oast.pro` and `oast.site`.
3.  It searches the file for `helpers/`, the folder of the release with the files that templates load. The set has no SHA-256 of those files.
4.  If the text of the set changed, it writes the set back, sorted by path. The file keeps no comment but the two lines at its start.

The command downloads nothing, starts no program and does not parse the templates. The reviewer records the protocol, the requests and the tags.

### Exit codes of nuclei-templates

| Exit code | Meaning |
| --- | --- |
| 0 | The set is right, or the command filled or sorted it. It prints nothing |
| 1 | Refused. The set is as it was, and one line on standard error says why |
| 2 | Wrong arguments. The usage is on standard error |

Each line of exit 1 starts with `seawall-data: `:

| Line | Reason |
| --- | --- |
| `missing: <path>` | The release has no regular file at this path. A link counts as missing |
| `sha256_changed: <path>` | The file does not have the SHA-256 of its entry |
| `interactsh: <path>` | The file names the callback server of nuclei |
| `helper_file: <path>` | The file names a path in `helpers/` |
| `<path>: <error>` | The file cannot be read |
| `<release folder>: not a folder` | The release folder is wrong |
| `<release folder>: not the release <release>: <reason>` | `templates-checksum.txt` is missing or does not have the SHA-256 of the set |
| `<release folder>: templates-checksum.txt: <error>` | `templates-checksum.txt` cannot be read |
| `<set file>: <error>` | The set cannot be read, or it breaks its form or a rule |
| `<set file>: after the fill: <error>` | The set with its new hashes breaks its form, such as its limit of 1 MiB |
| `<set file>: changed during the run` | Another program changed the set after the command read it. Run the command again |
| `<set file>: write: <error>` | The set cannot be written |

The command writes a temporary file `<set file>.<process id>.tmp` next to the set. It then renames that file over the set, so the set is never half written. If you stop the command during the write, the temporary file can stay. Delete it.

Run one command at a time, and never edit the set while it runs. The command checks for an edit immediately before the rename, but an edit after that check is lost.

## Files

*   [src/main.rs](src/main.rs): the arguments, the messages and the exit codes.
*   [src/lib.rs](src/lib.rs): the run of `providers` without the command line, and the downloads.
*   [src/sources.rs](src/sources.rs): the addresses, and one reader for each form.
*   [src/store.rs](src/store.rs): the lock on the output folder, and the write.
*   [src/nuclei_templates.rs](src/nuclei_templates.rs): the logic of `nuclei-templates`. The loader of the set is in [crates/checks](../checks/README.md).
*   [tests/providers_tests.rs](tests/providers_tests.rs): whole runs on the saved copies, each refused form, and the program with its exit codes.
*   `tests/fixtures/copies/`: short excerpts of the real files. In GitHub's file, a word stands for each key.
*   `tests/fixtures/expected/`: the list that these copies give.
*   [tests/nuclei_templates_tests.rs](tests/nuclei_templates_tests.rs): the program on sets and release folders that each test makes in a temporary folder.

## Test

Run the tests of this crate from the repository root. No test connects to the internet:

```sh
cargo test -p data-tool --locked
```
