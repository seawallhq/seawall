# crates/data-tool

This crate builds `seawall-data`, a build-time tool of domain assessment. Its command `providers` downloads the address ranges that large hosting, cloud and CDN providers publish, and writes one checked list. The tool does not ship with Seawall. "Host classes and the provider list" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design.

The command `nuclei-templates` of the design is not built yet.

## Run

From the repository root:

```sh
cargo run --locked -p data-tool -- providers [--offline <folder>] [--out <folder>]
```

| Argument | Meaning |
| --- | --- |
| `--offline` | A folder with saved copies. The tool then uses no network |
| `--out` | The folder to write to. The default is `checks-library/providers/` of the workspace |

The folder of `--out` must hold `cname-suffixes.txt`, which a person keeps by hand. For another folder than the default, copy that file into it first.

The tool prints the date of the list, then each provider with its number of ranges. Compare the numbers with the last list, and read the diff before you commit it. A file that lost its last lines can still have a valid form.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The list is written |
| 1 | The run failed. One line `seawall-data: <reason>` goes to standard error |
| 2 | The arguments are wrong |

After a failure, the old list stays as it was, except when the tool cannot replace a file. Then some files can be new and others old, and the message says so. `date` shows the older day of the two lists. Correct the cause and run the tool again.

## Sources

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

## Checks

The tool reads every file before it writes one. A file that is missing, that did not download or that has another form stops the run. The message names the saved copy and the place in the file, and it never quotes the file.

*   Each range must be in network form, and each source must have at least one.
*   A range of a provider must not overlap a reserved block.
*   Of GitHub's file, every list counts except the two lists of keys. So a new list of ranges is not lost.
*   Of Azure's file, the ranges of every service tag count.
*   `named.root` must have 13 servers, each with one IPv4 and one IPv6 address.

The tool merges the ranges of one provider where they touch or overlap. The same saved copies always give the same bytes.

The tool resolves each name with Seawall's own resolver and downloads through [crates/https](../https/README.md). It ends before the first request when `SSL_CERT_FILE` or `SSL_CERT_DIR` is set.

## Files

*   [src/main.rs](src/main.rs): the arguments, the messages and the exit codes.
*   [src/lib.rs](src/lib.rs): the whole run without the command line, and the downloads.
*   [src/sources.rs](src/sources.rs): the addresses, and one reader for each form.
*   [src/store.rs](src/store.rs): the lock on the output folder, and the write.
*   [tests/providers_tests.rs](tests/providers_tests.rs): whole runs on the saved copies, each refused form, and the program with its exit codes.
*   `tests/fixtures/copies/`: short excerpts of the real files. In GitHub's file, a word stands for each key.
*   `tests/fixtures/expected/`: the list that these copies give.

## Test

Run the tests of this crate from the repository root. No test connects to the internet:

```sh
cargo test -p data-tool --locked
```
