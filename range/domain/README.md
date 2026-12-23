# The domain range

The domain range is a set of containers that tests domain assessment without the internet. It has its own DNS root, its own name servers and a copy of each outside service. The real lookup service and the real gateway run in it. "Test range for domain assessment" in [docs/designs/domain_assessment.md](../../docs/designs/domain_assessment.md) is its design.

The design has several stages. Only the stage `lookup` is built.

## Run

You need Docker with Compose v2, `openssl`, `python3` and `cargo`. The range runs on Linux and on macOS. It needs no virtual machine and no root.

Run the tests from the repository root, with a run folder outside the repository:

```sh
cargo run --release --locked -p range-test -- --suite domain --run <run folder>
```

The program starts the range, runs the cases and stops the range. The start first runs `cargo run --locked -p xtask -- helper-build`. It builds the helper and writes `helper/SHA256SUMS`, which the gateway in the container `tool` embeds. [crates/range-test/README.md](../../crates/range-test/README.md), "The domain suite", lists the cases. `scripts/check-integration.sh` runs the same command.

To look around in a running range, start and stop it yourself:

```sh
range/domain/up.sh <run folder> lookup
docker compose --env-file <run folder>/run/compose.env exec tool bash
range/domain/down.sh <run folder>
```

One host can run one domain range at a time, because the addresses are fixed. A second `up.sh` ends with `up.sh: FAIL start` and leaves the first range as it is.

## Containers

| Container | Address | What it does |
| --- | --- | --- |
| `builder` | None | Builds the programs of the range. It never starts |
| `root` | 10.89.0.2 | The DNS root of the range |
| `ns-a`, `ns-b` | 10.89.0.3, 10.89.0.4 | The name servers of the test zones. Only `ns-a` allows a zone transfer of `range.test` |
| `stub-ct` | 10.89.0.5 | Answers as crt.sh and Cert Spotter ([crates/range-stubs](../../crates/range-stubs/README.md)) |
| `tool` | 10.89.0.10 | The gateway, the lookup service and the command line. `range-operator` is its operator user |
| `sink` | 10.89.0.250 | The default route of `tool`. It logs each packet that it gets and sends none on |
| `capture-tool` | Shares the network of `tool` | Writes every packet of `tool` to `run/capture/tool.pcap` |

Each container also has the IPv6 address in 2001:db8:89::/64 with the same last number, such as 2001:db8:89::10 for `tool`.

The network has no way out of the host. A packet from `tool` to an outside address goes to `sink`, and the capture shows it.

## What is planted where

The root delegates six test zones. Two of them have a zone file:

| Zone | Content |
| --- | --- |
| `range.test` | SPF that allows every sender, DMARC `p=none` and a DKIM key of 1024 bits. It has no CAA record and no `_mta-sts` record. `old.range.test` points to a name that does not exist |
| `clean.test` | SPF ending in `-all`, DMARC `p=reject`, a DKIM key of 2048 bits, a CAA record and an `_mta-sts` record |

Both zones have a proof record with a new token for each run. `file.test`, `bare.test`, `multi.test` and `lookups.test` have no zone file yet, so the name servers refuse a query for them.

The hosts `www`, `mail`, `ssh` and `shop` have addresses in the zones, and no container has these addresses yet.

## The run folder

*   `run/` holds the keys, the certificates, the filled zones, the capture and `compose.env`, the settings for `docker compose`. `up.sh` makes it and `down.sh` removes it. When it exists, `up.sh` stops and changes nothing.
*   `run.lock` is an empty file that exists only while `up.sh` makes `run/`. It lets only one of two starts go on.
*   `logs/` holds one log for each container of the last run. `down.sh` writes them.

## When something fails

The last line of a failed `up.sh` is `up.sh: FAIL <step>`, and the exit code is 1. `up.sh` has then removed what it started.

| Step | What to look at |
| --- | --- |
| `setup` | The line above it. Docker, `cargo` or `openssl` is missing, an argument is wrong, the path of the repository has a colon, or `run/` or `run.lock` exists |
| `keys` | The output of `openssl` |
| `build` | The output of the helper build, in a line that starts with `xtask:`, or of the image build. The image build downloads from Docker Hub, crates.io and snapshot.debian.org |
| `start` | The output of Docker, such as an address range that another network uses |
| `wait` | The logs in `logs/`. A container ended, or did not answer within 120 seconds |
| `interrupted` | Nothing. A signal stopped the script |

When `down.sh` exits 1, `run/` stays. Run `down.sh` again when Docker works. It ends within 270 seconds, also when Docker hangs.

A start that was killed can leave `run.lock` behind. The next `up.sh` then stops and names the file. If no other start is running, remove the file and run `up.sh` again. `down.sh` does not remove it.

## Files

*   `compose.yaml`: the containers and the network.
*   `pins.env`: the two base images and the date of the Debian packages. Its header says how to move them.
*   `images/`: one Dockerfile for each kind of container.
*   `zones/`: the zone files. `up.sh` fills the markers, such as `@DKIM_RANGE@`, in a copy. `range.test-notoken.zone` is `range.test` without its proof record. Nothing reads it yet.
*   `fixtures/`: the answers of `stub-ct`, with made-up ids and hashes.
*   `config/`: the scope file and the root servers of `tool`. `config/providers/` is the test list of hosting providers. A test of [crates/range-stubs](../../crates/range-stubs/README.md) parses it, and no program reads it yet.
*   `up.sh` and `down.sh`: start and stop the range. Their header comments give every step and limit.
*   `tool-start.sh`: the start of the container `tool`.

## Test

This test runs both scripts with stand-ins for Docker and `cargo`, so it starts no container and builds no helper:

```sh
bash scripts/tests/test_range_domain.sh
```
