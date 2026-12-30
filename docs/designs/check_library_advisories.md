# Check library: packages and advisory data

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revision 3
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs the `packages` area of the check library: every installed package below a version that its distribution has published as a security fix is a finding. It is one of the four documents of the check library of Seawall. The shared decisions are in [check_library.md](check_library.md) ("the core document" below): the Rust helper and `crates/protocol`, signed plans, the record version, the check format and the range. The crate `crates/advisories` is built: the converters of the two feeds, Seawall's form, the releases, the loader of the `[advisories]` table and the index. `crates/checks` uses its releases to convert one OSV record into a draft check ([models_local_operation.md](models_local_operation.md), "Structured import (OSV)"). That conversion is separate from the converters of the feeds. The program `seawall-fetch` in `crates/fetch` is built too: it downloads the feeds, converts them and writes the generations. The command `seawall-library advisories-fixture` in `crates/library-tool` is built: it writes a fixed generation for the test range. The form, the releases, the settings and the index for the RPM packages of RHEL, Rocky Linux and AlmaLinux are built. No converter writes that form yet. The import of the gateway is built, with its kept copy and the operations `advisories_import` and `advisories_status`, and so are the commands `seawall advisories import` and `seawall advisories status`. The helper reads the two facts of "Facts". The weekly feed job of "Testing" is built. The three evaluators of "The index and the evaluators" are built in `crates/checks`. No shipped check uses them, and the gateway gives them no data yet. The daily service of `seawall-fetch` is built, with its timer and its user, and so is the range case `feed-service`. No case of the range test reads the fixed generation. The rest of this document is not built yet: the five checks with the data that the gateway gives them, and the other range cases.

The base design's check `package-below-fixed` ([seawall.md](seawall.md)) names one package, with its fixed versions written in the check file. The core document moves it into `checks-library/packages.toml` unchanged. This document keeps the check id and replaces its data with the full security data of each distribution, fetched daily on the tool's machine.

## Vocabulary

*   **Feed:** a distribution's published security data: the Debian Security Tracker's JSON, and Ubuntu's security notices and CVE records in OSV form.
*   **Advisory data:** Seawall's own bounded form of a feed: per release, each source package with its fixed versions, the channel of each fix, and its advisory and CVE ids. For RHEL, Rocky Linux and AlmaLinux, it names binary packages and module streams, and has no channel.
*   **Channel:** the archive that has a fix: `free` for the distribution's free archive, `ubuntu-pro` for a fix that only Ubuntu Pro gives, and `debian-elts` for a fix that only the paid extended support of Debian gives. A **subscription fix** has one of the last two.
*   **Generation:** the result of one run of `seawall-fetch`, in its own folder, made current by one atomic rename. It has a file for each release that has data: a new one, or the one carried over from the generation before.
*   **Data time:** the time of the data of one release in a generation: the earlier of its fetch time and the feed's own generation time, when the feed states one. A carried release keeps its data time.
*   **Source alias:** the rule that maps the source package name of a signed kernel, such as `linux-signed-amd64`, to the name the feed uses, such as `linux`.

## The Problem

Old known flaws are one of the ways that automated attacks succeed, as the base design, [seawall.md](seawall.md), says. A server with hundreds of packages has some below a fixed version on most days. A list kept by hand in a check file cannot follow that.

Three things make the data hard:

1.  **The data changes daily and goes stale silently.** A check that compares with old data reports "no known fixed version" for a package fixed yesterday. That is a false clean, the failure that Seawall was built to avoid.
2.  **Each distribution states its fixes in its own place.** Debian publishes the Security Tracker. Ubuntu publishes its security notices. A fix can reach Debian through a point release with no advisory, and a fix for Ubuntu 24.04 can be in Ubuntu Pro only.
3.  **The package names do not line up.** Advisories name source packages, and a server has binary packages. The running kernel comes from source packages such as `linux-signed-amd64` (Debian) or `linux-signed` (Ubuntu), while the data lists the fix under `linux`.

## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| AG1 Every package | Every installed binary package whose source version is below a fixed version of its release is a result of a finding, with the advisory ids. | `package_versions` read on the target, compared on the tool's machine with Debian version order. | Only fixes that the distribution's data lists. |
| AG2 Never a stale clean | Data that is missing or older than `max_age_days` gives `check_failed`, never `clean`. | The data time of the release in the current generation. | The feed can itself be late. |
| AG3 The kernel counts | The running kernel's package below its fix is a result of `package-below-fixed`, marked `running`. A fixed kernel installed but not running is a finding of `kernel-reboot-pending`. | `kernel_release`, the `linux-image-<release>` package and the source aliases. | The tool does not reboot. |
| AG4 Data cannot change a target | Poisoned data can hide or invent a finding, but cannot change a target. | Every check of the area is human-only. Each import is recorded with its checksum. | A hidden finding stays hidden until the data is corrected. |
| AG5 Offline-capable | A tool machine without internet access can use copied feed files. | `seawall-fetch --from-file`. | The operator copies the files. |

## Non-Goals

*   No upgrade, install or removal of a package by the tool.
*   No findings for vulnerabilities with no fixed version. They have no action for the operator.
*   No redistribution of the feeds by the project. The one exception is the test data of `crates/advisories`, which holds small excerpts.
*   No HTTP client in the gateway, the executor or the command line. Only the fetcher has one.

## Open Questions

### Decided on 2026-12-18

*   **Q3.** The distributions' own feeds are the source. Each is the authoritative statement of what that distribution fixed and in which version, including fixes shipped in a Debian point release without an advisory. OSV.dev is used only if a survey shows that it gives the same fixed versions as each distribution's own feed for every planted package and for a sample of 200 source packages per release. The reason is correctness: a derived copy that lags or leaves out entries gives false clean results. Importing and merging both is not adopted: one machine fetches both, so a merge does not protect against a poisoned source. The decision record is in [check_library.md](check_library.md), "Open Questions".

### Assumptions

*   **AA1.** The Debian Security Tracker's JSON at `https://security-tracker.debian.org/tracker/data/json` lists, per source package and CVE, the fixed version for each release. It lists Debian 12 and 13, and no longer Debian 11. The feed of 2026-12-22 has this form: one JSON object of 103 MB, from source package to CVE to `releases` to the state of each release.
*   **AA2.** Ubuntu publishes its security data in OSV form as one archive, `https://security-metadata.canonical.com/osv/osv-all.tar.xz`, with one JSON file per notice under `osv/usn/` and one per CVE under `osv/cve/`. Each record lists affected packages per release with a fixed version, and gives its CVE ids in `upstream` with the prefix `UBUNTU-`, such as `UBUNTU-CVE-2026-0001`. If the feed has another form, the Ubuntu converter follows it, and the archive reader follows that form. The feed of 2026-12-22 has this form. The archive has 73 MB and 81820 members, 15.1 GB when it is unpacked. Its largest record has 13.8 MB, and its xz decoder needs 64 MiB of memory.
*   **AA3.** On both distributions, the running kernel's binary package is `linux-image-<uname release>` or one of the two unsigned spellings, and its binary version equals the version of the `linux` (or `linux-hwe-*`) source that the feeds list, even when the signed source's own version differs.
*   **AA4.** Neither feed states its own generation time in its content. The two feeds of 2026-12-22 hold none, so the converters give no feed time. If a feed starts to state one, the data time uses it.
*   **AA5.** The converted file of each release is below 64 MiB. From the feeds of 2026-12-22, the largest one has about 5.6 MB. For the releases by RPM package, a script wrote one entry per package and fixed version from the public OSV archives of 2026-12-28, main streams only:

    | Release | Entries | Bytes | Most ids of an entry |
    | --- | --- | --- | --- |
    | AlmaLinux 9 | 30376 | 6175079 | 308 |
    | AlmaLinux 10 | 16729 | 3741597 | 156 |
    | RHEL 9 | 47762 | 12605629 | 596 |
    | RHEL 10 | 25611 | 5727002 | 156 |

    Rocky Linux was not measured.

## Critical User Journeys (CUJs)

### CUJ 1: A package below its fixed version

*   **Given**: Advisory data for both distributions with a data time less than 7 days old. A target with an `openssl` package below its fixed version.
*   **When**: The operator runs `seawall check`.
*   **Then**: `package-below-fixed` is a `finding`. Its result for `openssl` names the binary and source packages, the installed and fixed versions, and the advisory ids, such as a DSA or USN number and the CVE numbers. `seawall fix plan` lists it under `advice` and creates no plan.

### CUJ 2: Stale data

*   **Given**: The fetcher has failed for 8 days.
*   **When**: The re-test timer runs. Every package check has `retest = "always"`.
*   **Then**: `package-below-fixed` is `check_failed` with `advisory_data_stale` on every target, and `seawall status` shows it. It is never `clean`.

### CUJ 3: A kernel waiting for a reboot

*   **Given**: A target where a security update installed a fixed kernel and the old one still runs.
*   **When**: The operator runs `seawall check`.
*   **Then**: `kernel-reboot-pending` is a finding with the running and the newest installed kernel. `package-below-fixed` has a result for the running kernel's package, marked `running`.

### CUJ 4: A tool machine without internet access

*   **Given**: An installation whose tool machine has no route to the internet.
*   **When**: The operator downloads the two feed files elsewhere, copies them to the tool machine, and runs `seawall-fetch --from-file debian-13=<file> --from-file ubuntu-24.04=<file>` as `seawall-feed`, with the commands of [docs/install.md](../install.md#on-a-machine-without-internet-access).
*   **Then**: The fetcher converts them into a new generation with the files' modification times as fetch times. The gateway imports it at the next run and writes a `data_import` line with its checksum and data time.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Source | Debian Security Tracker JSON, Ubuntu security notices in OSV form. OSV.dev only under Q3's condition | Q3 |
| Fetch and conversion | `seawall-fetch`, a Rust binary, run daily by a timer as the unprivileged user `seawall-feed`. It converts the feeds into Seawall's bounded form | Owner (Rust). Review: no feed parsing in the gateway |
| Import | The gateway reads the current generation at its start, at the start of each run and on `advisories_import` | Review |
| Comparison | On the tool's machine, in `crates/checks`, with Debian version order from `crates/protocol` | Author |
| Freshness | The data time of the release in the current generation | Author |

### Facts

Three facts of the 51 of the core document, with their forms in `crates/protocol`:

| Fact | Argument | Prints | Status |
| --- | --- | --- | --- |
| `package_versions` | None | One line per package in a state other than `not-installed` and `config-files`: `<name> <architecture> <version> <source> <source version> <state>`, one space between fields, sorted by the name and then the architecture. The entries come from `/var/lib/dpkg/status` and from dpkg's journal, the numbered files of `/var/lib/dpkg/updates/`, which are newer and count as `dpkg-query` counts them. A dpkg that is killed in an upgrade leaves the state `half-installed` only there. The key of an item is `<name>:<architecture>`. `-` stands for a missing version, which only a half-installed package can have, and for a missing architecture. `<source>` and `<source version>` come from the `Source:` field, `name (version)` or `name`, and fall back to the package's own name and version. `<state>` is `installed` for `install ok installed` and `hold ok installed`, else the status's third word, such as `half-installed` or `unpacked`. The helper reads the files itself. Output limit 4 MiB | built |
| `package_origins` | None | One line per line of `package_versions`, in the same order: `<name> <architecture> <version> <origin>`. The origin is `distribution` when a package list of the release has exactly this name, architecture and version, and `other` for every other package ("The origin of a package" below). Output limit 4 MiB | built |
| `apt_sources` | None | One line per enabled source of `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list` and `/etc/apt/sources.list.d/*.sources`: `<type> <URI> <suite> <components, comma-separated>`. A deb822 entry gives one line per type, URI and suite. An entry with `Enabled: no` gives none. The `[options]` of a one-line entry are left out. The fact `apt_sources_unsigned` of [check_library.md](check_library.md) prints the sources whose options turn signatures off. A user and password in a URI print as `***@`. A path that is not empty prints as `/***`, and in full only for the public archives of Debian and Ubuntu (`PUBLIC_HOSTS` and `is_public` of `crates/protocol/src/parse/apt_sources.rs`) and for the schemes that have no host, such as `file`. A query or a fragment never prints. apt puts the suite and the components into the path. So on any other host, one with a `/` or another character that is not a letter, a digit, `.`, `-`, `_`, `+` or `~` prints as `***`, or as `***/` when it ends in `/`. `/` and `./` print. On a public archive, only one with a `?` or `#` is hidden. Everything after `//` prints as `***` when the host is not certain. Two sources of one host can print the same line. They are one item of a finding, and an exception for it covers both. File names that apt ignores are ignored. The lines are in the order in which apt reads them. `-` stands for no component, which only a suite that ends in `/` has, and `none` is the value with no enabled source. Output limit 64 KiB | built |

[helper/install.md](../../helper/install.md), "The package facts", gives the limits of these facts. The evaluators below read `package_versions` and `package_origins`. No shipped check uses an evaluator or reads the three facts yet. The core document's `kernel_release` and `kernel_version` give the running kernel. The evaluators compare every package whose files are on the disk with a version that dpkg knows. These are the states `installed`, `unpacked`, `half-configured`, `triggers-awaited` and `triggers-pending`. The files of a `half-installed` package can be of any version, so it is without an answer ("The checks" below). A package that has only its configuration files has no line and is not compared. Every line whose state is not `installed` is also a result of `package-state-incomplete`, whose advice tells the operator to finish the interrupted install or removal. The half-installed range entry `seawall-range-broken` is on `debian-planted` (core document, "Range formats"), so the clean machines stay clean.

**The origin of a package.** dpkg does not record where a package came from. `package_origins` compares the installed packages with the package lists that apt keeps in `/var/lib/apt/lists`. It runs no program and needs no right, because every account can read these files. The codename of the release, `<c>` below, is `VERSION_CODENAME` of `/etc/os-release`.

A file `<prefix>_InRelease` or `<prefix>_Release` describes the archive whose lists begin with this prefix. A file `<prefix>_..._Packages` belongs to the longest prefix that fits. Only the lists of these archives count:

| `Origin` | Field | Value |
| --- | --- | --- |
| `Debian` | `Codename` | `<c>`, `<c>-updates`, `<c>-security` |
| `Ubuntu` | `Suite` | `<c>`, `<c>-updates`, `<c>-security` |
| `UbuntuESM` | `Suite` | `<c>-infra-security`, `<c>-infra-updates` |
| `UbuntuESMApps` | `Suite` | `<c>-apps-security`, `<c>-apps-updates` |
| `UbuntuFIPSUpdates` | `Suite` | `<c>-updates` |
| `UbuntuRealtimeKernel` | `Suite` | `<c>` |

So a package from backports, from proposed updates, from a PPA or from any other archive is `other`. Three rules keep the answer safe:

*   **Changed packages.** The version in the line shows a package that changed between the reads of the two facts.
*   **Failed reads.** The fact fails when `/etc/os-release` has no codename, when no list of the release is there, when one is there only compressed, when a file is gone or cannot be read, and when the files together have more than 1 GiB. The comparison is then never `clean`. A list that is cut or damaged lacks packages, which are then `other`.
*   **Compressed lists.** Only the endings `.gz`, `.xz`, `.lz4`, `.bz2`, `.zst` and `.lzma` make a compressed list. A compressed list beside the plain one is ignored, and so is `_Packages.diff_Index`, the index of patches that apt keeps beside a whole list.

The helper reads the lists as a stream and keeps only the installed packages in memory. On 2026-12-30, it took 0.15 seconds on an arm64 machine for 206 MB of lists of Ubuntu 22.04.

### The `[advisories]` table

One loader, `AdvisoriesConfig::from_table` in `crates/advisories/src/config.rs`, reads the table for both the gateway (its `config.rs` hands the table over) and the fetcher. Unknown keys are refused, as in the rest of the file. Both programs read the same file, and a file without the table gives the defaults. The gateway checks the table at each `check`, `retest`, `fix_plan`, `advisories_import` and `advisories_status`, and refuses with `config_invalid`.

```toml
[advisories]
max_age_days = 7
feed_dir = "/var/lib/seawall-feed"
sources = [
  { release = "debian-12", format = "debian-tracker", url = "https://security-tracker.debian.org/tracker/data/json" },
  { release = "debian-13", format = "debian-tracker", url = "https://security-tracker.debian.org/tracker/data/json" },
  { release = "ubuntu-20.04", format = "ubuntu-osv", url = "https://security-metadata.canonical.com/osv/osv-all.tar.xz" },
  { release = "ubuntu-22.04", format = "ubuntu-osv", url = "https://security-metadata.canonical.com/osv/osv-all.tar.xz" },
  { release = "ubuntu-24.04", format = "ubuntu-osv", url = "https://security-metadata.canonical.com/osv/osv-all.tar.xz" },
  { release = "ubuntu-26.04", format = "ubuntu-osv", url = "https://security-metadata.canonical.com/osv/osv-all.tar.xz" },
]
```

| Key | Type and range | Default | Required |
| --- | --- | --- | --- |
| `max_age_days` | Integer, 1 to 60 | 7 | No |
| `feed_dir` | Absolute path, at most 200 bytes, no part `..`, no NUL | `/var/lib/seawall-feed` | No |
| `sources` | 1 to 13 entries, at most one per release. `release` is a built one from "Releases". `format` is `debian-tracker` for Debian, `ubuntu-osv` for Ubuntu, and `rpm-advisories` for RHEL, Rocky Linux and AlmaLinux. `url` starts with `https://`, has a host and at most 512 bytes, all visible ASCII, and has no user name or password. A port after the host is 1 to 5 digits with a value of 1 to 65535. A host in `[...]` is an IPv6 address without a zone, and no other host has a `[` or `]` | The six entries above | No |

A missing table gives every default. `/etc/seawall/config.toml` holds no secret and is installed `0644 root root`, so the fetcher can read it.

### Releases

| Release id | `os_release` | Suite | Debian tracker key | OSV ecosystem, free | OSV ecosystems, Ubuntu Pro | Default source | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `debian-11` | `debian 11` | `bullseye` | `bullseye` | none | none | No | built |
| `debian-12` | `debian 12` | `bookworm` | `bookworm` | none | none | Yes | built |
| `debian-13` | `debian 13` | `trixie` | `trixie` | none | none | Yes | built |
| `ubuntu-20.04` | `ubuntu 20.04` | `focal` | none | `Ubuntu:20.04:LTS` | `Ubuntu:Pro:20.04:LTS`, `Ubuntu:Pro:FIPS-updates:20.04:LTS` | Yes | built |
| `ubuntu-22.04` | `ubuntu 22.04` | `jammy` | none | `Ubuntu:22.04:LTS` | `Ubuntu:Pro:22.04:LTS`, `Ubuntu:Pro:FIPS-updates:22.04:LTS`, `Ubuntu:Pro:Realtime:22.04:LTS` | Yes | built |
| `ubuntu-24.04` | `ubuntu 24.04` | `noble` | none | `Ubuntu:24.04:LTS` | `Ubuntu:Pro:24.04:LTS`, `Ubuntu:Pro:FIPS-updates:24.04:LTS`, `Ubuntu:Pro:Realtime:24.04:LTS` | Yes | built |
| `ubuntu-26.04` | `ubuntu 26.04` | `resolute` | none | `Ubuntu:26.04:LTS` | `Ubuntu:Pro:26.04:LTS` | Yes | built |
| `rhel-9` | `rhel 9` | `9` | none | none | none | No | built |
| `rhel-10` | `rhel 10` | `10` | none | none | none | No | built |
| `rocky-9` | `rocky 9` | `9` | none | none | none | No | built |
| `rocky-10` | `rocky 10` | `10` | none | none | none | No | built |
| `almalinux-9` | `almalinux 9` | `9` | none | none | none | No | built |
| `almalinux-10` | `almalinux 10` | `10` | none | none | none | No | built |

`crates/advisories/src/releases.rs` holds these rows. It has no date of support: `crates/checks/src/tables.rs` holds those.

*   **The six releases by RPM package have no default source and no names in a feed.** No converter reads a feed for them yet. Their format `rpm-advisories` names no kind of feed, because the source for Rocky Linux is not decided. The `os_release` column has the release that `release_of` of `crates/protocol/src/release.rs` gives: a server states `rocky 9.9`, and its release is `rocky 9`.

*   **Debian 11 has no default source.** Debian's own tracker no longer lists it. The extended-support tracker of Freexian does, but it belongs to a third party, and its records do not say which fix is in the paid channel only. An operator can add a source for `debian-11`. Without one, the release has no data, which is `no_advisory_data` and never `clean`.
*   **The ecosystems of FIPS and Realtime count as Ubuntu Pro.** Without them, a server with such a kernel looks clean, because no other ecosystem has the later fixes of these kernels.
*   **Ubuntu 26.04 has no FIPS and no Realtime ecosystem.** On 2026-12-23, neither the feed nor the Ubuntu Pro archive had one. Its `linux-realtime` is in the free archive, and the fixes are in the free ecosystem. When the feed adds an ecosystem for this release, the release is refused until its row has it ("Seawall's form", "Malformed data").

### Seawall's form

A generation is a folder `<feed_dir>/generations/<name>/`, where the name matches `^[0-9]{8}T[0-9]{6}Z$` (its UTC creation time). It holds `meta.json` and one `<release id>.json` per release. A release file has one of two form versions. Version 1 is by source package, for Debian and Ubuntu. Version 2 is by binary RPM package, for RHEL, Rocky Linux and AlmaLinux ("The form by RPM package" below). `meta.json` always has version 1. `crates/advisories/src/form.rs` defines version 1 and `meta.json` with `serde` and `deny_unknown_fields`:

```rust
pub const FORM_VERSION: u32 = 1;
pub struct ReleaseFile { pub form_version: u32, pub release: String, pub entries: Vec<Entry> }
pub enum Channel { Free, UbuntuPro, DebianElts } // "free", "ubuntu-pro", "debian-elts"
pub struct Entry { pub source: String, pub version: String, pub channel: Channel, pub ids: Vec<String> }
pub struct Meta { pub form_version: u32, pub generation: String, pub releases: BTreeMap<String, ReleaseMeta> }
pub struct ReleaseMeta {
    pub url: String, pub fetch_time: String, pub feed_time: Option<String>, pub data_time: String,
    pub download_sha256: String, pub file_sha256: String, pub entries: u32,
}
```

*   **One entry per source package and fixed version.** `source` matches `^[a-z0-9][a-z0-9+.-]{0,99}$`. `version` passes `protocol::debver::valid_debian_version`. `ids` holds 1 to 10000 advisory ids, each `^[A-Z]{2,8}-[0-9A-Za-z.:-]{1,40}$` (CVE, DSA, DLA or USN numbers). Two fixes of one source at two versions are two entries, and a source, version and channel come together only once in a file.
*   **One fix, one entry.** Two spellings of a version that Debian order calls equal, such as `1.0-1` and `0:1.0-1`, or `1.0` and `1.0-0`, are one version. A file that has both for one source and channel is refused. The converters merge them into one entry with the ids of all. The entry keeps the shortest spelling, and of two with the same length the first in byte order.
*   **Channel.** `ubuntu-pro` is refused in the file of a Debian release, and `debian-elts` in the file of an Ubuntu release. For a `debian-11` source that an operator adds, an entry is `free` when the newest version of the source in the free archive (release, security and updates suites) is equal to or above the entry's version, and `debian-elts` otherwise, also when the free archive does not have the source. An archive index keeps only the newest version, so a test for the exact version marks a replaced free fix as paid. The Debian converter has no index of the free archive, so it cannot apply this rule. It answers `Missing` for `debian-11` and never shows a paid fix as a free one.
*   **Limits.** A release file of at most 64 MiB and 200000 entries. `meta.json` of at most 64 KiB. A `form_version` other than 1 and 2 is refused, and in `meta.json` one other than 1. It is read first, so a later form is named as such and not as an unknown key.
*   **`meta.json`.** Each key of `releases` is a built release of "Releases". `url` has the form of the `[advisories]` table. Times are `YYYY-MM-DDTHH:MM:SSZ`, and `data_time` is the earlier of `fetch_time` and `feed_time`. `feed_time` can be absent or `null`, and `data_time` is then `fetch_time`. Both checksums are 64 lower-case hexadecimal digits. `entries` is 0 to 200000: a release with 0 entries is missing data for that release only.
*   **Other JSON forms.** The parser also accepts an entry, and a release of `meta.json`, as a list of its values in the order of the fields, and a channel as an object with `null`, such as `{"free": null}`. The values pass the same checks.
*   **Refusals.** Each one is a `DataError` with a reason of the record and a message of at most 200 printable ASCII characters, because the message can quote the file:

| `DataError` | When | Reason |
| --- | --- | --- |
| `Missing` | No bytes, a release file with no entry, a `meta.json` with no release or without the release of the file, a FIPS version with no entry to compare it with, a `-fips` source with no entry, a source that the data does not cover, a signed Ubuntu kernel with no entry to compare it with, a listed kernel of Ubuntu 22.04, 24.04 or 26.04 with no entry, a source of kernel modules of Ubuntu 26.04 with no entry, an RPM package with entries of other streams only, an RPM package with no fix above the installed version in data that is not complete | `no_advisory_data` |
| `Stale` | Data older than `max_age_days`, or dated more than one hour in the future | `advisory_data_stale` |
| `TooLarge` | More bytes, entries or ids than a limit | `advisory_parse_failed` |
| `UnknownForm` | `form_version` is not 1 or 2, or not 1 in `meta.json` | `advisory_parse_failed` |
| `Invalid` | Any other break of the form | `advisory_parse_failed` |

#### The form by RPM package

`crates/advisories/src/rpm.rs` defines it, also with `deny_unknown_fields`:

```rust
pub struct RpmFile { pub form_version: u32, pub release: String, pub complete: bool, pub credits: Vec<String>, pub entries: Vec<RpmEntry> }
pub struct RpmEntry { pub package: String, pub version: String, pub module: Option<Module>, pub ids: Vec<String> }
pub struct Module { pub name: String, pub stream: String }
```

`AdvisoryFile::parse` of `form.rs` reads the form version once and then the file of that version.

*   **One form for each release.** A file of version 1 for an RPM release and a file of version 2 for a Debian or Ubuntu release are `Invalid`. So RPM versions are never compared in Debian order.
*   **Names.** `package`, `module.name` and `module.stream` match `^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$`.
*   **Version.** `version` is `<epoch>:<version>-<release>` and passes `RpmVersion::parse` of `crates/protocol/src/rpmver.rs`. A version without an epoch is refused and never read as epoch 0, because a lost epoch hides a missing fix. A converter whose feed leaves out epoch 0 writes `0:` itself.
*   **Module.** A version with `.module` in its release needs a `module`. Without this rule, an entry that lost its stream counts as a normal build, and a server with that module looks clean. An entry with another version can have a `module` too.
*   **One fix, one entry.** A package, module, stream and version come together only once. Versions are compared in RPM order, where `0:1.05-1` and `0:1.5-1` are equal.
*   **`complete`** is required and is `true` or `false`. Data with `false` can prove a finding and never a clean package. A converter with one doubtful package sets `false` for the whole release. It never leaves the package out of data that it marks complete. The form cannot detect a wrong `true`, so the measurement of each source decides the value.
*   **`credits`** has 1 to 8 lines, one for each source of the data. A line has 1 to 200 printable ASCII characters that are not only blanks. No answer shows the lines yet.
*   **Limits.** Those of version 1: 64 MiB, 200000 entries, and 1 to 10000 ids for each entry. `serde_json` refuses a depth of 128 or more.

#### What the converters keep

The converters filter each feed. They keep:

| Feed | Kept | Left out |
| --- | --- | --- |
| Debian tracker | Per source package and CVE, the release's entry with `status` `resolved` and a `fixed_version` | `fixed_version` `0` (never affected), urgency `unimportant`, `open` and `undetermined` entries, other releases |
| Ubuntu OSV | From `osv/usn/` and `osv/cve/`, each `affected` entry of a record that is not withdrawn, whose ecosystem is in the release's row, with an `ECOSYSTEM` range whose events hold a `fixed` version. `channel` is `free` for the free ecosystem and `ubuntu-pro` for the others. Ids: the `id` of the record and the ids of `upstream`, each without the prefix `UBUNTU-`. Entries of the same source, version and channel become one, with the ids of all | Entries without a fixed version. Withdrawn records. The live-patch notices of `osv/lsn/`, which add no version. Other ecosystems, among them `Ubuntu:Pro:FIPS:20.04:LTS` and `Ubuntu:Pro:FIPS-preview:22.04:LTS`, because FIPS-updates has an equal or higher fix for each of their sources, and `Ubuntu:Nvidia-BlueField:22.04:LTS` and `:24.04:LTS`, because the feed does not say in which channel their fixes are |

Both folders of the Ubuntu archive are needed, because each has fixes that the other lacks. The FIPS fixes of `openssl`, `openssh` and the other userland sources are only under `osv/cve/`. `linux-bluefield` on Ubuntu 22.04 and 24.04 is only in the BlueField ecosystems, so it has no entry, and `fixes_above` answers `Missing` for it on these two releases.

**Withdrawn records.** A record with a `withdrawn` time is left out before its ecosystems are read. The OSV schema defines the field as the time from which the entry counts as withdrawn ([OSV schema 1.9.2](https://github.com/ossf/osv-schema/blob/v1.9.2/docs/schema.md), "withdrawn field"), so the publisher no longer states the record. The feed gives no reason for a withdrawal. Some withdrawn records have versions that no archive has, such as `2024-08-16` for `tiff`, and no upgrade can clear a finding for such a version. Any valid time counts, also one in the future: the converters have no clock, so the same feed always gives the same file. On 2026-12-22, none of the 3998 withdrawn records had a time in the future.

**Malformed data.** What the table does not name is an error with a reason, never a gap:

*   A Debian state with another `status`, `resolved` without a `fixed_version`, a kept version without an `urgency`, or a `fixed_version` with `open` or `undetermined` refuses its release.
*   An Ubuntu entry of the release's row without ranges, with a range type other than `ECOSYSTEM`, or with an event that is not one `introduced` or one `fixed` string refuses its release. The value of `introduced` is not used. It is always `0` in the feed of 2026-12-22, and to ignore another value can add a finding and never hide one.
*   An ecosystem that names the version of a release, such as `24.04`, and that is neither in the release's row nor one of the four left-out ones refuses the release. It can hold fixes that no other ecosystem has.
*   A release that the Debian feed does not name is `Missing`. So is an Ubuntu release when the records that are not withdrawn do not name each ecosystem of its row.
*   A source, version or id outside the form refuses its release, with one exception. The Debian tracker has versions with an empty revision, such as `1:0.23.0+dfsg-` for `golang-golang-x-net` in Debian 13 on 2026-12-22. Debian order reads an empty revision as none, so the converter removes that last `-` when the version has no other `-`.

The rows that depend on the feeds' forms rely on AA1 and AA2, and a difference in a feed changes this table.

### The index and the evaluators

`crates/advisories/src/index.rs`:

```rust
pub struct AdvisoryIndex { /* release, data time, the sorted file */ }
impl AdvisoryIndex {
    pub fn build(file: impl Into<AdvisoryFile>, meta: &Meta) -> Result<AdvisoryIndex, DataError>;
    pub fn release(&self) -> &'static Release;
    pub fn form_version(&self) -> u32;
    pub fn data_time(&self) -> u64; // Unix seconds
    pub fn fresh(&self, now: u64, max_age_days: u32) -> Result<FreshIndex<'_>, DataError>;
}
pub struct FreshIndex<'a> { /* the index */ }
impl<'a> FreshIndex<'a> {
    pub fn fixes_above(&self, source: &str, installed: &str) -> Result<Fixes<'a>, DataError>;
    pub fn rpm_fixes_above(&self, package: &str, module: Option<&Module>, installed: &str)
        -> Result<Vec<&'a RpmEntry>, DataError>;
}
pub struct Fixes<'a> { pub free: Vec<&'a Entry>, pub subscription: Vec<&'a Entry> }
```

`build` checks the release file again, and the form version and the release's own part of `meta.json`. It refuses an entry count that differs from `meta.json`. It does not compare `file_sha256`: the import does.

`fresh` is the only way to `fixes_above` and `rpm_fixes_above`, so no caller can skip the age check. It refuses data older than `max_age_days`, and data dated more than one hour in the future, which otherwise stays fresh for years.

`fixes_above` maps `source` through `aliases.rs` and returns the entries whose version is above `installed` in Debian version order, the highest first. A subscription fix is in `subscription` only when no free entry has an equal or higher version. Two empty lists mean that the data lists no fix above the version. An installed version that is not a Debian version is an error.

**RPM packages.** `rpm_fixes_above` takes a binary package, its module stream or none, and the installed version. It answers in this order:

1.  Data by source package is `Invalid`. In the same way, `fixes_above` on data by RPM package is `Invalid`.
2.  A package, a module or a stream whose name breaks the name rule of "The form by RPM package" is `Invalid`, because an empty list for it reads as clean. An installed version that breaks the version or the module rule of that section is `Invalid` too. The caller writes `0:` for a package without an epoch.
3.  A package with entries, but none of the installed stream, is `Missing`, because the order between two streams means nothing. A normal build counts as a stream of its own. So a normal build of a package that has only module entries is `Missing`, with complete data too.
4.  The fixes of the stream above the installed version, the highest first, also when the data is not complete.
5.  With no such fix, data that is not complete is `Missing`.
6.  Otherwise the list is empty. So an empty list exists only for complete data.

**Signed kernels.** `aliases.rs` holds a rule and no list, so it covers later kernel lines too:

*   Debian: `linux-signed-<architecture>` gives `linux`, and `linux-signed-<line>-<architecture>` gives `linux-<line>`, for `amd64`, `arm64` and `i386`.
*   Ubuntu: `linux-signed` gives `linux`, and `linux-signed-<rest>` gives `linux-<rest>`.
*   RHEL, Rocky Linux and AlmaLinux: none, because their data names binary packages.

For such a source, the caller passes the version of the binary package. The signed source's own version can sort above the feed's: `5.10.262+1` of `linux-signed-amd64` is the kernel `5.10.262-1`.

**FIPS versions.** A version of an Ubuntu release that contains `fips`, in any letter case, comes from a FIPS archive. It is compared with FIPS versions only, because its order against a normal version of the same source means nothing:

*   For a source whose name, after the alias, ends in `-fips`, every entry counts. Such a source exists only in the FIPS archives, and some of its versions have no marker.
*   For any other source, an installed FIPS version is compared with the FIPS entries, and any other version with the other entries.
*   An installed FIPS version with no entry left to compare it with is `Missing`, never two empty lists. The FIPS archives ship sources that the feed does not list with a FIPS version, such as `gmp` on Ubuntu 22.04. The error is for one package, so a caller can report it and go on with the others.
*   A source whose name, after the alias, ends in `-fips` and that has no entry is `Missing` too, whatever the installed version, because its versions do not always have the marker. The feed of 2026-12-22 does not list these sources of the FIPS archives: `linux-meta-fips`, `linux-meta-aws-fips`, `linux-restricted-modules-fips`, `linux-restricted-signatures-fips`, `ubuntu-fips` and `openjdk-11-fips`.

**Sources that the data does not cover.** `linux-bluefield` on Ubuntu 22.04 and 24.04 is `Missing`, also through `linux-signed-bluefield`. A constant in `index.rs` lists these sources by release. The change that adds their ecosystems to "Releases" removes them from it.

**Kernels without a fix in the feed.** The archive has kernels for which the feed lists no fix. Two empty lists for such a kernel read as "no fix is missing", so two rules answer `Missing`. Both apply only while the data has no entry to compare the version with, so a fix that the feed adds later is used at once.

*   **By the signed name, on every Ubuntu release.** A source that `aliases.rs` maps is a kernel, so the rule needs no list and covers later kernel lines too. Of the signed kernel sources outside the `proposed` pocket, 6 of Ubuntu 24.04, such as `linux-signed-vmware-6.17`, and 5 of Ubuntu 22.04, such as `linux-signed-oracle-6.2`, had no fix in the feed of 2026-12-23.
*   **By the kernel's own name, on Ubuntu 22.04, 24.04 and 26.04.** Packages such as `linux-image-unsigned-*` and `linux-modules-*` come from a source without `signed` in its name, and no rule on names separates such a source from `linux-base`. The data cannot give the rule either, because it holds fixes and not the sources of the archive. So a second constant in `index.rs` lists the kernels that the archive had on 2026-12-23, the `proposed` pocket included, and for which the feed of that day had no fix:
    *   Ubuntu 22.04: `linux-allwinner-5.17`, `linux-azure-fde-5.19`, `linux-mtk`, `linux-nvidia-5.19`, `linux-oracle-5.19`, `linux-oracle-6.2`, `linux-starfive-5.17` and `linux-vmware-6.8`.
    *   Ubuntu 24.04: `linux-aws-6.11`, `linux-azure-fde-6.14`, `linux-azure-nvidia-6.17`, `linux-nvidia-6.14`, `linux-nvidia-bos-7.0`, `linux-qcom`, `linux-realtime-6.11`, `linux-renesas` and `linux-vmware-6.17`.
    *   Ubuntu 26.04: `linux-aws-7.3`, `linux-aws-nvidia`, `linux-azure-7.3`, `linux-gcp-nvidia`, `linux-hwe-7.3`, `linux-nvidia-7.3` and `linux-nvidia-tegra`.

    A row that is out of date does no harm, because it counts only without an entry. Any other kernel without a fix gets two empty lists under its own name. On Ubuntu 20.04, the feed of 2026-12-23 lists no fix for `linux-azure-cvm`, `linux-raspi2`, `linux-raspi2-5.4` and `linux-riscv-5.13`.

**Sources of kernel modules.** The sources `linux-main-modules*`, `linux-main-signed*`, `linux-restricted-modules*` and `linux-restricted-signatures*` build modules and no kernel, and they have no alias. The feed of 2026-12-30 lists none of them for any release. On every Ubuntu release, such a source is `Missing` while the data has no entry to compare its version with, so a fix that the feed adds later is used at once. The rule goes by the start of the name, so it covers later kernel lines too.

So `no_advisory_data` also covers one FIPS package with no entry to compare it with, one source that the data does not cover, one kernel or source of kernel modules with no entry to compare it with, and one RPM package without an answer. The evaluators also give it for a half-installed package, for a package that is not in the lists of the distribution, for a package from backports and for a signed program of Debian ("The checks" below). `advisory_data_stale` also covers data dated more than one hour in the future. `advisory_parse_failed` also covers one installed version that cannot be read. No shipped check writes these lines yet. The change that first writes them also updates their rows in `docs/evidence-schema.md`.

The crate edges: `crates/advisories` depends on `protocol`, `serde`, `serde_json`, `toml`, `tar` and `lzma-rust2`. The last two read the Ubuntu archive, which is a tar.xz. Both are pure Rust and build no C code. `lzma-rust2` gives a reader with a limit on its memory. Its feature `optimization`, the only one with unsafe code, stays off. `lzma-rs` was not chosen: it only pushes into a writer, and its last release is of January 2023. `crates/checks` depends on `crates/advisories` and uses its releases, its index and its kernel aliases. `crates/gateway` uses it directly, for the loader of the table, the form and the index. `crates/library-tool` uses it directly, for the form and the releases of the fixture generation. It does not use `crates/fetch`, because `range/up.sh` builds the tool on the range host, and that crate brings an HTTPS client into the build. `crates/fetch` uses it directly, for the converters, the form and the loader of the table. `crates/advisories` depends on none of them.

The evaluators are built. The core document's `Context` has the field `advisories: Option<AdvisoryView<'a>>`, where `AdvisoryView` has `index: &AdvisoryIndex` (the one of the target's release), `now: u64` (Unix seconds, from the gateway's clock) and `max_age_days: u32`. The gateway gives `None` until the packages checks are built. `crates/checks/src/evaluators.rs` holds the closed list of the names. The evaluators of `crates/checks/src/advisory_checks.rs`:

| Evaluator | `needed_reads` | Item key | Fields, in order |
| --- | --- | --- | --- |
| `advisories_below_fixed` | `package_versions`, `package_origins`, `kernel_release` | `<name>:<architecture>` of the binary package | Architecture, installed version, source, source version, highest free fixed version, ids joined by commas, the mark: `running`, `-` or `unknown` |
| `ubuntu_pro_only` | `package_versions`, `package_origins` | `<name>:<architecture>` of the binary package | The same, with the highest version of `Fixes.subscription` and without the mark |
| `kernel_reboot_pending` | `package_versions`, `kernel_release`, `kernel_version` | The running kernel release | Version of the running kernel, newest installed package of the same flavour, its version |

`advisories_below_fixed` and `ubuntu_pro_only` first check the data. No `AdvisoryView`, or an index of another release than the target's, is `check_failed` with `no_advisory_data`. Then they call `AdvisoryIndex::fresh`, whose `Stale` gives `check_failed` with `advisory_data_stale`. Nothing is compared in these cases. `kernel_reboot_pending` compares only installed kernels with the running one, so it uses no data and old data does not hide a waiting reboot. Staleness is computed at evaluation, with the gateway's clock (`now()` of `crates/gateway/src/clock.rs`, which [check_library_profiles.md](check_library_profiles.md) extends).

### Fetch and conversion

**The converters** are built. `crates/advisories/src/debian.rs` and `ubuntu.rs` have one function each:

```rust
pub fn convert(feed: impl Read, releases: &[&'static Release]) -> Result<Vec<Converted>, DataError>;
pub struct Converted { pub release: &'static Release, pub file: Result<ReleaseFile, DataError> }
```

*   **One pass per feed.** One call converts every asked release, because a pass over the Ubuntu archive takes about one minute. The answer has one `Converted` per asked release, in the same order. A release of the other distribution, and a release that is asked again, is `Invalid`.
*   **What an error refuses.** An error that belongs to no single release gives no file at all: a reader that fails, a cut stream, bad JSON, a record without a key that it needs, an unexpected member of the archive, a limit of the feed, or an archive with no record that is not withdrawn in `osv/usn/` or in `osv/cve/`. An error in the data of one release refuses that release, and the others convert. A release never comes back without a part of its data.
*   **Memory.** The Debian feed is read with `serde` visitors that hold one state of an asked release at a time and skip the states of the other releases. The Ubuntu archive is read with one record at a time. On 2026-12-22, the Debian feed took 0.5 seconds and 30 MB of memory, and the Ubuntu feed 56 seconds and 160 MB.
*   **Repeated keys.** A package, CVE or release that comes twice in the Debian feed is read each time, so no value replaces another.
*   **The archive.** A member is a folder without data, or a regular file under `osv/usn/`, `osv/cve/` or `osv/lsn/`. Any other member refuses the feed, also one that only extends the next member, such as a long name. After the end marker of the tar, two blocks of zeros, only zeros can follow. A tar without the marker is refused, because it can lack members.
*   **Order.** Entries are sorted by source, then version from the highest, then channel, so the same feed gives the same file.

The limits, each `TooLarge`:

| What | Limit | On 2026-12-22 |
| --- | --- | --- |
| Bytes of a feed as downloaded | 512 MiB | 103303680 (Debian), 73373800 (Ubuntu) |
| Bytes of the unpacked archive | 64 GiB | 15.1 GB |
| Members of the archive | 200000 | 81820 |
| Bytes of one Ubuntu record | 64 MiB | 13808117 |
| Memory of the xz decoder | 256 MiB | 67175032 bytes |
| Entries of a release | 200000 | 12740 |
| Ids of an entry | 10000 | 3859 (4315 on 2026-12-23, with Ubuntu 26.04) |
| Memory of the stored fixes of a release: sources, versions and ids, with 512 bytes more for each fix and 80 for each id | 128 MiB | 31273321 bytes |
| Sources, versions and ids that a feed adds to a release, repeats counted | 256 MiB | 16575328 |
| Finished file of a release as compact JSON | 64 MiB | 5558474 |

Unknown values of any depth are skipped without recursion.

**What bounds the time.** The converters set no time limit. A repeated fix adds no entry, id or memory, but it takes work for each id of its record, and a small archive can hold many repeats. So the limit of the added bytes counts repeats too. After its first error, a release takes no more work. The work between two reads is bounded, so a caller stops a conversion with an error from its reader.

**What bounds the memory.** The overhead for each stored fix and id is an estimate from above of what the maps and strings take, because a short id takes much more memory than its text. A malformed id refuses its release before it is stored. One Debian state or name (the name of a source package, a CVE id or a release key) has no limit of its own: a feed of about 510 MiB with one state or one package name of that size needed 1.6 GB of memory. An Ubuntu record of 64 MiB that holds only empty ids needed 1 GB.

**The fetcher** is built, as the crate `crates/fetch`. `seawall-fetch [--config <file>] [--from-file <release id>=<file>]...` reads the `[advisories]` table of `--config` (default `/etc/seawall/config.toml`). It reads at most 64 KiB and ignores the other keys, which belong to the gateway.

| Exit code | When |
| --- | --- |
| 0 | Every asked source gave its data, or the data did not change |
| 1 | At least one source failed, or the run stopped |
| 2 | The configuration cannot be read or is invalid, or `SSL_CERT_FILE` or `SSL_CERT_DIR` is set on a download |
| 64 | A usage error, also a `--from-file` for a release that has no entry in `sources` |

*   **Messages.** Each failure is one line on standard error, with at most 200 printable ASCII characters of reason. An error that stops the run is the last line, after the other failures of the run, also a failed removal after the stop. When the run has at least one failure line and the certificate store was read only in part, one more line comes before the failures. It names the first load error of the store. A new generation is one line on standard output, with the number of entries of each release.
*   **No converter for `rpm-advisories` yet.** Each release with this format is a failure line, and the run exits with 1. The fetcher sends no request for it and does not open its file of `--from-file`. The other releases convert, and current data of the release is carried.
*   **One request per feed.** Sources with the same format and URL are one feed: one request and one conversion for all its releases. Files of `--from-file` with the same path are grouped the same way.
*   **HTTPS only**, also for each of at most 10 redirects. Only status 200 is a feed. The fetcher takes no proxy from the environment, and it sends nothing but the requests for the files.
*   **Trust.** The authorities are those of the system's certificate store. `rustls-native-certs` reads `SSL_CERT_FILE` and `SSL_CERT_DIR` before that store, so the fetcher refuses a download when one of them is set. A store without a certificate that can be read stops the run. When only a part of the store can be read, the run goes on with the certificates that were loaded, and names the first load error when it has at least one failure line ("Messages").
*   **Limits.** A download has at most 512 MiB. A larger `Content-Length` is refused before the body is read. The whole request takes at most 30 minutes, with 30 seconds for the lookup of the host name, 30 seconds for the connection and 60 seconds for the head of the response. A conversion takes at most 30 minutes.
*   **Download, then convert.** The body goes to `<feed_dir>/download.new`, which loses its name as soon as it is created, so it goes with the process. The converter reads it from there, because a slow conversion must not hold the connection. A download that cannot be read back is an error of this machine and not of the feed, so it stops the run. `download_sha256` covers the bytes that the converter reads.
*   **A failure is per release.** A new generation holds the new files. For every other release of `sources`, it holds the file and the `meta.json` entry of the current generation, unchanged. So a carried release keeps its old data time and goes stale on its own. When no release has new data, nothing is written. All or nothing was not chosen: one broken feed then stops the data of every distribution, and `debian-11`, whose answer is always `Missing`, stops it for good.
*   **What is not carried.** A release that is no longer in `sources`. Also data that a reader refuses: a link of another form, a missing file, another checksum or number of entries, or another form version. The run then prints a failure line for each release that needed it. An I/O error can hide good data, so it stops the run before anything is written. A run that needs nothing of the old data does not read it.
*   **Unchanged data.** A download always gives a new generation, also with the same bytes, because the data time moves. Only a run with `--from-file` can find that nothing changed: the new releases equal the current ones, and every current file has its checksum. Then it writes nothing.
*   **`--from-file <release id>=<file>`** converts a copied feed and uses its modification time as the fetch time. Only the given files are read, and the run opens no connection. The other releases are carried, which is no failure. A path that is no regular file is refused, and so is a time before 1970 or more than one hour ahead of the clock. An older file replaces newer data, because the operator asked for it. The gateway accepts that data too, and names the step back ("Import").
*   **The switch.** The fetcher writes the new generation as `generations/.new`, reads its `meta.json` back and syncs the files. Then it renames the folder to its name, the time of the run or the next free second. It points the link `<feed_dir>/current` at `generations/<name>` by creating `current.new` and renaming it over `current`. A reader never sees a half-written generation. When a step fails after the generation has its name and before the link moves, the fetcher removes the folder of this run, so a switch that fails on every run does not fill the disk. The next run removes what a killed run left, right after it takes the lock and before a download.
*   **One run at a time.** A run holds a lock on `<feed_dir>/lock`. A second run stops at once with exit 1. `feed_dir` must exist.
*   **Old generations.** After the switch, the fetcher removes every generation except the three newest, the current one and the one that was current before. The last two can have older names after a clock that ran ahead. An old generation that cannot be removed is a failure line, and the new one stays current.

**Test seam.** `crates/fetch/src/lib.rs` has the whole run as one function:

```rust
pub struct FromFile { pub release: &'static Release, pub path: PathBuf }
pub struct Outcome { pub generation: Option<String>, pub releases: Vec<(String, u32)>, pub failures: Vec<String> }
/// Its text is the reason of the stop. `failures` are the other failures of the run, also a failed
/// removal after the stop.
pub struct FetchError { /* the reason */ pub failures: Vec<String> }
pub fn run(config: &AdvisoriesConfig, files: &[FromFile], roots: &[CertificateDer<'static>], now: SystemTime)
    -> Result<Outcome, FetchError>;
```

No `files` means a download. `main.rs` passes the certificates of the system's store. Only the tests pass others, with a test authority made by `rcgen` for a local HTTPS server, so the binary has no way to trust another authority. The argument is a list of certificates and not a `rustls::RootCertStore`, because `ureq` takes certificates and a store no longer holds them.

**Libraries.** `ureq` is the HTTPS client: it is blocking, so the fetcher needs no async runtime, and it has a limit for the body and for each phase of a request. Its feature `rustls` stays off, because it brings `aws-lc-rs`, which builds C code, and a built-in list of authorities. With `rustls-no-provider`, the fetcher passes the `ring` provider that the workspace already uses. `rustls-native-certs` reads the system's certificate store. `rcgen` is for the tests only.

**Units and user** are in `packaging/`. Each unit file explains its keys.

*   `sysusers.conf` has the user `seawall-feed` with the home `/var/lib/seawall-feed`, and `m seawall-gw seawall-feed`. That line gives the gateway the group whose members read the data, as for the lookup service.
*   `seawall-fetch.service` is a `Type=oneshot` unit that runs `/usr/local/bin/seawall-fetch --config /etc/seawall/config.toml` as `seawall-feed`. `StateDirectory=seawall-feed` with mode 0750 and `UMask=0027` make the one folder that it can write. `InaccessiblePaths=-/var/lib/seawall` hides the keys, the record and the kept copy. An empty `TemporaryFileSystem=/etc/seawall:ro` with only `config.toml` bound into it hides the scope file and the approvers.
*   `RestrictAddressFamilies=AF_INET AF_INET6` has no `AF_UNIX`, so the program reaches no socket of the machine, such as the one of the gateway. The resolver of the C library then asks DNS itself. `SystemCallArchitectures=native` closes the way round through a 32-bit call.
*   There is no `IPAddressDeny=`. The resolver of a machine often has a private, a loopback or a link-local address, and denying it stops every download. So a taken-over program can still reach the local network and the ports of this machine.
*   A run by hand has none of these limits. The offline way of [docs/install.md](../install.md#on-a-machine-without-internet-access) is such a run. The program then has only the rights of the user `seawall-feed`: the file modes close the keys and the record, but every user can read the scope file and connect to the gateway's socket. The gateway refuses each request, because the user has no role.
*   `TimeoutStartSec=12h` ends a run that hangs, because a timer starts no unit that still runs. The limits of a run add up to 7 hours at most. `MemoryMax=512M` bounds the memory.
*   `seawall-fetch.timer` has `OnCalendar=daily`, `RandomizedDelaySec=1h` and `Persistent=true`. Enabling it starts no first run, so [docs/install.md](../install.md) starts the service once by hand.
*   `seawall-gatewayd.service` has a line `StateDirectory=seawall/advisories` and `--advisories-dir /var/lib/seawall/advisories`. It names neither the units nor the folder of the download, so the gateway starts without them.

### Import

*   **When.** At the start of the gateway, after the recovery and before it binds its socket: from the kept copy, then from `feed_dir`. At the start of each run of `check` and `retest` with a target, in the thread of the run, so the answer does not wait for the parser. And on `advisories_import`. An invalid configuration at the start is one line on standard error: the gateway then uses the kept copy of every release and reads no feed.
*   **One run, one set of data.** An import makes a new set of data and replaces the set in use once, at its end. A run keeps the set that it took at its start, so an import during a run counts for later runs only. An import does not wait until no run is in progress: runs of `check` and `retest` can overlap without end, and the wait then has no end. One import goes at a time, and `advisories_status` waits for none.
*   **How.** Each import opens `feed_dir` with `O_DIRECTORY | O_NOFOLLOW`, because the folder can appear after the start and the configuration can name another one. It reads the link with `readlinkat(feed_fd, "current")` and accepts only a target of the form `generations/<name>` with the name pattern above. Then it opens `generations`, `<name>`, `meta.json` and each `<release id>.json` with `openat` and `O_NOFOLLOW`, each as one name from the descriptor of its folder. The files also get `O_NONBLOCK` and must be regular, so a FIFO does not block. Every path has a fixed number of checked names, so this gives what `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` gives, and the tests cover it on macOS too. The open folder of the generation stays the same for the whole import, also when `current` moves.
*   **Checks.** The gateway reads at most the limit and one byte: 64 KiB for `meta.json` and 64 MiB for a release file. The `generation` in `meta.json` must be the name of the folder. For each release of `sources`, it compares `file_sha256` with the file, parses the file, compares its `release` and builds the index.
*   **A refusal** changes nothing and writes one `refusal` line with `reason` `advisory_parse_failed` and a `cause`. The `target` is the release, or null when the whole generation is refused. A bad release does not stop the good ones beside it. The causes:
    *   `bad_current`: `feed_dir`, the link `current` or a folder on the way is not what it must be. A `feed_dir` that is a link has a `detail` of its own, because `seawall-fetch` follows such a link and writes good data behind it.
    *   `too_large`: a file has more bytes than its limit.
    *   `checksum`: a release file has another SHA-256 than `meta.json` gives.
    *   `form`: every other error of a file. It is missing, a link, not regular or unreadable, or it breaks a rule of "Seawall's form", such as the limit of entries. `detail` names the rule.
*   **No data** is not a refusal and writes no line: no `feed_dir`, no link `current`, or a release that the generation lacks or lists with 0 entries. The data in use stays, and the answer gives `no_advisory_data` for the release, so that a configured release without data is visible.
*   **Older data** is accepted, because an operator can load an older file with `--from-file`. It is a step back when its data time is earlier than the one of the data in use for the release, which at the start is the kept copy. The gateway then gives the data time of the replaced data as `older_than`, in the answer and in `outputs` of the `data_import` line, next to the `data_time` of the new data. Other bytes with the same data time are no step back. The same bytes with an earlier data time write no line, because the data did not change, and only the answer has `older_than`. A gateway that starts without a kept copy has nothing to compare with. The step back then shows only in the `data_time` of the last two `data_import` lines of the release.
*   **The kept copy.** After a good import, the gateway writes each release to `--advisories-dir` (default `/var/lib/seawall/advisories`): the data as `<release id>.<sha256>.json`, then `<release id>.meta.json`, a `meta.json` with that release only. Each goes through a temporary name, `fsync` and `rename`. The second `rename` is the switch, and the older data file goes after it. Each release has files of its own, so a bad release never touches the copy of a good one. The data file keeps its form version. At the start, the copy passes the same checks as the feed, and a damaged one is a refusal. A copy that cannot be written is a line on standard error. The import stays in use, and the next import writes the copy again. The packaged unit creates the folder. The range test gives its gateways a scratch `--advisories-dir`.
*   **Record.** One `data_import` line per release, with the fields of the core document's "Record" and `older_than` for a step back, and with the form version of the release file as `form_version`, only when the file's SHA-256 differs from the last `data_import` line of the release. The line comes before the kept copy and the use of the data, so no data is in use that the record does not name. When the line cannot be written, the data in use stays: a request answers `record_failed`, a run ends as `interrupted`, and a start exits with code 1. A kept copy that no line of the record names, such as with a new record folder, gets its line at the start. Every line of an import has action `import`. An import at the start of a run uses the run's `corr`, and an `advisories_import` request and the start of the gateway a new one.
*   **The end line of a run** has `advisories` in `outputs`: the release ids of the data that the run used, each with its SHA-256. The `data_import` lines alone do not tell that, because an import can come during a run. A run without a target imports nothing and has `{}`.
*   **Wire forms.** `{"op":"advisories_import"}`, operators and approvers, answers `{"ok":true,"releases":[{"release":<id>,"imported":<true or false>,"reason":<null, "unchanged", "advisory_parse_failed" or "no_advisory_data">,"sha256":<hex or null>,"data_time":<time or null>,"older_than":<time or null>,"entries":<n or null>}]}`, with one entry per release of `sources`. `sha256`, `data_time` and `entries` are those of the data in use after the import. `older_than` is null when the import made no step back. An answer after a written line also has `fingerprint`, as every answer of the gateway. No approver gate: data cannot change a target (AG4), and the approver role is for people. `{"op":"advisories_status"}`, operators and approvers, answers `{"ok":true,"releases":[{"release":<id>,"source":<"feed", "kept_copy" or null>,"data_time":<time or null>,"age_hours":<n or null>,"stale":<bool or null>,"entries":<n or null>,"sha256":<hex or null>}]}`. The fields but `release` are null when the release has no data. Both answer while the gateway is stopped.
*   **Command line.** `seawall advisories import` and `seawall advisories status`, each with `--json`. Each prints the state, the source, the data time and the age of the data of each release. `import` first prints the result of each release. It sends `advisories_import` and then `advisories_status`, because the answer to an import has no age and no source. When the second request fails, the result of the import still prints, with exit 1. Exit 0 when every configured release has data that is not stale, 1 otherwise, and the command line's usual code for a refused or failed request. The exit code tells the state of the data in use: refused data, or a folder without data, exits 0 while the data in use is not stale. The result of the import is in the output. [agents.md](../agents.md) gives the output, and what to do when data is missing, stale or refused.

### The checks

| Check | Class | Logic | Finding when |
| --- | --- | --- | --- |
| `package-below-fixed` | human-only | `evaluator = "advisories_below_fixed"` | An installed package's source version is below a fixed version of its source package, after the aliases, and the fix is not Ubuntu Pro only |
| `kernel-reboot-pending` | human-only | `evaluator = "kernel_reboot_pending"` | An installed `linux-image-*` package of the running kernel's flavour is newer than the running kernel |
| `ubuntu-pro-fix-available` | human-only | `evaluator = "ubuntu_pro_only"` | A package is below a fixed version that is in Ubuntu Pro only. These results are left out of `package-below-fixed`, so the operator sees what an upgrade from the free archive cannot fix |
| `security-source-missing` | human-only | Core format | `apt_sources` has no enabled security suite of the release |
| `package-state-incomplete` | human-only | Core format | `package_versions` has a line whose state is not `installed` |

`evaluator` is a closed list. This document defines three of its names, each a function in `crates/checks/src/advisory_checks.rs` that takes the `Context` of the core document, and the core document defines the fourth, `audit_privileged`. "The index and the evaluators" gives the facts that each reads. The loader refuses `advisories_below_fixed` and `ubuntu_pro_only` in a check that names a release with data by RPM package, because these two look up a source package of Debian or Ubuntu. Their area file entries:

```toml
[defaults]
area = "packages"
distributions = ["debian 13", "ubuntu 24.04"]
profiles = ["baseline", "strict"]
exposure = "initial-access"
class = "human-only"
retest = "always"

[[check]]
id = "package-below-fixed"
title = "Every installed package is at or above its security fix"
evaluator = "advisories_below_fixed"
advice = "Upgrade the packages listed, for example with apt-get upgrade, then check again."

[[check]]
id = "kernel-reboot-pending"
title = "The newest installed kernel is the running kernel"
evaluator = "kernel_reboot_pending"
advice = "Plan a reboot into the installed kernel."

[[check]]
id = "ubuntu-pro-fix-available"
title = "No package needs a fix that only Ubuntu Pro provides"
distributions = ["ubuntu 24.04"]
evaluator = "ubuntu_pro_only"
advice = "These fixes are in Ubuntu Pro only. Enable Ubuntu Pro, or accept the finding with an exception."

[[check]]
id = "security-source-missing"
title = "The release's security archive is an enabled package source"
exposure = "hardening"
read = [
  { fact = "apt_sources", finding_when_by_distribution = { "debian 13" = { no_line = { 3 = { equals = "trixie-security" } } }, "ubuntu 24.04" = { no_line = { 3 = { equals = "noble-security" } } } } },
]
advice = "Add the release's security archive to the package sources."

[[check]]
id = "package-state-incomplete"
title = "No package is left half-installed or half-removed"
exposure = "hardening"
retest = "findings"
read = [
  { fact = "package_versions", finding_when = { any_line = { 6 = { not_equals = "installed" } } } },
]
advice = "Finish the interrupted install or removal, for example with dpkg --configure -a, then check again."
```

**The fields.** Three rules complete the table of the evaluators:

*   **Ids.** They are those of every fix in the list that counts, `free` or `subscription`, above the installed version. Those of the highest version come first, and no id stands twice. At most 32 are kept, and `+<n>` gives the number of the others, because one kernel fix can have thousands of ids and many binary packages share it.
*   **The mark.** `running` is the package of the running kernel. `unknown` stands on every result when the read of `kernel_release` failed. Every other result has `-`, also an older kernel that is still installed.
*   **`ubuntu_pro_only`** reads `Fixes.subscription`. On Debian, that is the channel `debian-elts`. A package with a free fix and a higher subscription fix is a result of both evaluators, each with its own fixed version.

`Evaluation` has these fields for the evaluators:

*   `item_count`: the number of all results. `items` holds at most 500 of them, with the running kernel first.
*   `unanswered` and `unanswered_count`: the packages without an answer, each with its key and reason, at most 500, and the number of all of them. They stand beside a finding too.
*   `read_failed`: also true for a finding with a package without an answer, or with more results than `items` holds.

A `check` line has them as `item_count`, `unanswered` and `unanswered_count`, each only when it says something ("Record" of [check_library.md](check_library.md)).

**The running kernel.** The running kernel's package is the installed line whose name is exactly `linux-image-<kernel_release>`, `linux-image-unsigned-<kernel_release>` (Ubuntu) or `linux-image-<kernel_release>-unsigned` (Debian). Meta packages such as `linux-image-generic`, `linux-image-amd64` and `linux-image-cloud-amd64` never match, because their names hold no release. For the advisory comparison, a kernel package's binary version is compared with the fixed versions of the source that `aliases.rs` maps it to ("The index and the evaluators"), because the signed source's own version can differ from the kernel's [Assumption AA3]. `advisories_below_fixed` marks that package's result `running`.

`kernel_reboot_pending` compares the binary versions of the installed kernel packages of the running kernel's flavour, the package of the running kernel included, with `kernel_version`, the version of the kernel that runs:

*   **A kernel package** is a `linux-image-*` package whose name, without either spelling of `unsigned`, goes on with a release that starts with three numbers, such as `6.8.0`. Every other one is a meta package, also `linux-image-6.12-amd64`.
*   **The flavour** is the release without its first part between `-`, and without the second part when that starts with a digit. `6.8.0-155-generic` gives `generic`, and `6.12.121+deb13-cloud-amd64` gives `cloud-amd64`. Flavours are compared whole, so `cloud-amd64` is not `amd64`.
*   **An upgrade that keeps the package name.** The installed package is then newer than the running kernel, which is a finding.
*   **A rebuilt signed image.** Ubuntu can rebuild a signed image without a new kernel. The version of the package then ends in `+` and a number, such as `6.17.0-42.42+1` for the kernel `6.17.0-42.42`. On Ubuntu, this ending does not count in the comparison, because no reboot can clear the finding. The result names the full version. Any other ending counts, such as `+fips1`, and on Debian every ending counts.
*   **No version of the running kernel.** `kernel_version` is `unknown` for a kernel that somebody built. An installed kernel that is newer than the package of the running one is then still a finding. Without one, the check is `check_failed` with `cannot_tell`.
*   **A kernel that is not fully installed.** The files of an unpacked or half-configured kernel are on the disk, so it counts like an installed one, and so does one that waits for a trigger. A half-installed kernel package of the flavour gives `unexpected_value`, unless the others prove a finding.
*   **No package to compare.** When no package of the running kernel is installed, the check is `check_failed` with `cannot_tell`, also when a newer kernel is installed. A kernel package of the flavour whose version is no Debian version gives `unexpected_value`, unless the others prove a finding.

**States.** The rules in their order, after the distribution and the requirements of the core document:

1.  For the two evaluators that compare with the data: no data for the target's release is `check_failed` with `no_advisory_data`. A data time older than `max_age_days`, or more than one hour ahead, is `check_failed` with `advisory_data_stale`.
2.  A result that the reads prove is a `finding`, also from a partial read and beside a package without an answer. A partial list counts up to its last line feed.
3.  A failed or partial read is `check_failed` with the reason of the read, such as `read_failed` or `deadline`. It is `not_checked` with `helper_too_old` when that is the reason of every failed read. A value that its fact cannot print is `unexpected_value`, and no line of it is compared.
4.  A package without an answer is `check_failed` with the reason of the first such package in the order of the list. The check still compares every other package.
5.  Otherwise the check is `clean`.

**Half-installed packages.** dpkg does not know which files of such a package are on the disk, also when its line has a version. So the package is without an answer, with `no_advisory_data`, whatever the data lists for that version.

**Packages that the distribution does not have.** The data says nothing about a package from another archive. So a package with no fix above it is without an answer, with `no_advisory_data`, unless `package_origins` has its version with the origin `distribution`. A fix above it is a result, whatever the origin is. When the read of `package_origins` failed or was cut, the check has the reason of the read, and it names only the packages that a whole line shows as `other`.

Each package list has only its newest version of a package. The list of the release itself (`<c>`) counts too, and it keeps its version when the updates or the security updates have a newer one. An installed version that no list of the release has any more is `other`. Nothing on the server tells it from a foreign package. So after `apt-get update`, a server with such a version gets its answer only after the upgrade. This can also happen to a package on hold, and to one that a phased update of Ubuntu holds back.

**Backports.** The data holds the fixes of the stable line only, and a version from backports sorts above them. So a package with such a version and no fix above it is without an answer, with `no_advisory_data`. A fix above it is a result. The marker in the version depends on the distribution:

*   Debian: `~bpo`.
*   Ubuntu: `~bpo<release number>.`, such as `~bpo24.04.`. `~bpo` alone also stands in security updates that the data covers, such as `1.75.0+dfsg0ubuntu1~bpo0-0ubuntu0.22.04.1` of `rustc`.

**Signed programs of Debian.** Debian's tracker lists the fixes of a signed boot loader under the source that it was built from. It has `grub2`, `shim` and `fwupd`, and on 2026-12-29 no source with `-signed` in its name. The package comes from a source such as `grub-efi-amd64-signed`, `shim-signed` or `fwupd-amd64-signed`, whose version has another form: `1+2.06+13+deb12u2` is the signed `2.06-13+deb12u2`. So on Debian, a package of a source whose name ends in `-signed` is without an answer, with `no_advisory_data`, when the data lists no fix above it. A check that compares with the data is then never `clean` on a Debian server with such a package. The signed kernels have an alias and are compared. Ubuntu needs no such rule, because its feed lists fixes under `grub2-signed` and `shim-signed`.

The origin finds the backports without a marker. On 2026-12-29, these were 17 of the 288 packages of `focal-backports`. The marker still finds a backport whose version is also in a list of the release.

**Limits of `clean`.** `clean` means that no package is half-installed, that the lists of the distribution have the version of every package whose files are on the disk, and that the data lists no fix above any of them. Two kinds of packages count as those of the distribution although they come from elsewhere:

*   A package with exactly the name, the architecture and the version of one of the distribution.
*   A package from an archive that gives itself the `Origin` and the suite of the distribution.

The other way round, the packages of a third party that gives long-term support, such as the archive of Freexian for Debian (`Origin: Freexian`), are `other`. A server that has one of them is never `clean`. `ubuntu_pro_only` still finds a fix of the channel `debian-elts` for such a package.

### Threat model

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| A feed, or the connection to it | Hide or invent package findings | Change a target: every check here is human-only |
| `seawall-feed` | Write any generation, with any data time. Replace newer data with older data: an honest data time shows as `older_than`, a false one does not. In a run by hand, such as the offline way of CUJ 4, also read the scope file and connect to the gateway's socket, where the user has no role | Reach the keys, the record or a target. In `seawall-fetch.service`, read the scope file or reach the gateway's socket. Make the gateway read outside `feed_dir` or more than 64 MiB per release. Put data into use that the record does not name |
| The gateway | As in the core document | Nothing more through this area |

The checksum of each import is in the record, and the end line of a run names the data that the run used. So a reviewer can tell which data a finding came from. A line with `older_than` tells the reviewer that older data replaced newer data. It trusts the data times that `seawall-feed` wrote.

### Testing

Every item but the range is built, and of the range only the case `feed-service` is built.

*   `crates/advisories/tests/form_tests.rs`, `releases_tests.rs`, `aliases_tests.rs`, `index_tests.rs`, `config_tests.rs`: the form's refusals and limits, the rows of "Releases", the signed kernel sources of each release, `fixes_above` with several fixes, free and subscription entries and FIPS versions, the kernels and the sources of kernel modules with no entry, the age of the data, and every key of the table at its edges.
*   `crates/advisories/tests/rpm_tests.rs`: the refusals and limits of the form by RPM package, and one form for each release. `index_tests.rs` has the answers of `rpm_fixes_above`, among them that data that is not complete never gives an empty list.
*   `crates/advisories/tests/parse_tests.rs`: the converters on small excerpts of the real feeds in `crates/advisories/tests/fixtures/`, whose README gives their source and date. The excerpts have each case of the filter table. The tests make the malformed feeds themselves: states, records, ecosystems, cut and damaged archives, unexpected members, repeated keys, two spellings of a version and deep values. The limits have unit tests in `convert.rs`, `debian.rs` and `ubuntu.rs`, with small limits. No test uses the network.
*   `crates/advisories/tests/generated_tests.rs`: every reader and converter on generated input, as "Testing" of [check_library.md](check_library.md) describes. Each built fix has its entry, and a cut feed or a changed byte of the archive is an error.
*   `crates/fetch/tests/fetch_tests.rs`: the generation folder, the switch of `current`, the failures that keep the old data, damaged and unreadable old data, the lock, what a killed run leaves, a switch that fails, the removal of old generations, `--from-file`, a release that is new in the configuration, the refused servers, and each exit code, against a local HTTPS server with a test authority. The limits of size and time have unit tests in `src/`, with small limits. So do a download that cannot be read back and a certificate store that is readable only in part.
*   `crates/library-tool/tests/advisories_fixture_tests.rs`: the command `seawall-library advisories-fixture --machines range/machines.toml --out <folder> [--data-time <time>] [--empty]`. The tests read its folder through `current` with the checks of `crates/advisories`, and compare the fixes with the pins of each image. They also cover the data time, `--empty`, each refusal, an `--out` that exists and two runs at once. The rules of the command:
    *   **Pins.** Each `[image.*]` table gives the release of the machines that name the image, with two free entries: `planted_source` at `fixed_version` with `advisory_ids`, and `linux` at `kernel_fixed_version` with `kernel_advisory_ids`. The kernel has ids of its own, because the form refuses an entry without an id and `advisory_ids` belong to another package. An id that stands twice in one key is refused. `boot_kernel_old` is required, in the form that `range/up.sh` asks of `boot_kernel`, and not in the data.
    *   **Checks.** The parsers of `form.rs` accept the full data before the command makes the folder, also with `--empty`, which then lists each release with 0 entries.
    *   **Folder.** `--out` must not exist, so the command never changes data that it did not write. The link `current` comes last, and a failed write removes the folder.
    *   **Origin.** `url` is `https://fixture.invalid/range/machines.toml`, `download_sha256` is the checksum of the machines file, and `feed_time` is `null`. `--data-time` sets `fetch_time` and `data_time`. A time after the run is refused. This is stricter than the readers, which take data up to one hour ahead, because here one clock gives both times.
*   `crates/gateway/tests/gateway_tests.rs`: the import on request, at the start of the gateway and in runs of `check` and `retest`, each cause of a refusal with the data in use unchanged, a good release beside a bad one, a release without data, the kept copy (after a restart, damaged, not writable, with a new record), an import during a run, imports at once, `data_import` only on a changed checksum, older data in a running gateway and after a restart with a newer kept copy, a record that cannot be written, the table in each request that reads it, and the answers and roles of both operations. The unit tests in `crates/gateway/src/advisories.rs` cover the switch of `current` during an import, each point where the write of the kept copy can stop, and a start whose line cannot be written.
*   `.github/workflows/advisory-feeds.yml`: weekly and on `workflow_dispatch`. Two jobs, so that the build of the dependencies never has a write token. The job `feeds` has `permissions: contents: read`. Its steps: checkout, rustup at the version that `integration.yml` pins, `cargo build --locked --release -p fetch`, then `scripts/advisory-feeds.sh fetch`. The script runs `seawall-fetch` with a scratch configuration that has only `feed_dir`, under `$RUNNER_TEMP`, and prints each release's entry count from `meta.json` and the size of its file. One failed release fails the job, also when the others converted, and so does a release with no entry. A failed job uploads its error lines as an artifact. When `feeds` does not succeed on `main`, the job `issue`, with `permissions: contents: read, issues: write`, checks out the script again and runs `scripts/advisory-feeds.sh issue`. A run that a person cancelled opens no issue. The script opens one GitHub issue titled "Advisory feed changed" with `gh`, or adds a comment to the open one. The artifact is untrusted: the text takes only the printable part of the error lines, with a limit on their number and length, and a link to the run. Without error lines, one sentence says why. Not a gate. Actions pinned by commit sha (AGENTS.md rule 20). `scripts/tests/test_advisory_feeds.sh` tests the script with a stub `seawall-fetch` and a stub `gh`, and checks the workflow file.
*   `crates/cli/tests/cli_tests.rs`: both commands in text and `--json` against a fake gateway, for fresh, stale, missing and refused data, unchanged and older data, a refused request, no gateway, a malformed answer, and an import whose state request fails. The unit tests in `crates/cli/src/commands/advisories.rs` cover the form of the answers and a gateway that never answers.
*   `crates/checks/tests/advisory_checks_tests.rs`: the three evaluators with a finding and a clean list on Debian and Ubuntu, missing, old and future data and data of another release, failed and partial reads, packages without an answer, the states of dpkg, packages from another archive, backports, signed boot loaders, the running kernel, an upgrade that keeps its name, meta packages, both unsigned spellings, a signed source with another version, and the limits of 500 results and 32 ids. `format_tests.rs` has the refusals of the key `evaluator`.
*   `crates/protocol/tests/facts_package_origins.rs` and `facts_kernel_version.rs`: the archives of a release, the names of the lists, and the texts of the kernels of both distributions. `generated_tests.rs` edits lists, and an edit never makes a package one of the distribution when no list has it.
*   The range case `check-service`: on each `default` machine, `kernel_version` is the version of the installed package of the running kernel.
*   Range, in `seawall-range-test`:
    *   `feed-service`, which is built: on the `clean` machine of each distribution, the packaged download with every limit of its unit, the read by the gateway, a failed run, the timer, the offline commands of docs/install.md and one run on the real feeds. The result of that last run is printed and fails nothing, because a public server decides it.
    *   `packages`: `seawall-library advisories-fixture`, which is built, writes the fixture generation to `<run>/feed`. Each case starts the range gateway with a scratch configuration whose `[advisories]` table has `feed_dir = "<run>/feed"` and a fresh `--advisories-dir`. The planted packages are results with their advisory ids on both distributions, and `clean` on the `clean` machines. `--data-time` eight days back gives `advisory_data_stale`, and `--empty` gives `no_advisory_data`. The planted machine boots `boot_kernel_old` of its image table through the `boot_kernel` plant and gives `kernel-reboot-pending` and a `running` result. `security-source-missing` and `package-state-incomplete` have plants. `ubuntu-pro-fix-available` is `not_on_range` and has an index fixture in `advisory_checks_tests.rs`.
    *   `detect` and `default-expected` cover the five package checks, with the fixture generation.
    *   The ported cases `full-check`, `clean-target` and `helper-fails` of the check range test run with the fixture generation, and expect the new results of `package-below-fixed`. `helper-fails` keeps the `dpkg-unreadable` variant.
    *   `plant_tests.rs` evaluates an evaluator check on its plant's `values` with an index of the same fixture data from `range/machines.toml`. The code of the fixture is private to the program `seawall-library`, so the change that adds this test first moves the function to a crate that both can use.
    *   The drift job uses no advisory data, as every range case today, so its expectations do not change with the day's advisories. Once the range cases read the fixture generation, the drift job reads it too (not built yet).

## Alternatives Considered

### OSV.dev for both distributions

*   **Pros**: One form and one parser.
*   **Cons**: A derived copy. Its Debian data can leave out fixes that only the Security Tracker lists.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q3), unless OSV.dev gives the same fixed versions.

### Parse the feeds in the gateway

*   **Pros**: One program less.
*   **Cons**: The gateway parses up to 512 MiB of outside data in the process that holds the read key.
*   **Reason for Rejection**: Rejected by author: the fetcher parses as an unprivileged user, and the gateway reads only a bounded form.

### Freshness from the sidecar's fetch time only

*   **Pros**: Simple.
*   **Cons**: A feed that the fetcher downloads daily but whose publisher stopped updating looks fresh.
*   **Reason for Rejection**: Rejected by author: the data time takes the earlier of the fetch time and the feed's own time when the feed states one.

### Data built into each release, or signed by the project

*   **Pros**: No fetch step, or one trusted source.
*   **Cons**: Built in: data a release old. Signed: the project redistributes the feeds and owns a signing key.
*   **Reason for Rejection**: Rejected by author.

### Distribution tools on the target: `debsecan`, `pro fix`, OVAL with `oscap`

*   **Pros**: Maintained by or near the distributions.
*   **Cons**: One distribution each, a program on the target, and network access from the target.
*   **Reason for Rejection**: Rejected by author: the package list is a fact, and one comparison on the tool's machine serves both distributions.

## Non-Functional Requirements

*   **Privacy.** The fetcher sends only HTTPS requests for public files. No target data leaves the tool's machine.
*   **Size.** A feed of up to 512 MiB is converted as a stream, within the limits of "Fetch and conversion". The gateway reads at most 64 MiB per release [Assumption AA5].

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A feed changes form | `advisory_parse_failed` in the fetcher, then `advisory_data_stale` after 7 days | The weekly feed job and its issue | Days without package findings, shown as `check_failed` |
| Ubuntu adds an ecosystem for a covered release | No data for that release, shown as `check_failed` | The error names the ecosystem. The weekly feed job finds it | Days without package findings for that release, until "Releases" or the left-out list has the ecosystem |
| A withdrawn Ubuntu record was the only one that states a free fix | The host is told of the higher Ubuntu Pro fix and not of the free one | On 2026-12-22 this was so for five free updates of Ubuntu 20.04: `frr`, `libbpf`, `docker.io-app`, `haproxy` and `libvirt`. For each, a record that is not withdrawn states a higher Ubuntu Pro fix | The free update is not named. A normal upgrade still installs it |
| The alias rule does not fit a signed kernel source | A false clean for that kernel | A rule in place of a list. On 2026-12-22 it gave an existing source for every signed kernel source of the free and the subscription archives of Debian 11 to 13 and Ubuntu 20.04 to 24.04, and on 2026-12-23 for each one in the free archive of Ubuntu 26.04. A signed Ubuntu kernel with no entry is `Missing`, so a name that does not fit gives no answer. The range plant | A later source with another form of name |
| A FIPS package has no FIPS entry in the feed | No answer for that package | The error `Missing` for that package, never an empty answer | The operator checks the package by hand |
| `linux-bluefield` on Ubuntu 22.04 and 24.04 has no entry | No answer for that kernel | The error `Missing` for that kernel, never an empty answer | The operator checks the kernel by hand, until its ecosystems are in "Releases" |
| The feed lists no fix for a kernel of the archive | No answer for that kernel | The error `Missing` for a signed kernel on every Ubuntu release, and for the listed kernels of Ubuntu 22.04, 24.04 and 26.04 under their own name | The operator checks the kernel by hand. A kernel that is not in the list gets an empty answer under its own name |
| The feed does not list the sources of kernel modules | No answer for these modules on Ubuntu | The error `Missing` for these sources on every Ubuntu release | The operator checks the modules by hand |
| A package comes from an archive that the data does not cover | No answer for that package | `package_origins` compares the installed versions with the lists of the distribution | A package with the name, the architecture and the version of the distribution, or an archive that names itself as the distribution ("Limits of `clean`") |
| The installed packages are older than the package lists | No answer for these packages | The upgrade that installs them | A package on hold or behind a phased update stays without an answer when no list has its version any more |
| An RPM package has entries of other streams only | No answer for that package | The error `Missing` for that package, never an empty answer. On 2026-12-28, 67 package names of AlmaLinux 9 and 103 of RHEL 9 had module entries only | The operator checks a normal build of such a package by hand |
| One module build of an RPM release lost its stream | The whole release is refused, and its old data goes stale | The refusal names the package | Days without package findings for that release |
| A Pro-only fix confuses the operator | Wasted effort on an upgrade that cannot work | `ubuntu-pro-fix-available` | None |

## Additional Resources

*   [check_library.md](check_library.md) and [check_library_profiles.md](check_library_profiles.md).

## Future Improvements

*   Findings for vulnerabilities without a fixed version, with their own exposure tag.

## Detailed Implementation Plan

### Target Files

Paths are relative to the repository root. Built:

*   `crates/advisories/`: the converters of the feeds (`debian.rs`, `ubuntu.rs`, and `convert.rs` for what both share), Seawall's form (`form.rs`, and `rpm.rs` for the form by RPM package), the releases (`releases.rs`), the configuration (`config.rs`), the index (`index.rs`) and the kernel aliases (`aliases.rs`).
*   `crates/fetch/`: `seawall-fetch`, with the run (`lib.rs`), the HTTPS client (`download.rs`), the generations (`store.rs`) and the command line (`main.rs`).
*   `crates/protocol/src/facts/packages.rs`, `crates/protocol/src/facts/apt_sources.rs`, `crates/protocol/src/parse/dpkg_status.rs`, `crates/protocol/src/parse/apt_lists.rs` and `crates/protocol/src/parse/apt_sources.rs`: the forms and the parsers of the facts `package_versions`, `package_origins`, `apt_sources` and `apt_sources_unsigned`. `crates/helper/src/inspect/packages.rs` and `crates/helper/src/inspect/apt_sources.rs` read their files.
*   `crates/library-tool/src/fixture.rs`: `seawall-library advisories-fixture`, with the pins of each image in `range/machines.toml`.
*   `crates/gateway/src/advisories.rs`: the import, the kept copy and the answers to both operations. `config.rs` hands the table over, and `main.rs` runs the imports and writes their lines.
*   `crates/cli/src/commands/advisories.rs`: `advisories import` and `advisories status`.
*   `.github/workflows/advisory-feeds.yml` and `scripts/advisory-feeds.sh`: the advisory feed job.
*   `crates/checks/src/advisory_checks.rs`: the three evaluators. `crates/checks/src/evaluators.rs`: the closed list of their names, their reads and the keys of their results.
*   `packaging/seawall-fetch.service`, `packaging/seawall-fetch.timer`, the user `seawall-feed` in `packaging/sysusers.conf` and the `[advisories]` table in `packaging/config.toml`.
*   `crates/range-test/src/feed_service.rs`: the range case `feed-service`.

Not built yet:

*   `checks-library/packages.toml`: the five package checks.

### Verification Plan

*   **`scripts/check.sh`**: the steps `test` (the tests of "Testing" with the rest of `cargo test --workspace --locked`) and `deny` (`cargo deny check` on the new dependencies).
*   **Range**: `feed-service`, `packages`, `detect`, `default-expected` and the ported cases of `seawall-range-test`.
*   **Weekly**: `advisory-feeds.yml`, on the live feeds.
