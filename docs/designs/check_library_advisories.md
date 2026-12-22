# Check library: packages and advisory data

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revision 3
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs the `packages` area of the check library: every installed package below a version that its distribution has published as a security fix is a finding. It is one of the four documents of the check library of Seawall. The shared decisions are in [check_library.md](check_library.md) ("the core document" below): the Rust helper and `crates/protocol`, signed plans, the record version, the check format and the range. The crate `crates/advisories` is built: Seawall's form, the releases, the loader of the `[advisories]` table and the index. `crates/checks` uses its releases for the import of OSV records ([models_local_operation.md](models_local_operation.md), "Structured import (OSV)"). No program uses the index yet. The rest of this document is not built yet: the feed parsers, `seawall-fetch` and its units, the two facts, the evaluators and the five checks, the import of the gateway, the commands of the command line, the fixture builder and the feed job.

The base design's check `package-below-fixed` ([seawall.md](seawall.md)) names one package, with its fixed versions written in the check file. The core document moves it into `checks-library/packages.toml` unchanged. This document keeps the check id and replaces its data with the full security data of each distribution, fetched daily on the tool's machine.

## Vocabulary

*   **Feed:** a distribution's published security data: the Debian Security Tracker's JSON, and Ubuntu's security notices and CVE records in OSV form.
*   **Advisory data:** Seawall's own bounded form of a feed: per release, each source package with its fixed versions, the channel of each fix, and its advisory and CVE ids.
*   **Channel:** the archive that has a fix: `free` for the distribution's free archive, `ubuntu-pro` for a fix that only Ubuntu Pro gives, and `debian-elts` for a fix that only the paid extended support of Debian gives. A **subscription fix** has one of the last two.
*   **Generation:** one conversion of the feeds by `seawall-fetch`, in its own folder, made current by one atomic rename.
*   **Data time:** the time of a generation's data: the earlier of the fetch time and the feed's own generation time, when the feed states one.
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
| AG2 Never a stale clean | Data that is missing or older than `max_age_days` gives `check_failed`, never `clean`. | The data time of the current generation. | The feed can itself be late. |
| AG3 The kernel counts | The running kernel's package below its fix is a result of `package-below-fixed`, marked `running`. A fixed kernel installed but not running is a finding of `kernel-reboot-pending`. | `kernel_release`, the `linux-image-<release>` package and the source aliases. | The tool does not reboot. |
| AG4 Data cannot change a target | Poisoned data can hide or invent a finding, but cannot change a target. | Every check of the area is human-only. Each import is recorded with its checksum. | A hidden finding stays hidden until the data is corrected. |
| AG5 Offline-capable | A tool machine without internet access can use copied feed files. | `seawall-fetch --from-file`. | The operator copies the files. |

## Non-Goals

*   No upgrade, install or removal of a package by the tool.
*   No findings for vulnerabilities with no fixed version. They have no action for the operator.
*   No redistribution of the feeds by the project.
*   No HTTP client in the gateway, the executor or the command line. Only the fetcher has one.

## Open Questions

### Decided on 2026-12-18

*   **Q3.** The distributions' own feeds are the source. Each is the authoritative statement of what that distribution fixed and in which version, including fixes shipped in a Debian point release without an advisory. OSV.dev is used only if a survey shows that it gives the same fixed versions as each distribution's own feed for every planted package and for a sample of 200 source packages per release. The reason is correctness: a derived copy that lags or leaves out entries gives false clean results. Importing and merging both is not adopted: one machine fetches both, so a merge does not protect against a poisoned source. The decision record is in [check_library.md](check_library.md), "Open Questions".

### Assumptions

*   **AA1.** The Debian Security Tracker's JSON at `https://security-tracker.debian.org/tracker/data/json` lists, per source package and CVE, the fixed version for each release. It lists Debian 12 and 13, and no longer Debian 11.
*   **AA2.** Ubuntu publishes its security data in OSV form as one archive, `https://security-metadata.canonical.com/osv/osv-all.tar.xz`, with one JSON file per notice under `osv/usn/` and one per CVE under `osv/cve/`. Each record lists affected packages per release with a fixed version, and gives its CVE ids in `upstream` with the prefix `UBUNTU-`, such as `UBUNTU-CVE-2026-0001`. If the feed has another form, the Ubuntu parser follows it, and the archive reader follows that form.
*   **AA3.** On both distributions, the running kernel's binary package is `linux-image-<uname release>` or one of the two unsigned spellings, and its binary version equals the version of the `linux` (or `linux-hwe-*`) source that the feeds list, even when the signed source's own version differs.
*   **AA4.** Neither feed states its own generation time in a way that the parser can read. If one does, the data time uses it.
*   **AA5.** The converted file of each release is below 64 MiB. From the feeds of 2026-12-22, the largest one has about 5.6 MB.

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
*   **When**: The operator downloads the two feed files elsewhere, copies them to the tool machine, and runs `seawall-fetch --from-file debian-13=<file> --from-file ubuntu-24.04=<file>` as `seawall-feed`.
*   **Then**: The fetcher converts them into a new generation with the files' modification times as fetch times. The gateway imports it at the next run and writes a `data_import` line with its checksum and data time.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Source | Debian Security Tracker JSON, Ubuntu security notices in OSV form. OSV.dev only under Q3's condition | Q3 |
| Fetch and conversion | `seawall-fetch`, a Rust binary, run daily by a timer as the unprivileged user `seawall-feed`. It converts the feeds into Seawall's bounded form | Owner (Rust). Review: no feed parsing in the gateway |
| Import | The gateway reads the current generation at the start of each run and on `advisories_import` | Review |
| Comparison | On the tool's machine, in `crates/checks`, with Debian version order from `crates/protocol` | Author |
| Freshness | The data time of the generation | Author |

### Facts

Two facts of the 45 of the core document, with their forms in `crates/protocol`:

| Fact | Argument | Prints | Status |
| --- | --- | --- | --- |
| `package_versions` | None | One line per package of `/var/lib/dpkg/status` in a state other than `not-installed` and `config-files`: `<name> <architecture> <version> <source> <source version> <state>`, one space between fields. `<source>` and `<source version>` come from the `Source:` field, `name (version)` or `name`, and fall back to the package's own name and version. `<state>` is `installed` for `install ok installed` and `hold ok installed`, else the status's third word, such as `half-installed` or `unpacked`. The helper reads the file itself. Output limit 4 MiB | not built yet |
| `apt_sources` | None | One line per enabled source of `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list` and `/etc/apt/sources.list.d/*.sources`: `<type> <URI> <suite> <components, comma-separated>`. A deb822 entry gives one line per type, URI and suite. An entry with `Enabled: no` gives none. The `[options]` of a one-line entry are left out. A user and password in a URI print as `***@`. File names that apt ignores are ignored. Output limit 64 KiB | not built yet |

The core document's `kernel_release` gives the running kernel. The evaluators compare only lines whose state is `installed`. The other lines are the results of `package-state-incomplete`, whose advice tells the operator to finish the interrupted install or removal. The half-installed range entry `seawall-range-broken` is on `debian-planted` (core document, "Range formats"), so the clean machines stay clean.

### The `[advisories]` table

One loader, `AdvisoriesConfig::from_table` in `crates/advisories/src/config.rs`, reads the table for both the gateway (its `config.rs` hands the table over) and the fetcher. Unknown keys are refused, as in the rest of the file. The loader is built. The gateway does not hand the table over yet, so it still refuses a configuration that has one.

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
]
```

| Key | Type and range | Default | Required |
| --- | --- | --- | --- |
| `max_age_days` | Integer, 1 to 60 | 7 | No |
| `feed_dir` | Absolute path, at most 200 bytes, no part `..`, no NUL | `/var/lib/seawall-feed` | No |
| `sources` | 1 to 8 entries, at most one per release. `release` is a built one from "Releases". `format` is `debian-tracker` for Debian and `ubuntu-osv` for Ubuntu. `url` starts with `https://`, has a host and at most 512 bytes, all visible ASCII, and has no user name or password | The five entries above | No |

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
| `ubuntu-26.04` | `ubuntu 26.04` | The suite of Ubuntu 26.04 | none | That of Ubuntu 26.04 | Those of Ubuntu 26.04 | No | not built yet |

`crates/advisories/src/releases.rs` holds the built rows. It has no date of support: `crates/checks/src/tables.rs` holds those.

*   **Debian 11 has no default source.** Debian's own tracker no longer lists it. The extended-support tracker of Freexian does, but it belongs to a third party, and its records do not say which fix is in the paid channel only. An operator can add a source for `debian-11`. Without one, the release has no data, which is `no_advisory_data` and never `clean`.
*   **The ecosystems of FIPS and Realtime count as Ubuntu Pro.** Without them, a server with such a kernel looks clean, because no other ecosystem has the later fixes of these kernels.

### Seawall's form

A generation is a folder `<feed_dir>/generations/<name>/`, where the name matches `^[0-9]{8}T[0-9]{6}Z$` (its UTC creation time). It holds `meta.json` and one `<release id>.json` per release. `crates/advisories/src/form.rs` defines both with `serde` and `deny_unknown_fields`:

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
*   **Channel.** `ubuntu-pro` is refused in the file of a Debian release, and `debian-elts` in the file of an Ubuntu release. For a `debian-11` source that an operator adds, an entry is `free` when the newest version of the source in the free archive (release, security and updates suites) is equal to or above the entry's version, and `debian-elts` otherwise, also when the free archive does not have the source. An archive index keeps only the newest version, so a test for the exact version marks a replaced free fix as paid. No converter applies this rule yet.
*   **Limits.** A release file of at most 64 MiB and 200000 entries. `meta.json` of at most 64 KiB. A `form_version` other than 1 is refused, and it is read first, so a later form is named as such and not as an unknown key.
*   **`meta.json`.** Each key of `releases` is a built release of "Releases". `url` has the form of the `[advisories]` table. Times are `YYYY-MM-DDTHH:MM:SSZ`, and `data_time` is the earlier of `fetch_time` and `feed_time`. Both checksums are 64 lower-case hexadecimal digits. `entries` is 0 to 200000: a release with 0 entries is missing data for that release only.
*   **Refusals.** Each one is a `DataError` with a reason of the record and a message of at most 200 printable ASCII characters, because the message can quote the file:

| `DataError` | When | Reason |
| --- | --- | --- |
| `Missing` | No bytes, a release file with no entry, a `meta.json` with no release or without the release of the file, a FIPS version with no entry to compare it with, a `-fips` source with no entry, a source that the data does not cover | `no_advisory_data` |
| `Stale` | Data older than `max_age_days`, or dated more than one hour in the future | `advisory_data_stale` |
| `TooLarge` | More bytes, entries or ids than a limit | `advisory_parse_failed` |
| `UnknownForm` | `form_version` is not 1 | `advisory_parse_failed` |
| `Invalid` | Any other break of the form | `advisory_parse_failed` |

The fetcher, not built yet, filters each feed. It keeps:

| Feed | Kept | Left out |
| --- | --- | --- |
| Debian tracker | Per source package and CVE, the release's entry with `status` `resolved` and a `fixed_version` | `fixed_version` `0` (never affected), urgency `unimportant`, `open` and `undetermined` entries, other releases |
| Ubuntu OSV | From `osv/usn/` and `osv/cve/`, each `affected` entry whose ecosystem is in the release's row, with an `ECOSYSTEM` range whose events hold a `fixed` version. `channel` is `free` for the free ecosystem and `ubuntu-pro` for the others. Ids: the notice id, and the CVE ids of `upstream` without the prefix `UBUNTU-`. Entries of the same source, version and channel become one, with the ids of all | Entries without a fixed version. The live-patch notices of `osv/lsn/`, which add no version. Other ecosystems, among them `Ubuntu:Pro:FIPS:20.04:LTS` and `Ubuntu:Pro:FIPS-preview:22.04:LTS`, because FIPS-updates has an equal or higher fix for each of their sources, and `Ubuntu:Nvidia-BlueField:22.04:LTS` and `:24.04:LTS`, because the feed does not say in which channel their fixes are |

Both folders of the Ubuntu archive are needed, because each has fixes that the other lacks. The FIPS fixes of `openssl`, `openssh` and the other userland sources are only under `osv/cve/`. `linux-bluefield` on Ubuntu 22.04 and 24.04 is only in the BlueField ecosystems, so it has no entry, and `fixes_above` answers `Missing` for it on these two releases.

The rows that depend on the feeds' forms rely on AA1 and AA2, and a difference in a feed changes this table.

### The index and the evaluators

`crates/advisories/src/index.rs`:

```rust
pub struct AdvisoryIndex { /* release, data time, entries by source */ }
impl AdvisoryIndex {
    pub fn build(file: ReleaseFile, meta: &Meta) -> Result<AdvisoryIndex, DataError>;
    pub fn release(&self) -> &'static Release;
    pub fn data_time(&self) -> u64; // Unix seconds
    pub fn fresh(&self, now: u64, max_age_days: u32) -> Result<FreshIndex<'_>, DataError>;
}
pub struct FreshIndex<'a> { /* the index */ }
impl<'a> FreshIndex<'a> {
    pub fn fixes_above(&self, source: &str, installed: &str) -> Result<Fixes<'a>, DataError>;
}
pub struct Fixes<'a> { pub free: Vec<&'a Entry>, pub subscription: Vec<&'a Entry> }
```

`build` checks the release file again, and the form version and the release's own part of `meta.json`. It refuses an entry count that differs from `meta.json`. It does not compare `file_sha256`: the import does.

`fresh` is the only way to `fixes_above`, so no caller can skip the age check. It refuses data older than `max_age_days`, and data dated more than one hour in the future, which otherwise stays fresh for years.

`fixes_above` maps `source` through `aliases.rs` and returns the entries whose version is above `installed` in Debian version order, the highest first. A subscription fix is in `subscription` only when no free entry has an equal or higher version. Two empty lists mean that the data lists no fix above the version. An installed version that is not a Debian version is an error.

**Signed kernels.** `aliases.rs` holds a rule and no list, so it covers later kernel lines too:

*   Debian: `linux-signed-<architecture>` gives `linux`, and `linux-signed-<line>-<architecture>` gives `linux-<line>`, for `amd64`, `arm64` and `i386`.
*   Ubuntu: `linux-signed` gives `linux`, and `linux-signed-<rest>` gives `linux-<rest>`.

For such a source, the caller passes the version of the binary package. The signed source's own version can sort above the feed's: `5.10.262+1` of `linux-signed-amd64` is the kernel `5.10.262-1`.

**FIPS versions.** A version of an Ubuntu release that contains `fips`, in any letter case, comes from a FIPS archive. It is compared with FIPS versions only, because its order against a normal version of the same source means nothing:

*   For a source whose name, after the alias, ends in `-fips`, every entry counts. Such a source exists only in the FIPS archives, and some of its versions have no marker.
*   For any other source, an installed FIPS version is compared with the FIPS entries, and any other version with the other entries.
*   An installed FIPS version with no entry left to compare it with is `Missing`, never two empty lists. The FIPS archives ship sources that the feed does not list with a FIPS version, such as `gmp` on Ubuntu 22.04. The error is for one package, so a caller can report it and go on with the others.
*   A source whose name, after the alias, ends in `-fips` and that has no entry is `Missing` too, whatever the installed version, because its versions do not always have the marker.

**Sources that the data does not cover.** `linux-bluefield` on Ubuntu 22.04 and 24.04 is `Missing`, also through `linux-signed-bluefield`. A constant in `index.rs` lists these sources by release. The change that adds their ecosystems to "Releases" removes them from it.

So `no_advisory_data` also covers one FIPS package with no entry to compare it with and one source that the data does not cover, and `advisory_data_stale` also covers data dated more than one hour in the future. No check writes these lines yet. The change that first writes them also updates their rows in `docs/evidence-schema.md`.

The crate edges: `crates/advisories` depends on `protocol`, `serde`, `serde_json` and `toml`. `crates/checks` depends on `crates/advisories` and uses its releases. `crates/gateway`, `crates/fetch` and `crates/library-tool` will depend on it (not built yet). `crates/advisories` depends on none of them.

The evaluators are not built yet. The core document's `Context` gets the field `advisories: Option<AdvisoryView<'a>>`, where `AdvisoryView` has `index: &AdvisoryIndex` (the one of the target's release), `now: u64` (Unix seconds, from the gateway's clock) and `max_age_days: u32`. The evaluators of `crates/checks/src/advisory_checks.rs`:

| Evaluator | `needed_reads` | Item key | Fields, in order |
| --- | --- | --- | --- |
| `advisories_below_fixed` | `package_versions`, `kernel_release` | Binary package name | Architecture, installed version, source, source version, highest free fixed version, ids joined by commas, `running` or `-` |
| `ubuntu_pro_only` | `package_versions` | Binary package name | The same, with the highest version of `Fixes.subscription` and without `running` |
| `kernel_reboot_pending` | `package_versions`, `kernel_release` | The running kernel release | Running package version, newest installed package of the same flavour, its version |

Each evaluator first checks the data: no `AdvisoryView`, `check_failed` with `no_advisory_data`. Then it calls `AdvisoryIndex::fresh`, whose `Stale` gives `check_failed` with `advisory_data_stale`. Staleness is computed at evaluation, with the gateway's clock (`now()` of `crates/gateway/src/clock.rs`, which [check_library_profiles.md](check_library_profiles.md) extends).

### Fetch and conversion

`seawall-fetch [--config <file>] [--from-file <release id>=<file>]...` reads the `[advisories]` table of `--config` (default `/etc/seawall/config.toml`). Exit codes: 0 when every source gave a generation or the data did not change, 1 when a source failed and the previous generation is kept, 2 when the configuration is invalid, 64 for a usage error.

For each source it downloads over HTTPS only, with the system's certificate store, and refuses a download over 512 MiB, a decompressed size over 1 GiB, an archive of more than 200000 entries or an entry over 4 MiB. It parses the Debian tracker's single JSON object with a `serde` visitor that keeps only the supported releases, so the whole file is never held as a tree, and the Ubuntu archive one entry at a time. It writes a new generation folder, with each file through a temporary name and `rename`, then points the link `<feed_dir>/current` at `generations/<name>` by creating `current.new` and renaming it over `current`, so a reader never sees a half-written generation. It removes generations older than the three newest. A failure logs one line to the journal. It sends nothing but the requests for the files.

With `--from-file <release id>=<file>`, it converts a copied feed in the same way and uses the file's modification time as the fetch time.

**Test seam.** `crates/fetch/src/lib.rs` has `pub fn run(config: &AdvisoriesConfig, roots: rustls::RootCertStore, now: SystemTime) -> Result<Outcome, FetchError>`. `main.rs` passes the system's roots from `rustls-native-certs`. Only the tests pass another store, with a test authority made by `rcgen` for a local HTTPS server, so the binary has no way to trust another authority.

**Units and user.** `packaging/sysusers.conf` adds `u seawall-feed - "Seawall advisory fetcher" /var/lib/seawall-feed`. `packaging/seawall-fetch.service`: `[Unit]` `After=network-online.target` and `Wants=network-online.target`. `[Service]` `Type=oneshot`, `User=seawall-feed`, `Group=seawall-feed`, `ExecStart=/usr/local/bin/seawall-fetch --config /etc/seawall/config.toml`, `UMask=0027`, `StateDirectory=seawall-feed`, `StateDirectoryMode=0750`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service` and an empty `CapabilityBoundingSet=`. `packaging/seawall-fetch.timer`: `OnCalendar=daily`, `RandomizedDelaySec=1h`, `Persistent=true`, `WantedBy=timers.target`. `packaging/seawall-gatewayd.service` gets `SupplementaryGroups=seawall-feed`, `StateDirectory=seawall/record seawall/advisories` and the argument `--advisories-dir /var/lib/seawall/advisories`. `docs/install.md` gives the commands: `install -m 0755` of the binary to `/usr/local/bin/`, `install -m 0644` of the two units to `/etc/systemd/system/`, `systemd-sysusers`, `systemctl daemon-reload` and `systemctl enable --now seawall-fetch.timer`.

### Import

*   **When.** At gateway start, from the kept copy, then from `feed_dir`. At the start of each run, and on `advisories_import`. An import during a run builds a new index and swaps it in only when no run is in progress, so one run uses one index.
*   **How.** At start, the gateway opens `feed_dir` with `O_PATH | O_DIRECTORY | O_NOFOLLOW` and keeps the descriptor. An import reads the link with `readlinkat(feed_fd, "current")` and accepts only a target of the form `generations/<name>` with the name pattern above. It opens `meta.json` and each `<release id>.json` with `openat2` from `feed_fd` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, reads at most 64 MiB and one byte, refuses a larger file, checks `file_sha256` against the file, and parses it. A refusal changes nothing and writes a `refusal` line with `advisory_parse_failed` and the reason (`bad_current`, `too_large`, `checksum`, `form`).
*   **The kept copy.** After a good import, the gateway writes the files to `--advisories-dir` (`/var/lib/seawall/advisories`) through a temporary name and `rename`. A run uses the newest good import, from `feed_dir` or the kept copy. With neither, the package checks give `no_advisory_data`. The range test gives each case a fresh scratch `--advisories-dir`.
*   **Record.** One `data_import` line per release, with the fields of the core document's "Record", only when the file's SHA-256 differs from the last import. An import at the start of a run uses the run's `corr`, an `advisories_import` request a new one.
*   **Wire forms.** `{"op":"advisories_import"}`, operators and approvers, answers `{"ok":true,"releases":[{"release":<id>,"imported":<true or false>,"reason":<null, "unchanged" or "advisory_parse_failed">,"sha256":<hex>,"data_time":<time>,"entries":<n>}]}`. No approver gate: data cannot change a target (AG4), and the approver role is for people. `{"op":"advisories_status"}`, operators and approvers, answers `{"ok":true,"releases":[{"release":<id>,"source":<"feed" or "kept_copy">,"data_time":<time>,"age_hours":<n>,"stale":<bool>,"entries":<n>,"sha256":<hex>}]}`.
*   **Command line.** `seawall advisories import` and `seawall advisories status`, each with `--json`. Exit 0 when every configured release has data that is not stale, 1 otherwise, and the command line's usual code for a refused or failed request.

### The checks

| Check | Class | Logic | Finding when |
| --- | --- | --- | --- |
| `package-below-fixed` | human-only | `evaluator = "advisories_below_fixed"` | An installed package's source version is below a fixed version of its source package, after the aliases, and the fix is not Ubuntu Pro only |
| `kernel-reboot-pending` | human-only | `evaluator = "kernel_reboot_pending"` | An installed `linux-image-*` package of the running kernel's flavour is newer than the package of the running kernel |
| `ubuntu-pro-fix-available` | human-only | `evaluator = "ubuntu_pro_only"` | A package is below a fixed version that is in Ubuntu Pro only. These results are left out of `package-below-fixed`, so the operator sees what an upgrade from the free archive cannot fix |
| `security-source-missing` | human-only | Core format | `apt_sources` has no enabled security suite of the release |
| `package-state-incomplete` | human-only | Core format | `package_versions` has a line whose state is not `installed` |

`evaluator` is a closed list. This document defines three of its names, each a function in `crates/checks/src/advisory_checks.rs` that takes the `Context` of the core document, and the core document defines the fourth, `audit_privileged`. The three checks read `package_versions` and `kernel_release`. Their area file entries:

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

**The running kernel.** The running kernel's package is the installed line whose name is exactly `linux-image-<kernel_release>`, `linux-image-unsigned-<kernel_release>` (Ubuntu) or `linux-image-<kernel_release>-unsigned` (Debian). Meta packages such as `linux-image-generic`, `linux-image-amd64` and `linux-image-cloud-amd64` never match, because their names hold no release. For the advisory comparison, a kernel package's binary version is compared with the fixed versions of the source that `aliases.rs` maps it to ("The index and the evaluators"), because the signed source's own version can differ from the kernel's [Assumption AA3]. `advisories_below_fixed` marks that package's result `running`. `kernel_reboot_pending` compares the binary versions of the installed `linux-image-*` packages whose name ends in the same flavour as `kernel_release` (`-amd64`, `-cloud-amd64`, `-generic`, and so on) and that are not meta packages. Tests cover a meta package, both unsigned spellings and a signed source whose version differs.

**States.** No import for the target's release: `check_failed` with `no_advisory_data`. A data time older than `max_age_days`: `check_failed` with `advisory_data_stale`. A failed or partial `package_versions` read: `check_failed` with `read_failed`, or `finding` when the part read already holds a result (the core document's evidence rule). Otherwise `finding` or `clean`. A finding keeps at most 500 results and the count.

### Threat model

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| A feed, or the connection to it | Hide or invent package findings | Change a target: every check here is human-only |
| `seawall-feed` | Write any generation, with any data time | Reach the gateway's socket, the keys or a target. Make the gateway read outside `feed_dir` or more than 64 MiB per release |
| The gateway | As in the core document | Nothing more through this area |

Each import's checksum is in the record, so a reviewer can tell which data a finding came from.

### Testing

The first item is built. The others are not built yet.

*   `crates/advisories/tests/form_tests.rs`, `releases_tests.rs`, `aliases_tests.rs`, `index_tests.rs`, `config_tests.rs`: the form's refusals and limits, the rows of "Releases", the signed kernel sources of each release, `fixes_above` with several fixes, free and subscription entries and FIPS versions, the age of the data, and every key of the table at its edges.
*   `crates/advisories/tests/parse_tests.rs`: the parsers on synthetic feed files in `crates/advisories/tests/fixtures/` (a fixed entry, an unfixed one, `fixed_version` `0`, an `unimportant` entry, a release not supported, a fix in a subscription channel only, a kernel under an alias, a malformed file), one case per row of the filter table.
*   `crates/fetch/tests/fetch_tests.rs`: the generation folder, the switch of `current`, each size limit, the failure that keeps the previous generation, `--from-file`, and each exit code, against a local HTTPS server with a test authority.
*   `crates/checks/tests/advisory_checks_tests.rs`: the three evaluators, stale, missing and partial data, the running kernel, meta packages, both unsigned spellings, a signed source with another version, `package-state-incomplete`.
*   `crates/gateway/tests/gateway_tests.rs`: import, the kept copy at start, stale, missing, `bad_current` (a link outside `generations/`), `too_large`, `checksum`, `form`, an import during a run that waits for the run's end, `data_import` only on a changed checksum, both operations' answers and roles.
*   `.github/workflows/advisory-feeds.yml`: weekly and on `workflow_dispatch` once merged. Steps: checkout, rustup at the version that `integration.yml` pins, `cargo build --locked --release -p fetch`, a scratch configuration with `feed_dir` under `$RUNNER_TEMP`, `seawall-fetch`, then a step that prints each release's entry count from `meta.json`. On failure, a step opens or updates one GitHub issue titled "Advisory feed changed" with `gh`. `permissions: contents: read, issues: write`. Not a gate. Actions pinned by commit sha (AGENTS.md rule 20).
*   Range, in `seawall-range-test`:
    *   `packages`: `seawall-library advisories-fixture --machines range/machines.toml --out <run>/feed [--data-time <time>] [--empty]` writes a fixture generation from the pins of each `[image.*]` table: `planted_package`, `planted_source`, `planted_version`, `fixed_version`, `advisory_ids` and `kernel_fixed_version`. Each case starts the range gateway with a scratch configuration whose `[advisories]` table has `feed_dir = "<run>/feed"` and a fresh `--advisories-dir`. The planted packages are results with their advisory ids on both distributions, and `clean` on the `clean` machines. `--data-time` eight days back gives `advisory_data_stale`, and `--empty` gives `no_advisory_data`. The planted machine boots `boot_kernel_old` of its image table through the `boot_kernel` plant and gives `kernel-reboot-pending` and a `running` result. `security-source-missing` and `package-state-incomplete` have plants. `ubuntu-pro-fix-available` is `not_on_range` and has an index fixture in `advisory_checks_tests.rs`.
    *   `detect` and `default-expected` cover the five package checks, with the fixture generation.
    *   The ported cases `full-check`, `clean-target` and `helper-fails` of the check range test run with the fixture generation, and expect the new results of `package-below-fixed`. `helper-fails` keeps the `dpkg-unreadable` variant.
    *   `plant_tests.rs` evaluates an evaluator check on its plant's `values` with an index that the same fixture builder makes from `range/machines.toml`.
    *   The drift job uses the fixture generation too, so its expectations do not change with the day's advisories.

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
*   **Size.** A feed of up to 512 MiB is parsed as a stream by the fetcher. The gateway reads at most 64 MiB per release [Assumption AA5].

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A feed changes form | `advisory_parse_failed` in the fetcher, then `advisory_data_stale` after 7 days | The weekly feed job and its issue | Days without package findings, shown as `check_failed` |
| The alias rule does not fit a signed kernel source | A false clean for that kernel | A rule in place of a list. On 2026-12-22 it gave an existing source for every signed kernel source of the free and the subscription archives of the six releases. The range plant | A later source with another form of name |
| A FIPS package has no FIPS entry in the feed | No answer for that package | The error `Missing` for that package, never an empty answer | The operator checks the package by hand |
| `linux-bluefield` on Ubuntu 22.04 and 24.04 has no entry | No answer for that kernel | The error `Missing` for that kernel, never an empty answer | The operator checks the kernel by hand, until its ecosystems are in "Releases" |
| A Pro-only fix confuses the operator | Wasted effort on an upgrade that cannot work | `ubuntu-pro-fix-available` | None |

## Additional Resources

*   [check_library.md](check_library.md) and [check_library_profiles.md](check_library_profiles.md).

## Future Improvements

*   Findings for vulnerabilities without a fixed version, with their own exposure tag.

## Detailed Implementation Plan

### Target Files

Paths are relative to the repository root. Built:

*   `crates/advisories/`: Seawall's form (`form.rs`), the releases (`releases.rs`), the configuration (`config.rs`), the index (`index.rs`) and the kernel aliases (`aliases.rs`).

Not built yet:

*   `crates/advisories/`: the feed parsers (`debian.rs`, `ubuntu.rs`).
*   `crates/fetch/`: `seawall-fetch`, with `packaging/seawall-fetch.service`, `packaging/seawall-fetch.timer`, the user `seawall-feed` in `packaging/sysusers.conf` and the `[advisories]` table in `packaging/config.toml`.
*   `crates/protocol/src/facts.rs` and `crates/protocol/src/parse/apt_sources.rs`: the facts `package_versions` and `apt_sources`, with the states and source fields in `parse/dpkg_status.rs`.
*   `crates/checks/src/advisory_checks.rs`: the three evaluators.
*   `crates/gateway/src/advisories.rs` and `crates/gateway/src/clock.rs`: the import and the gateway's clock.
*   `crates/cli/`: `advisories import` and `advisories status`.
*   `crates/library-tool/`: `advisories-fixture`.
*   `checks-library/packages.toml`: the five package checks.
*   `.github/workflows/advisory-feeds.yml`: the advisory feed job.

### Verification Plan

*   **`scripts/check.sh`**: the steps `test` (the tests of "Testing" with the rest of `cargo test --workspace --locked`) and `deny` (`cargo deny check` on the new dependencies).
*   **Range**: `packages`, `detect`, `default-expected` and the ported cases of `seawall-range-test`.
*   **Weekly**: `advisory-feeds.yml`.
