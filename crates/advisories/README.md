# crates/advisories

This crate holds what each distribution says it fixed, and in which version. It implements "The `[advisories]` table", "Releases", "Seawall's form", "The index and the evaluators" and the converters of "Fetch and conversion" of [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md). It opens no file and no connection: a caller hands it bytes or a reader.

[crates/checks](../checks/README.md) uses the list of releases for a conversion of its own, which turns one OSV record into a draft check. Its evaluators ask the index for the fixes of each installed package. The converters of this crate read a whole feed and give Seawall's form. [crates/fetch](../fetch/README.md) downloads the feeds, runs the converters and writes the files. [crates/library-tool](../library-tool/README.md) uses the form for the fixed advisory data of the test range. [crates/gateway](../gateway/README.md) reads the files that `crates/fetch` wrote, checks them with the form and builds the index. It gives no check the index yet, because the package checks are not built.

## Files

*   [src/lib.rs](src/lib.rs): the contract of the crate and its modules.
*   [src/releases.rs](src/releases.rs): the releases of Debian, Ubuntu, RHEL, Rocky Linux and AlmaLinux, with their names in the feeds.
*   [src/debian.rs](src/debian.rs): the converter of the Debian Security Tracker's JSON.
*   [src/ubuntu.rs](src/ubuntu.rs): the converter of Ubuntu's security notices and CVE records, one tar.xz in OSV form.
*   [src/convert.rs](src/convert.rs): what both converters share, such as the result `Converted` and the limits of a release.
*   [src/form.rs](src/form.rs): the form of a release file by source package and of `meta.json`, their limits, and `DataError`. Its `AdvisoryFile` reads a release file of either form.
*   [src/rpm.rs](src/rpm.rs): the form of a release file by binary RPM package.
*   [src/index.rs](src/index.rs): `AdvisoryIndex`, which pairs the two files, and `FreshIndex`, which gives the fixes above an installed version.
*   [src/aliases.rs](src/aliases.rs): the feed's name of a signed kernel source, such as `linux` for `linux-signed-amd64`.
*   [src/config.rs](src/config.rs): the loader of the `[advisories]` table and its defaults.
*   [tests/](tests/): one test file per module, and [tests/generated_tests.rs](tests/generated_tests.rs), which runs every reader and converter on generated input. The test of the releases also reads the table "Releases" of the design. The test of the converters uses small excerpts of the real feeds, which [tests/fixtures/README.md](tests/fixtures/README.md) describes. All other advisory data in the tests is synthetic.

## The two forms

A release file has one of two form versions, and each release accepts only one of them:

| Form version | Releases | An entry names |
| --- | --- | --- |
| 1 | Debian and Ubuntu | A source package, a Debian version and a channel |
| 2 | RHEL, Rocky Linux and AlmaLinux | A binary package, an RPM version with its epoch, and the module stream if there is one |

A file of form version 2 also says whether its data is complete, and it has a credit line for each source of the data. "The form by RPM package" in the design gives every rule. No converter writes this form yet.

## Converters

`debian::convert` and `ubuntu::convert` read a feed from a reader and give one `Converted` for each asked release, in the asked order. One call converts all releases of a feed, because a pass over the Ubuntu feed takes about one minute.

*   **An error of the whole feed** gives no file. Examples are a cut download, bad JSON, an unexpected archive member and a feed over a limit.
*   **An error in the data of one release** is in the `file` of that release, and the other releases convert. Examples are an unknown status, a malformed version and an Ubuntu ecosystem that Seawall does not know.
*   **A release that the feed does not name** is `Missing`. An Ubuntu release is also `Missing` when the feed does not name each ecosystem of the release.
*   **The limits** of a feed are 512 MiB as downloaded, 64 GiB unpacked and 200000 archive members. One Ubuntu record has at most 64 MiB, and the xz decoder uses at most 256 MiB of memory. The stored fixes of one release use at most 128 MiB of memory. This count includes a fixed overhead for each fix and each id. The sources, versions and ids that a feed adds to one release have at most 256 MiB, repeats counted. A converted file fits the limits of `ReleaseFile::parse` when the caller writes it as compact JSON.

The converters hold one Debian state or one Ubuntu record at a time. One Debian state or name has no limit of its own. A name is the name of a source package, a CVE id or a release key.

A malformed feed of 512 MiB with one very long state or name needs about 1.6 GB of memory. A malformed Ubuntu record of 64 MiB needs about 1 GB.

The crate sets no time limit. The byte limits bound the work that a converter does between two reads. To stop a conversion that takes too long, the caller returns an error from its reader.

The filter table in "Seawall's form" of the design says which data the converters keep and which they leave out.

## Errors

Data that is missing, too old, too large, malformed or of an unknown form is a `DataError`, never an empty answer. `DataError::reason` gives the reason in the words of the record: `no_advisory_data`, `advisory_data_stale` or `advisory_parse_failed`. A message has at most 200 printable ASCII characters, because it can quote the data.

## Contract for callers

*   Only `AdvisoryIndex::fresh` gives a `FreshIndex`, and only a `FreshIndex` has `fixes_above` and `rpm_fixes_above`. Data older than `max_age_days`, or dated more than one hour in the future, is `Stale`.
*   `fixes_above` gives two lists. `free` holds the fixes of the free archive. `subscription` holds the fixes above every free one, which a server gets only with Ubuntu Pro or the paid extended support of Debian.
*   For a source with a `signed_kernel` alias, the caller passes the version of the binary package. The version of the signed source can sort above the feed's version of the same kernel.
*   Two empty lists mean that the data lists no fix above the installed version. They do not say that the package has no known weakness.
*   On Ubuntu, a FIPS version is compared with FIPS versions only. When the data has none for the package, the answer is `Missing`. The answer is also `Missing` for any version of a `-fips` source with no entry. The error is for that package, and the caller can go on with the others.
*   On Ubuntu, the answer can also be `Missing` for a kernel or for a source of kernel modules. This happens when the data has no entry to compare it with. "Limits of the data" says for which names. This error is also for that package only.
*   `fixes_above` answers for data by source package, and `rpm_fixes_above` for data by RPM package. For data of the other form, each one gives `Invalid`.
*   For `rpm_fixes_above`, the installed version has the form `<epoch>:<version>-<release>`. The caller writes `0:` for a package without an epoch. For the build of a module, the caller passes the module and its stream. A version of another form, or a module build without its stream, is `Invalid`. So is a package, module or stream name that the form does not allow.
*   An empty list of `rpm_fixes_above` means that the data is complete and lists no fix above the installed version. Data that is not complete gives the fixes that it has, and otherwise `Missing`.
*   An RPM package is compared with the entries of its own stream only. When the data has entries of the package for other streams only, the answer is `Missing`, with complete data too. A normal build counts as a stream of its own. So the answer for a normal build is `Missing` when the package has only module entries.
*   `AdvisoryIndex::build` does not compare `file_sha256` with the file. The program that reads the file does.

## Limits of the data

**`linux-bluefield`.** The data does not cover this kernel on Ubuntu 22.04 and 24.04, so the answer for it there is `Missing`. Its fixes are only in the ecosystems `Ubuntu:Nvidia-BlueField:22.04:LTS` and `Ubuntu:Nvidia-BlueField:24.04:LTS`. The feed does not say in which channel they are.

**Kernels without a fix in the feed.** The archive has kernels for which the feed lists no fix. While the data has no entry for such a kernel, the answer is `Missing` in these two cases:

*   **The signed name, on every Ubuntu release.** This covers every source with a `signed_kernel` alias, such as `linux-signed-hwe-7.3`.
*   **The kernel's own name, on Ubuntu 22.04, 24.04 and 26.04.** A list in [src/index.rs](src/index.rs) names these kernels:
    *   Ubuntu 22.04: `linux-allwinner-5.17`, `linux-azure-fde-5.19`, `linux-mtk`, `linux-nvidia-5.19`, `linux-oracle-5.19`, `linux-oracle-6.2`, `linux-starfive-5.17` and `linux-vmware-6.8`.
    *   Ubuntu 24.04: `linux-aws-6.11`, `linux-azure-fde-6.14`, `linux-azure-nvidia-6.17`, `linux-nvidia-6.14`, `linux-nvidia-bos-7.0`, `linux-qcom`, `linux-realtime-6.11`, `linux-renesas` and `linux-vmware-6.17`.
    *   Ubuntu 26.04: `linux-aws-7.3`, `linux-aws-nvidia`, `linux-azure-7.3`, `linux-gcp-nvidia`, `linux-hwe-7.3`, `linux-nvidia-7.3` and `linux-nvidia-tegra`.

Any other kernel without a fix gets two empty lists under its own name. On Ubuntu 20.04, the feed of 2026-12-23 lists no fix for `linux-azure-cvm`, `linux-raspi2`, `linux-raspi2-5.4` and `linux-riscv-5.13`.

**FIPS on Ubuntu 26.04.** The feed has no FIPS ecosystem for this release, so the answer for a FIPS version is `Missing`.

**Kernel modules.** The feed does not list the sources `linux-main-modules*`, `linux-main-signed*`, `linux-restricted-modules*` and `linux-restricted-signatures*`. On Ubuntu 26.04, the answer for such a source is `Missing` while the data has no entry for it. On the older releases, the answer is two empty lists, which say nothing about the modules. Only a `-fips` source is `Missing` there.

**Ubuntu Pro packages on Ubuntu 26.04.** The feed lists no Pro fix for 143 of the 321 sources in the archive `resolute-apps-security` (2026-12-23). An empty answer for them does not mean that Ubuntu Pro has no fix.

**Debian 11.** The release has no default source, because Debian's own tracker no longer lists it. An operator can add one under `sources`. For such a source, an entry is `free` when the newest version of the source in the free archive (release, security and updates suites) is equal to or above the entry's version, and `debian-elts` otherwise, also when the free archive does not have the source. The Debian converter cannot apply this rule, because it has no index of the free archive. It answers `Missing` for Debian 11.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p advisories --locked
```
