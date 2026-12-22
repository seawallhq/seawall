# crates/advisories

This crate holds what each distribution says it fixed, and in which version. It implements "The `[advisories]` table", "Releases", "Seawall's form" and "The index and the evaluators" of [docs/designs/check_library_advisories.md](../../docs/designs/check_library_advisories.md). It reads no file and opens no connection: a caller hands it bytes.

[crates/checks](../checks/README.md) uses the list of releases to read advisory records in the OSV format. No program uses the index yet. The converters of the feeds and the package checks are not built yet.

## Files

*   [src/lib.rs](src/lib.rs): the contract of the crate and its modules.
*   [src/releases.rs](src/releases.rs): the six releases, Debian 11, 12 and 13 and Ubuntu 20.04, 22.04 and 24.04 LTS, with their names in the feeds.
*   [src/form.rs](src/form.rs): the form of a release file and of `meta.json`, its limits, and `DataError`.
*   [src/index.rs](src/index.rs): `AdvisoryIndex`, which pairs the two files, and `FreshIndex`, which gives the fixes above an installed version.
*   [src/aliases.rs](src/aliases.rs): the feed's name of a signed kernel source, such as `linux` for `linux-signed-amd64`.
*   [src/config.rs](src/config.rs): the loader of the `[advisories]` table and its defaults.
*   [tests/](tests/): one test file per module. The test of the releases also reads the table "Releases" of the design. All advisory data in the tests is synthetic.

## Errors

Data that is missing, too old, too large or of an unknown form is a `DataError`, never an empty answer. `DataError::reason` gives the reason in the words of the record: `no_advisory_data`, `advisory_data_stale` or `advisory_parse_failed`. A message has at most 200 printable ASCII characters, because it can quote the data.

## Contract for callers

*   Only `AdvisoryIndex::fresh` gives a `FreshIndex`, and only a `FreshIndex` has `fixes_above`. Data older than `max_age_days`, or dated more than one hour in the future, is `Stale`.
*   `fixes_above` gives two lists. `free` holds the fixes of the free archive. `subscription` holds the fixes above every free one, which a server gets only with Ubuntu Pro or the paid extended support of Debian.
*   For a source with a `signed_kernel` alias, the caller passes the version of the binary package. The version of the signed source can sort above the feed's version of the same kernel.
*   Two empty lists mean that the data lists no fix above the installed version. They do not say that the package has no known weakness.
*   On Ubuntu, a FIPS version is compared with FIPS versions only. When the data has none for the package, the answer is `Missing`. The answer is also `Missing` for any version of a `-fips` source with no entry. The error is for that package, and the caller can go on with the others.
*   `AdvisoryIndex::build` does not compare `file_sha256` with the file. The program that reads the file does.

## Limits of the data

**`linux-bluefield`.** The data does not cover this kernel on Ubuntu 22.04 and 24.04, so the answer for it there is `Missing`. Its fixes are only in the ecosystems `Ubuntu:Nvidia-BlueField:22.04:LTS` and `Ubuntu:Nvidia-BlueField:24.04:LTS`. The feed does not say in which channel they are.

**Debian 11.** The release has no default source, because Debian's own tracker no longer lists it. An operator can add one under `sources`. For such a source, an entry is `free` when the newest version of the source in the free archive (release, security and updates suites) is equal to or above the entry's version, and `debian-elts` otherwise, also when the free archive does not have the source. No converter applies this rule yet.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p advisories --locked
```
