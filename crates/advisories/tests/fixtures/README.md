# Test data of the feed converters

This folder holds small excerpts of the two real feeds. The four records with Ubuntu 26.04 are from the feed of 2026-12-23. All others are from the feeds of 2026-12-22. The tests in [parse_tests.rs](../parse_tests.rs) read them and pack the Ubuntu records into a tar.xz in memory.

| Files | Source | Terms |
| --- | --- | --- |
| `debian-tracker.json` | The Debian Security Tracker, `https://security-tracker.debian.org/tracker/data/json` | No license of this data was found. The excerpt holds only names, versions, ids and states |
| `osv/` | The Ubuntu security data in OSV form, `https://security-metadata.canonical.com/osv/osv-all.tar.xz` | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), as the [repository of the data](https://github.com/canonical/ubuntu-security-notices) says |

The excerpts are cut, and every value that is left is the value of the feed:

*   `debian-tracker.json` has a few CVEs of five packages. The descriptions, the bug numbers and the notes are cut.
*   Each file under `osv/` is one record at its path in the archive. The descriptions, severities, references and lists of affected versions are cut. Entries of releases other than Ubuntu 20.04, 22.04, 24.04 and 26.04 are cut too, except in `osv/lsn/`. Some records keep only some of their packages.
*   `USN-8659-1`, `UBUNTU-CVE-2025-32907`, `UBUNTU-CVE-2026-102560` and `UBUNTU-CVE-2026-139015` keep only entries of Ubuntu 26.04. The entry of that release is cut from `UBUNTU-CVE-2026-41990`.

The changed Ubuntu records stay under CC BY-SA 4.0. The tests make the malformed feeds in their code, so no file here is malformed on purpose. The version `1:0.23.0+dfsg-` of `golang-golang-x-net` is in the real feed.
