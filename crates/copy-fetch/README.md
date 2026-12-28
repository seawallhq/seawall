# crates/copy-fetch

This crate is `seawall-copy-fetch`, the package shelf of a copy. It takes the package list of a Debian or Ubuntu server. It finds the exact versions in the dated archives of the distribution. It puts these packages into one folder, the shelf, with the signed lists that name them. APT can install from the shelf without a network. The program parses answers from the internet, so it holds no key of Seawall and no way to a server.

The program that sends the requests is not built yet, and neither is the one that installs from a shelf.

## Run

```text
seawall-copy-fetch --shelf <FOLDER> [--service]
```

| Argument | Meaning |
| --- | --- |
| `--shelf` | The folder that holds the shelves. It must exist. Required. |
| `--service` | Stop with `sandbox_missing` unless `/run` is empty, as the unit makes it. |

The program reads one request on standard input and writes the answer to standard output. It writes each address that it asks for to standard error.

It exits 0 with a report and 2 for a usage error. For any other error, it exits 1 and answers with one line, `error <reason>`. The reason is `busy` when another run uses the folder.

## The request

```text
seawall-copy-fetch 1
copy c-41d0
release debian 13
arch amd64
time 20261216T120000Z
package libc6 amd64 2.41-12+deb13u6 20261121
package old-tool all 1.0-1 -
end
```

*   `copy` is the id of the copy: `c-` and 1 to 38 lowercase letters, digits or hyphens.
*   `release` is `debian 12`, `debian 13`, `ubuntu 22.04` or `ubuntu 24.04`.
*   `arch` is `amd64` or `arm64`. A package can also have `i386` or `all`.
*   `time` is the moment of the package list, in UTC.
*   A `package` line has the name, the architecture, the version and the day of the installation. This is the day in UTC, not in the time zone of the server. It is `-` when nobody knows it.

A request has at most 1 MiB and 10,000 packages. The program stops reading at the line `end`, so the caller can keep its side of the connection open.

A wrong header, a missing `end` or a package that stands there twice refuses the whole request. A `package` line with a value in a wrong form becomes a gap. The report names that line by its number.

This request removes a shelf. The answer is `removed`, also when there is no such shelf:

```text
seawall-copy-fetch 1
remove c-41d0
end
```

## The report

```text
seawall-copy-fetch 1
copy c-41d0
suite debian 20261216T120000Z trixie used
suite debian 20210601T000000Z trixie skipped not_found
package libc6 amd64 2.41-12+deb13u6 exact <path> <SHA-256> <size>
package jq amd64 1.7.1-6 later 1.7.1-6+deb13u1 <path> <SHA-256> <size>
package old-tool all 1.0-1 gap unknown_name
line 9 gap malformed
end
```

A `suite` line names an archive, one of its dated states and a suite. `skipped not_found` means that the archive did not have the suite or one of its lists. `skipped unknown_signer` means that no built-in key signed its list.

A `package` line ends in one of three ways:

*   `exact`: the package is on the shelf. The path starts at the folder of the copy.
*   `later <version>`: the exact version was not found. The shelf has the smallest higher version that the search found in a suite of the release.
*   `gap <reason>`: the shelf does not have the package.

| Reason of a gap | Meaning |
| --- | --- |
| `malformed` | A value of the line has a wrong form |
| `unknown_name` | No list that the search loaded has the name |
| `no_version` | A list has the name, but the search found neither the version nor a later one |
| `not_in_archive` | A signed list names the package, and the archive has lost the file |
| `search_limit` | The search stopped at its limit of 64 states |

## How it finds a package

Debian and Ubuntu keep old states of their archives, each under its date. The program loads the signed list of a state, checks it, and looks in it for every package that is still missing. The suites of the release are the release itself, its updates and its security updates.

1.  It loads the suites of the release at `time`. When the archive does not have one of them, it takes that suite from the state 6 hours earlier. When that state lacks it too, it takes the one 24 hours earlier.
2.  For Ubuntu, it loads the state at the end of each install day before `time`, the newest day first. It leaves out a day whose packages it already has.
3.  For Debian, it asks the archive for the versions of each missing name that a signed list has. When the archive knows the version, the program asks when it first had it, and loads the suites of the release at that moment. The newest moment goes first, because its state often has the older packages too. When they lack the package, the program looks in the proposed updates and in `sid` of the same moment.
4.  It goes back over the first day of each month, for at most 24 months. For Debian, it does this while a package has a name that no list has shown. For Ubuntu, it does this while a package without an install day is missing.
5.  For Ubuntu, it loads the state at the start of each install day whose packages are still missing, the newest day first. It does this for the day of `time` too. So it finds a version that a newer one replaced later on the same day. It does not find a version that the archive got and replaced on the same day.
6.  For a package that is still missing, it takes a later version from the lists that it has.

## What the archives learn

The program asks `snapshot.debian.org` for a Debian server and `snapshot.ubuntu.com` for an Ubuntu server, over HTTPS. The archive and the network see the address of the machine that runs the program. The archive also learns which public packages the server has, with their versions. For Ubuntu, it can learn the install days from the dates that the program asks for.

A name goes into an address only when a signed list has it. A version goes into an address only when a signed list or the archive itself has named it. So the archive never learns the name of an in-house package, or an in-house version of a public one.

Seawall's own resolver finds the address of the host, so the DNS servers on the way learn the name of the archive.

## What it trusts

*   The keys are built in. Each key counts for one archive. [src/keys.rs](src/keys.rs) lists them with their fingerprints. They cover the lists of Debian from September 2019 on, and the security suites of Debian 12 and 13. For Ubuntu, there is one key, of 2018.
*   A signed list names every file. The program compares the size and the SHA-256 of each list and each package. Only then does the file get its name on the shelf. A request cannot give content, a checksum, a key or an address.
*   The program checks the signatures itself. It takes version 4 signatures with RSA and SHA-256 or SHA-512, in the cleartext form. The fingerprint in a signature, or its last 8 bytes, only selects a built-in key. One good signature of a built-in key is enough. A bad signature of a built-in key without a good one ends the run.
*   The program ignores `Valid-Until`, because a dated list is always past that time.

## When a file is missing

A download gets three tries. When the third fails, the run ends with an error and without a report. A try for a package or a package list has 10 minutes, and one more second for each 512 KiB of the signed size. When the archive answers that it does not have a file, there is no second try, and the state of the file decides.

The Debian archive names a new state before it serves all its files. The rest can take most of an hour. So the program takes a state as new for 24 hours, by the clock of the machine.

*   A suite at `time`: the program takes it from an earlier state, as step 1 above says. When the earlier states do not have it either, the run ends with an error.
*   A suite of another state: the program skips it. The run ends with an error when that state is new, first had a wanted package, and shows it in no other suite.
*   A Debian package of a new state: the program asks the archive when it first had the package. When that was in the last 24 hours, the run ends with an error.
*   Any other package: it is a gap, `not_in_archive`.

After such an error, the same request can go on later.

In a state other than the one of `time`, the program also skips a suite with an unknown signer.

## The shelf

```text
<FOLDER>/lock
<FOLDER>/c-41d0/request
<FOLDER>/c-41d0/report
<FOLDER>/c-41d0/<archive>/<time>/dists/<suite>/InRelease
<FOLDER>/c-41d0/<archive>/<time>/dists/<suite>/<component>/binary-<arch>/by-hash/SHA256/<sum>
<FOLDER>/c-41d0/<archive>/<time>/pool/...
```

Each `<archive>/<time>` folder is an APT archive, and APT checks its signatures again. A shelf holds the packages of the request only, while its lists name every package of the archive. So an installer must ask APT for the version of the report, such as `libc6=2.41-12+deb13u6`. The installer needs an entry in `sources.list` for each state that holds one of its packages, with `check-valid-until=no`.

A shelf is whole when it has a `report`. The same request again gives that report, and the program asks the archives nothing. After an error or a stop, the same request goes on from the files that are there. Another request for the same copy empties the shelf first. One run at a time uses the folder. The kernel frees the lock when a run ends, also after a crash.

## The unit

systemd starts one instance for each connection to `/run/seawall-copy-fetch.sock`. Only root can connect. The service has a user of its own and can write only to `/var/lib/seawall-copy-fetch`. It cannot see the folders of Seawall's keys, and it cannot connect to a private address. A run ends after one hour.

`seawall init` and the install guide do not install these files yet:

*   [packaging/seawall-copy-fetch.socket](../../packaging/seawall-copy-fetch.socket): the socket.
*   [packaging/seawall-copy-fetch@.service](../../packaging/seawall-copy-fetch@.service): the service. Its comments give the reason for each limit.
*   [packaging/sysusers-copy.conf](../../packaging/sysusers-copy.conf): the user of the service.

To read what the archives were asked, run `journalctl -u 'seawall-copy-fetch@*'`.

## Files

*   [Cargo.toml](Cargo.toml): the crate and its binary.
*   [src/main.rs](src/main.rs): the arguments, the input and the output.
*   [src/lib.rs](src/lib.rs): `answer`, which does one request.
*   [src/request.rs](src/request.rs): the reader of the request.
*   [src/keys.rs](src/keys.rs): the built-in keys.
*   [src/openpgp.rs](src/openpgp.rs): the check of a signed list.
*   [src/lists.rs](src/lists.rs): the readers of the lists and of the answers of the Debian archive.
*   [src/search.rs](src/search.rs): the search and the downloads.
*   [src/web.rs](src/web.rs): the one function that sends a request.
*   [src/shelf.rs](src/shelf.rs): the files of a shelf and the lock.
*   [src/sandbox.rs](src/sandbox.rs): the check of `/run` for `--service`.
*   [tests/openpgp_tests.rs](tests/openpgp_tests.rs): signed lists, a published one and those of a test key.
*   [tests/reader_tests.rs](tests/reader_tests.rs): the readers, also on generated input.
*   [tests/search_tests.rs](tests/search_tests.rs): the search and the shelf against a stand-in for the archives.
*   [tests/support/mod.rs](tests/support/mod.rs): the stand-in and the test key.
*   `tests/fixtures/`: the published list.

## Test

Run the tests from the repository root. They use no network:

```sh
cargo test -p copy-fetch --locked
```

The range case `copy-shelf` runs the program against the real archives. [crates/range-test/README.md](../range-test/README.md) describes it.
