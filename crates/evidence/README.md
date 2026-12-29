# crates/evidence

This crate is the library of the record: it writes record lines, reads them back and verifies the chain of fingerprints. It also follows a record while the gateway writes it. It implements "Record" and "3. `crates/evidence/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md). The format is in [docs/evidence-schema.md](../../docs/evidence-schema.md).

## Files

*   [src/lib.rs](src/lib.rs): the entry point, with `read_all`, `record_files`, `verify_chain` and `read_chain`, which checks the chain and reads the lines in one pass. `Snapshot` fixes the end of the record, so a read can go on while the writer appends.
*   [src/event.rs](src/event.rs): the versions, the kinds and the states of each version, the reasons of version 2 and the key order of a line.
*   [src/writer.rs](src/writer.rs): `Writer::open` and `Writer::append`, which write, flush and start a new file by size. `Writer::check` refuses another record at the path and a next record file that another program made. `Writer::check_for_read` does the same for a caller that only reads. `open_folder` and `Writer::open_in` are for a caller that locks the folder first. The lock and the writer then belong to the same folder.
*   [src/audit.rs](src/audit.rs): the check of a folder made for an auditor, and the form of its file list.
*   [src/follow.rs](src/follow.rs): `Follower`, for a program that only reads. It checks the files side by side, looks for new lines, and reads a part of the record again. It also reads a broken record up to its first break. "Following the record" in the design gives the rules.
*   [tests/audit_tests.rs](tests/audit_tests.rs): writes the sample audit folder, and checks it and changed copies of it.
*   [tests/chain_tests.rs](tests/chain_tests.rs): an edited line, a removed line, swapped lines, a chain across two files, the version of each line, the five fixed samples and `read_chain` against `read_all` and `verify_chain`. A snapshot ends at its last line after more appends. Another folder or file in the place of the record gets no line.
*   [tests/follow_tests.rs](tests/follow_tests.rs): files checked side by side against `verify_chain`, and parts that are read again. The tests of a record that changes are in [crates/web](../web/README.md).
*   [tests/sample/v1/](tests/sample/v1/): the frozen version 1 sample, a record of seven lines in two files, and its last fingerprint in `last-fingerprint`.
*   [tests/sample/mixed/](tests/sample/mixed/): the frozen mixed sample, the version 1 sample continued with version 2 lines, and its last fingerprint.
*   [tests/sample/v3/](tests/sample/v3/): the frozen version 3 sample, the mixed sample continued with version 3 lines, and its last fingerprint.
*   [tests/sample/v4/](tests/sample/v4/): the frozen version 4 sample, the version 3 sample continued with version 4 lines, and its last fingerprint.
*   [tests/sample/v5/](tests/sample/v5/): the version 5 sample, the version 4 sample continued with version 5 lines, and its last fingerprint.
*   [tests/sample/audit/](tests/sample/audit/): the sample audit folder in `export/`, and the last fingerprint of its record.

Each line is checked under its own version. The gateway writes new lines as version 5. The writer goes on from a record whose last line has any version from 1 to 5. The reader accepts a `v` from 1 to 5 that is never lower than the `v` of the line before it. It checks each line's kind and state under the rules of the line's version.

The gateway is the only writer of the record. The command line reads it.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p evidence --locked
```

`scripts/tests/test_verify_chain.sh` runs `scripts/verify_chain.py` on the same five samples and on the record of the sample audit folder. With the sample tests of this crate, it shows that the crate and the Python verifier agree byte for byte.
