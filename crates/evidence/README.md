# crates/evidence

This crate is the library of the record: it writes record lines, reads them back and verifies the chain of fingerprints. It implements "Record" and "3. `crates/evidence/`" of [docs/designs/seawall.md](../../docs/designs/seawall.md). The format is in [docs/evidence-schema.md](../../docs/evidence-schema.md).

## Files

*   [src/lib.rs](src/lib.rs): the entry point, with `read_all`, `record_files`, `verify_chain` and `read_chain`, which checks the chain and reads the lines in one pass.
*   [src/event.rs](src/event.rs): the kinds, the states and the key order of a line.
*   [src/writer.rs](src/writer.rs): `Writer::open` and `Writer::append`, which write, flush and start a new file by size.
*   [tests/chain_tests.rs](tests/chain_tests.rs): an edited line, a removed line, swapped lines, a chain across two files, the fixed sample and `read_chain` against `read_all` and `verify_chain`.
*   [tests/sample/](tests/sample/): the fixed sample, a record of seven lines in two files, and its last fingerprint in `last-fingerprint`.

The gateway is the only writer of the record. The command line reads it.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p evidence --locked
```

`scripts/tests/test_verify_chain.sh` runs `scripts/verify_chain.py` on the same sample. With the sample test of this crate, it shows that the crate and the Python verifier agree byte for byte.
