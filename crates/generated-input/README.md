# crates/generated-input

This crate tests a reader of server text with inputs that no person wrote. The crates with such readers use it in their tests only, so nothing of it is in the helper or in a program. [CONTRIBUTING.md](../../CONTRIBUTING.md), "Add a reader", says how to use it. It implements a part of "Testing" of [docs/designs/check_library.md](../../docs/designs/check_library.md).

## What a call checks

`read` calls the reader twice on one input. The test fails when the reader panics, or when the two results differ.

A call ends the whole test program with exit code 3 when it goes over one of these limits:

*   30 seconds of processor time of the thread that calls the reader. The load of the machine does not count. `read` checks this limit when the reader returns.
*   256 MiB of memory.
*   10 minutes on the clock, for a reader that never returns. A test has no other way to stop one.

The error stream then names the reader and holds the input.

`check` runs a property over many inputs with [proptest](https://docs.rs/proptest). When the property fails, it looks for the smallest input that still fails and prints it. The seed is fixed, so each run gives the same inputs. No run writes a file.

| Variable | Replaces |
| --- | --- |
| `PROPTEST_CASES` | The number of inputs of each property |
| `PROPTEST_RNG_SEED` | The seed |

## Files

*   [src/lib.rs](src/lib.rs): `check`, `config` with the seed and the two variables, and `seeds`, which reads the texts of a fixture folder. `child` runs one ignored test as a program of its own, with a time limit.
*   [src/edits.rs](src/edits.rs): `edited`, which changes a text in a few places: lines go, come twice or change places, and words and characters change.
*   [src/limits.rs](src/limits.rs): `read`, `read_within` with other limits, the processor time of each call, and the thread that ends a call that never returns.
*   [src/memory.rs](src/memory.rs): the allocator that counts the memory of each thread. It is the only unsafe code of the crate.
*   [tests/harness_tests.rs](tests/harness_tests.rs): a property that fails, the fixed seed, the two variables, and readers that never return, use too much processor time, hold too much memory or give two results.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p generated-input --locked
```
