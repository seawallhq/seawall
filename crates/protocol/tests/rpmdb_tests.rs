//! The reader of the RPM database: on files of the real SQLite, on built files whose right rows are
//! known, on each form that it refuses, at its limits, and on built files with random edits.
//!
//! `fixtures/rpmdb/made.sqlite` and its log come from SQLite 3.55.0, with made-up packages. The log
//! holds the frames of three commits, then the right frames of a transaction that was rolled back, then
//! frames from before a restart of the log. `python3` made them with these lines:
//!
//! ```python
//! import shutil, sqlite3
//! c = sqlite3.connect("x.db", isolation_level=None)
//! c.execute("pragma journal_mode=wal")
//! c.execute("pragma wal_autocheckpoint=0")
//! c.execute("CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)")
//! insert = "insert into Packages(blob) values(?)"
//! c.executemany(insert, [(bytes([i]) * n,) for i, n in enumerate([1, 4055, 4056, 4057, 4058, 9000] + [3000] * 6, 1)])
//! c.execute("pragma wal_checkpoint(restart)")
//! c.execute(insert, (b"new" * 3000,))
//! c.execute("update Packages set blob=? where hnum=3", (b"changed" * 600,))
//! c.execute("delete from Packages where hnum=5")
//! c.execute("pragma cache_size=1")
//! c.execute("begin")
//! c.execute("update Packages set blob=zeroblob(3000) where hnum between 7 and 12")
//! c.execute("rollback")
//! shutil.copy("x.db", "made.sqlite")
//! shutil.copy("x.db-wal", "made.sqlite-wal")
//! ```
//!
//! The small cache makes SQLite write the changed pages to the log before the rollback. Each page must
//! go there only once, because SQLite leaves wrong checksums behind a frame that it writes again.

use generated_input::proptest::collection::vec;
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::{Index, select};
use generated_input::{check, read};
use protocol::parse::ParseError;
use protocol::parse::rpmdb::{MAX_LOG, MAX_MAIN, MAX_PACKAGES, MAX_ROW, packages};

#[path = "support/rpmdb_file.rs"]
mod rpmdb_file;

use rpmdb_file::*;

/// The inputs of each property.
const CASES: u32 = 256;

fn blocks(main: &[u8], log: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    packages(main, log, |block| Ok(block.to_vec()))
}

/// The lengths, so that a failure prints no block.
fn count(main: &[u8], log: &[u8]) -> Result<usize, &'static str> {
    packages(main, log, |_| Ok(())).map_or_else(|e| Err(e.0), |found| Ok(found.len()))
}

#[test]
fn the_log_of_sqlite() {
    let main = include_bytes!("fixtures/rpmdb/made.sqlite");
    let log = include_bytes!("fixtures/rpmdb/made.sqlite-wal");
    let mut want: Vec<Vec<u8>> = [1, 4055, 4056, 4057, 4058, 9000]
        .into_iter()
        .chain([3000; 6])
        .zip(1..)
        .map(|(len, byte)| vec![byte; len])
        .collect();
    want.push(b"new".repeat(3000));
    want[2] = b"changed".repeat(600);
    want.remove(4);
    assert!(blocks(main, log) == Ok(want));
}

/// A block whose bytes tell its row, its version and each place in it.
fn block(row: u64, version: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i ^ (i >> 8)) as u8 ^ (row as u8).wrapping_mul(29) ^ version.wrapping_mul(101))
        .collect()
}

/// The sizes of a row at which its split between the leaf and the chain changes.
const EDGES: [usize; 6] = [4061, 4581, 8153, 8673, 12245, 12765];

/// Rows with rising numbers.
fn built_rows() -> impl Strategy<Value = Vec<(u64, usize)>> {
    let len = prop_oneof![
        2 => 0..300_usize,
        3 => (select(&EDGES[..]), 0..12_usize).prop_map(|(edge, more)| edge - 9 + more),
    ];
    vec((1..200_u64, len), 1..12).prop_map(|rows| {
        let mut number = 0;
        let numbered = rows.into_iter().map(|(gap, len)| {
            number += gap;
            (number, len)
        });
        numbered.collect()
    })
}

/// What stands in the log behind the last commit.
#[derive(Debug, Clone, Copy)]
enum Behind {
    Nothing,
    /// A commit with only its checksum wrong.
    WrongChecksum,
    /// A commit with only its salts wrong.
    WrongSalts,
    /// A frame with no commit after it.
    NoCommit,
}

#[test]
fn built_databases() {
    let behind = select(vec![
        Behind::Nothing,
        Behind::WrongChecksum,
        Behind::WrongSalts,
        Behind::NoCommit,
    ]);
    let states = vec((built_rows(), 1..6_usize, any::<bool>()), 1..4);
    check(
        CASES,
        (states, behind, any::<bool>()),
        |(states, behind, is_big)| {
            let built: Vec<(Pages, Vec<Vec<u8>>)> = (0..)
                .zip(&states)
                .map(|(version, (rows, fan, below))| {
                    let blocks: Vec<_> = rows
                        .iter()
                        .map(|(n, len)| block(*n, version, *len))
                        .collect();
                    let rows: Vec<_> = rows
                        .iter()
                        .zip(&blocks)
                        .map(|((n, _), block)| (*n, package(block)))
                        .collect();
                    let mut pages = database(&rows, *fan);
                    pages.set_schema(&schema(), *below);
                    // Each commit counts the changes.
                    set(pages.page(1), 24, &[0, 0, 1, version]);
                    set(pages.page(1), 92, &[0, 0, 1, version]);
                    (pages, blocks)
                })
                .collect();
            let mut log = Log::new([7; 8], is_big);
            for pair in built.windows(2) {
                log.commit(&pair[0].0, &pair[1].0);
            }
            let (first, (last, want)) = (&built[0].0, &built[built.len() - 1]);
            let end = log.bytes.len();
            let other = database(&[(1, package(b"wrong"))], 1);
            match behind {
                Behind::Nothing if built.len() == 1 => log.bytes.clear(),
                Behind::Nothing => {}
                Behind::NoCommit => log.frame(ROOT, &other.0[1], 0),
                Behind::WrongChecksum | Behind::WrongSalts => {
                    log.frame(ROOT, &other.0[1], last.0.len() as u32);
                    let at = if matches!(behind, Behind::WrongSalts) {
                        end + 8
                    } else {
                        end + 16
                    };
                    log.bytes[at] ^= 1;
                }
            }
            prop_assert!(blocks(&first.bytes(), &log.bytes).as_ref() == Ok(want));
            Ok(())
        },
    );
}

/// Three rows on the root: 1 is short, 2 has a chain of two pages, 3 is short.
fn small() -> Pages {
    let rows = [(1, 5), (2, 9000), (3, 5)].map(|(n, len)| (n, package(&block(n, 0, len))));
    database(&rows, 10)
}

/// The number of the first page of the chain of row 2 of [`small`].
const CHAIN: u32 = 3;

/// The main file of [`small`] after a change, with an empty log.
fn changed(change: impl FnOnce(&mut Pages)) -> (Vec<u8>, Vec<u8>) {
    let mut pages = small();
    change(&mut pages);
    (pages.bytes(), Vec::new())
}

/// The main file of [`small`], and a log with one commit after a change of the log.
fn with_log(change: impl FnOnce(&mut Vec<u8>)) -> (Vec<u8>, Vec<u8>) {
    let mut log = Log::new([7; 8], false);
    log.commit(&small(), &database(&[(1, package(b"new"))], 1));
    change(&mut log.bytes);
    (small().bytes(), log.bytes)
}

/// A database whose table has these rows.
fn rows(rows: &[(u64, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
    (database(rows, 10).bytes(), Vec::new())
}

/// A database with this schema.
fn entries(entries: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    changed(|pages| pages.set_schema(entries, false))
}

/// A tree with `depth` pages from the root to its deepest leaf. Each interior page has a leaf at its
/// left side.
fn deep(depth: usize) -> Vec<u8> {
    let mut pages = Pages(vec![vec![0; PAGE]; 2]);
    let row = |n: usize| [(n as u64, package(b"deep"))];
    let mut below = pages.leaf(0, &row(depth));
    for level in (1..depth).rev() {
        let leaf = pages.leaf(0, &row(level));
        let (leaf, right) = (pages.add(leaf), pages.add(below));
        below = interior(0, &[(leaf, level as u64), (right, 0)]);
    }
    *pages.page(ROOT) = below;
    pages.set_schema(&schema(), false);
    pages.bytes()
}

/// Each form has one fault, and its reason is that of the rule for it.
#[test]
fn forms_that_are_not_sure() {
    const TWICE: &str = "a page of the RPM database is used twice";
    const RANGE: &str = "a page number of the RPM database is out of range";
    const TYPE: &str = "a page of the RPM database has an unexpected type";
    const CUT: &str = "the RPM database is cut";
    const LOG_CUT: &str = "the log of the RPM database is cut";
    const RISE: &str = "the row numbers of the RPM database do not rise";
    const NUMBER: &str = "a row number of the RPM database is out of range";
    const COLUMNS: &str = "a row of the RPM database has an unexpected number of columns";
    const NOT_A_TABLE: &str = "Packages of the RPM database is not a table";
    let short = || package(b"short");
    let table = || entry("table", "Packages", ROOT);

    assert_eq!(count(&small().bytes(), &[]), Ok(3));
    let (main, log) = with_log(|_| {});
    assert_eq!(count(&main, &log), Ok(1));
    assert_eq!(count(&deep(20), &[]), Ok(20));

    for (name, (main, log), reason) in [
        (
            "a page that points to itself",
            changed(|pages| *pages.page(ROOT) = interior(0, &[(ROOT, 1), (CHAIN, 2)])),
            TWICE,
        ),
        (
            "a chain that loops",
            changed(|pages| set(pages.page(CHAIN), 0, &CHAIN.to_be_bytes())),
            TWICE,
        ),
        (
            "a chain that goes on after its row",
            changed(|pages| {
                let more = pages.add(vec![0; PAGE]);
                set(pages.page(CHAIN + 1), 0, &more.to_be_bytes());
                pages.set_size();
            }),
            "an overflow chain of the RPM database does not end",
        ),
        (
            "a chain that ends early",
            changed(|pages| set(pages.page(CHAIN), 0, &[0; 4])),
            "an overflow chain of the RPM database ends early",
        ),
        (
            "two rows with one number",
            rows(&[(1, short()), (1, short())]),
            RISE,
        ),
        ("rows that fall", rows(&[(2, short()), (1, short())]), RISE),
        ("row number 0", rows(&[(0, short())]), NUMBER),
        ("row number 4294967296", rows(&[(1 << 32, short())]), NUMBER),
        (
            "a second Packages",
            entries(&[table(), entry("table", "PACKAGES", CHAIN)]),
            "the RPM database has two entries with the name Packages",
        ),
        (
            "no Packages",
            entries(&[entry("table", "Other", ROOT)]),
            "the RPM database has no table Packages",
        ),
        (
            "a view with the name Packages",
            entries(&[entry("view", "Packages", ROOT)]),
            NOT_A_TABLE,
        ),
        (
            "a main file that is cut inside a page",
            (small().bytes()[..3 * PAGE + 7].to_vec(), Vec::new()),
            CUT,
        ),
        (
            "a main file that is cut between two pages",
            (small().bytes()[..3 * PAGE].to_vec(), Vec::new()),
            CUT,
        ),
        (
            "a cut main file with a commit in the log",
            {
                let mut after = small();
                set(after.page(1), 24, &[1]);
                let mut log = Log::new([7; 8], false);
                log.commit(&small(), &after);
                (small().bytes()[..3 * PAGE].to_vec(), log.bytes)
            },
            "a page of the RPM database is missing",
        ),
        (
            "a page behind the last commit that the main file still holds",
            {
                let mut log = Log::new([7; 8], false);
                log.frame(1, &small().0[0], CHAIN);
                (small().bytes(), log.bytes)
            },
            RANGE,
        ),
        (
            "reserved bytes",
            changed(|pages| pages.page(1)[20] = 32),
            "the RPM database has reserved bytes in its pages",
        ),
        (
            "a change counter that differs",
            changed(|pages| pages.page(1)[27] ^= 1),
            "the RPM database has an old number of pages",
        ),
        (
            "a log that is cut in a frame",
            with_log(|log| log.truncate(log.len() - 1)),
            LOG_CUT,
        ),
        (
            "a log with a wrong checksum in its header",
            with_log(|log| log[24] ^= 1),
            "the log of the RPM database has a wrong checksum",
        ),
        (
            "a log of another version",
            with_log(|log| {
                log[7] ^= 1;
                repair(log);
            }),
            "the log of the RPM database has an unexpected version",
        ),
        (
            "a log with pages of 8192 bytes",
            with_log(|log| {
                set(log, 8, &8192_u32.to_be_bytes());
                repair(log);
            }),
            "the log of the RPM database has an unexpected page size",
        ),
        (
            "an index page as root",
            changed(|pages| pages.page(ROOT)[0] = 10),
            TYPE,
        ),
        (
            "a tree that is too deep",
            (deep(21), Vec::new()),
            "a table of the RPM database is too deep",
        ),
        (
            "an empty table",
            rows(&[]),
            "the RPM database has no packages",
        ),
        (
            "an empty page",
            changed(|pages| {
                let (leaf, empty) = (pages.0[1].clone(), pages.leaf(0, &[]));
                let (leaf, empty) = (pages.add(leaf), pages.add(empty));
                *pages.page(ROOT) = interior(0, &[(leaf, 3), (empty, 4)]);
                pages.set_size();
            }),
            "a page of the RPM database is empty",
        ),
        (
            "a third column",
            rows(&[(
                1,
                record(&[Column::Null, Column::Blob(b"block"), Column::Null]),
            )]),
            COLUMNS,
        ),
        (
            "a text in place of the block",
            rows(&[(1, record(&[Column::Null, Column::Text("text")]))]),
            "a row of the table Packages is not a number and a header block",
        ),
        (
            "pages of 8192 bytes",
            changed(|pages| pages.page(1)[16] = 0x20),
            "the RPM database has an unexpected page size",
        ),
        (
            "journal mode 1",
            changed(|pages| set(pages.page(1), 18, &[1, 1])),
            "the RPM database has an unexpected journal mode",
        ),
        (
            "a cell pointer outside its page",
            changed(|pages| set(pages.page(ROOT), 8, &[0x10, 0])),
            "a cell of the RPM database is outside its page",
        ),
        (
            "no SQLite file",
            (vec![0; 2 * PAGE], Vec::new()),
            "the RPM database is not a SQLite file",
        ),
    ] {
        assert_eq!(count(&main, &log), Err(reason), "{name}");
    }
}

#[test]
fn limits() {
    // The free pages behind the last one that the header names.
    let mut main = small().bytes();
    main.resize(MAX_MAIN, 0);
    assert_eq!(count(&main, &[]), Ok(3));
    main.push(0);
    assert_eq!(
        count(&main, &[]),
        Err("the RPM database is too large"),
        "the main file"
    );
    drop(main);

    // The limit is no whole number of frames, so a log of that size has another fault.
    let (main, mut log) = with_log(|_| {});
    log.resize(MAX_LOG, 0);
    assert_eq!(
        count(&main, &log),
        Err("the log of the RPM database is cut")
    );
    log.push(0);
    assert_eq!(
        count(&main, &log),
        Err("the log of the RPM database is too large")
    );
    log.truncate(32 + (MAX_LOG - 32) / FRAME * FRAME);
    assert_eq!(count(&main, &log), Ok(1));

    // The record has 1 byte for its size, 1 for the row number and 4 for the kind of the block.
    let row = |len: usize| package(&vec![1; len - 6]);
    assert_eq!(row(MAX_ROW).len(), MAX_ROW);
    for (len, want) in [
        (MAX_ROW, Ok(1)),
        (MAX_ROW + 1, Err("a row of the RPM database is too large")),
    ] {
        assert_eq!(count(&database(&[(1, row(len))], 1).bytes(), &[]), want);
    }

    let rows: Vec<_> = (1..=MAX_PACKAGES as u64 + 1)
        .map(|n| (n, package(b"x")))
        .collect();
    for (rows, want) in [
        (&rows[..MAX_PACKAGES], Ok(MAX_PACKAGES)),
        (&rows[..], Err("the RPM database has too many packages")),
    ] {
        assert_eq!(count(&database(rows, 100).bytes(), &[]), want);
    }
}

/// One change of a built file.
#[derive(Debug, Clone)]
struct Edit {
    in_log: bool,
    page: Index,
    /// The place in the page, or in the frame of the log.
    at: usize,
    bytes: Vec<u8>,
}

fn edit() -> impl Strategy<Value = Edit> {
    // Most bytes of a page are blocks, so the places of the format come up more often.
    let at = prop_oneof![3 => 0..60_usize, 2 => 100..140_usize, 1 => 0..PAGE];
    let bytes = prop_oneof![
        2 => (0..12_u32).prop_map(|n| n.to_be_bytes().to_vec()),
        2 => select(vec![0, 1, 5, 13, 0x7f, 0x80, 0xff]).prop_map(|byte| vec![byte]),
        1 => vec(any::<u8>(), 1..9),
    ];
    let place = (any::<bool>(), any::<Index>(), at, bytes);
    place.prop_map(|(in_log, page, at, bytes)| Edit {
        in_log,
        page,
        at,
        bytes,
    })
}

#[test]
fn edited_databases() {
    let rows = |version: u8| -> Vec<_> {
        let lens = [5, 9000, 40, 4100, 700, 3000, 13000, 1];
        (1..)
            .zip(lens)
            .map(|(n, len)| (n, package(&block(n, version, len))))
            .collect()
    };
    let (before, after) = (database(&rows(0), 2), database(&rows(1), 3));
    let main = before.bytes();
    let mut log = Log::new([7; 8], false);
    log.commit(&before, &after);
    let inputs = (vec(edit(), 1..6), any::<bool>(), any::<bool>());
    check(CASES, inputs, |(edits, is_repaired, has_log)| {
        let input = format!("{edits:?}, repaired {is_repaired}, with the log {has_log}");
        let mut main = main.clone();
        let mut log = if has_log {
            log.bytes.clone()
        } else {
            Vec::new()
        };
        for edit in edits {
            let (file, start, size) = if edit.in_log && has_log {
                (&mut log, 32, FRAME)
            } else {
                (&mut main, 0, PAGE)
            };
            let at = start + edit.page.index((file.len() - start) / size) * size + edit.at;
            let end = file.len().min(at + edit.bytes.len());
            file[at..end].copy_from_slice(&edit.bytes[..end - at]);
        }
        if is_repaired {
            repair(&mut log);
        }
        // The rows are of no interest here, only that two reads give the same.
        let _ = read("rpmdb", &input, || blocks(&main, &log));
        Ok(())
    });
}
