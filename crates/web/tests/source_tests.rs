//! Tests of the source: a record that changes while a program follows it, and the first load.

use crate::support;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use evidence::{
    Event, Kind, State, Writer, ZERO_FINGERPRINT, fingerprint, record_files, verify_chain,
};
use protocol::plan_block::parse_utc;
use serde_json::json;
use support::{
    LOGIN, ROOT, TempDir, append, complete, event, identity, one_pass, plan, planned, result, run,
};
use web::{Answer, Before, Fold, PlanState, Source, Trouble, Word};

const TIME: &str = "2026-12-20T12:00:00Z";
/// Each file of these records has a few lines.
const FILE_BYTES: u64 = 2500;

fn now() -> u64 {
    parse_utc(TIME).unwrap() + 60
}

/// Advances until there is nothing more to do at once.
fn settle(source: &mut Source) {
    while source.advance(now()) {}
}

/// The word for a server with the profile `strict`, or `None` while it is not read yet.
fn word_of(source: &Source, server: &str) -> Option<Word> {
    match source
        .view()
        .unwrap()
        .fold
        .server(server, "strict", &identity(server), now())
    {
        Answer::Known(server) => Some(server.word),
        Answer::NotReadYet => None,
    }
}

fn word(source: &Source) -> Option<Word> {
    word_of(source, "web-1")
}

fn trouble(source: &Source) -> Trouble {
    source.view().unwrap_err().clone()
}

/// A record with a finding in its last complete run, a source that has read it, and the writer.
struct Followed {
    tmp: TempDir,
    dir: PathBuf,
    writer: Writer,
    source: Source,
}

impl Followed {
    fn new() -> Followed {
        let tmp = TempDir::new();
        let dir = tmp.record();
        let mut writer = Writer::open(&dir, FILE_BYTES).unwrap();
        for corr in ["r1", "r2", "r3"] {
            append(
                &mut writer,
                &complete(TIME, corr, "web-1", &[(LOGIN, "clean"), (ROOT, "clean")]),
            );
        }
        append(
            &mut writer,
            &complete(TIME, "r4", "web-1", &[(LOGIN, "finding"), (ROOT, "clean")]),
        );
        let mut source = Source::open(&dir);
        settle(&mut source);
        assert_eq!(word(&source), Some(Word::Problem));
        assert!(source.view().unwrap().whole);
        assert!(files(&dir).len() > 2);
        Followed {
            tmp,
            dir,
            writer,
            source,
        }
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    record_files(dir).unwrap()
}

fn last_file(dir: &Path) -> PathBuf {
    files(dir).pop().unwrap()
}

/// The number of files that one step of a source reads side by side.
fn at_once() -> usize {
    thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 8))
}

/// A record with 40 lines older than 30 days and 20 recent ones, each in a file of its own. So the
/// first load has several steps before the first view, and several after it.
fn old_and_recent(dir: &Path) {
    let mut writer = Writer::open(dir, 1).unwrap();
    for (time, corr, checks) in [("2026-10-01T12:00:00Z", "r1", 38), (TIME, "r2", 18)] {
        let ids: Vec<String> = (0..checks).map(|n| format!("c-{n:02}")).collect();
        let checks: Vec<(&str, &str)> = ids.iter().map(|id| (id.as_str(), "clean")).collect();
        append(&mut writer, &complete(time, corr, "web-1", &checks));
    }
    assert_eq!(files(dir).len(), 60);
}

/// Everything that a caller sees.
type Seen = Result<(bool, u64, u64, Option<u64>, Fold), Trouble>;

fn seen(source: &Source) -> Seen {
    match source.view() {
        Ok(v) => Ok((v.whole, v.checked, v.total, v.taken_back, v.fold.clone())),
        Err(trouble) => Err(trouble.clone()),
    }
}

/// Changes a line of a file at the same length and puts the mtime back.
fn edit(path: &Path, line: usize) {
    // Some kernels give two writes in one short tick the same ctime.
    thread::sleep(Duration::from_millis(20));
    let mtime = fs::metadata(path).unwrap().modified().unwrap();
    let text = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    lines[line] = lines[line].replace("inst-1", "inst-2");
    let edited = lines.concat();
    assert!(edited.len() == text.len() && edited != text);
    // In place, so the inode stays.
    let mut file = OpenOptions::new().write(true).open(path).unwrap();
    file.write_all(edited.as_bytes()).unwrap();
    file.set_modified(mtime).unwrap();
}

/// Cuts this many lines from the end of a file.
fn cut(path: &Path, count: usize) {
    let text = fs::read_to_string(path).unwrap();
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let keep: usize = lines[..lines.len() - count].iter().map(|l| l.len()).sum();
    let file = OpenOptions::new().write(true).open(path).unwrap();
    file.set_len(keep as u64).unwrap();
}

fn seq_of_first_line(path: &Path) -> u64 {
    let text = fs::read_to_string(path).unwrap();
    let line: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    line["seq"].as_u64().unwrap()
}

/// T7a. The fault that only this test finds: a state from a record with an edited line.
#[test]
fn a_line_changed_at_the_same_length_hides_every_state() {
    for (older, by_lines, half_a_line) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        // The file also grows, and has no new line.
        (false, false, true),
    ] {
        let Followed {
            tmp: _tmp,
            dir,
            mut writer,
            mut source,
        } = Followed::new();
        // The last file has two lines at least, so its first line is not the newest one.
        while fs::read_to_string(last_file(&dir)).unwrap().lines().count() < 2 {
            let line = result(TIME, "check", "none", "web-1", LOGIN, "clean");
            append(&mut writer, &[line]);
        }
        settle(&mut source);
        let path = if older {
            files(&dir).swap_remove(0)
        } else {
            last_file(&dir)
        };
        let seq = seq_of_first_line(&path);
        assert_eq!(source.lines(seq, seq).unwrap().len(), 1);
        edit(&path, 0);
        if half_a_line {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(b"{\"v\":4,").unwrap();
        }
        if by_lines {
            assert_eq!(source.lines(seq, seq), Err(Trouble::Reading));
            assert_eq!(trouble(&source), Trouble::Reading);
        }
        settle(&mut source);
        assert!(
            matches!(trouble(&source), Trouble::Broken { .. }),
            "older {older}, by lines {by_lines}, half a line {half_a_line}: {:?}",
            source.view()
        );
    }
}

/// T7a, for lines that somebody chained again: each line fits, and they are not those that were
/// checked.
#[test]
fn lines_that_were_chained_again_are_lost() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut writer = Writer::open(&dir, 1 << 20).unwrap();
    append(
        &mut writer,
        &complete(TIME, "r1", "web-1", &[(LOGIN, "finding")]),
    );
    let mut source = Source::open(&dir);
    settle(&mut source);
    let path = last_file(&dir);
    let len = fs::metadata(&path).unwrap().len();
    // The file stays the same one, with the same length.
    fs::write(&path, b"").unwrap();
    let mut events = complete(TIME, "r1", "web-1", &[(LOGIN, "finding")]);
    events[1].installation = "inst-2".into();
    append(&mut Writer::open(&dir, 1 << 20).unwrap(), &events);
    assert_eq!(fs::metadata(&path).unwrap().len(), len);
    settle(&mut source);
    assert!(matches!(trouble(&source), Trouble::Lost { seq: 3, .. }));
}

/// T7b. The fault that only this test finds: lines are lost and nobody sees it.
#[test]
fn lines_cut_at_a_line_end_are_lost() {
    // Two lines at once, and then the last line twice with no new line between. A check between the
    // two keeps the note and what is settled.
    for (at_once, check) in [(true, false), (false, false), (false, true)] {
        let tmp = TempDir::new();
        let dir = tmp.record();
        let mut writer = Writer::open(&dir, 1 << 20).unwrap();
        let seq = append(
            &mut writer,
            &complete(TIME, "r1", "web-1", &[(LOGIN, "clean"), (ROOT, "clean")]),
        );
        let mut source = Source::open(&dir);
        settle(&mut source);
        let lost = if at_once {
            cut(&last_file(&dir), 2);
            seq
        } else {
            // The gateway can take back one line. The line before it had a line after it.
            cut(&last_file(&dir), 1);
            settle(&mut source);
            assert_eq!(source.view().unwrap().taken_back, Some(seq));
            if check {
                source.check_again();
                settle(&mut source);
                assert_eq!(source.view().unwrap().taken_back, Some(seq));
            }
            cut(&last_file(&dir), 1);
            seq - 1
        };
        settle(&mut source);
        assert!(matches!(trouble(&source), Trouble::Lost { seq, .. } if seq == lost));
    }
}

/// Removes the last line as the gateway does: the file goes when it was the only line.
fn take_back(dir: &Path) {
    let path = last_file(dir);
    if fs::read_to_string(&path).unwrap().lines().count() == 1 {
        fs::remove_file(path).unwrap();
    } else {
        cut(&path, 1);
    }
}

/// T7c. The fault that only this test finds: a foreign record passes, or a restored copy gives an
/// alarm.
#[test]
fn a_replaced_record_is_lost_and_a_copy_is_not() {
    let mut r = Followed::new();
    let aside = r.tmp.0.join("aside");
    fs::rename(&r.dir, &aside).unwrap();
    fs::create_dir(&r.dir).unwrap();
    for path in files(&aside) {
        fs::copy(&path, r.dir.join(path.file_name().unwrap())).unwrap();
    }
    assert!(r.source.advance(now()));
    assert_eq!(trouble(&r.source), Trouble::Reading);
    settle(&mut r.source);
    assert_eq!(word(&r.source), Some(Word::Problem));
    assert_eq!(r.source.view().unwrap().taken_back, None);

    fs::rename(&r.dir, r.tmp.0.join("copy")).unwrap();
    let mut other = Writer::open(&r.dir, FILE_BYTES).unwrap();
    for corr in ["o1", "o2", "o3", "o4", "o5"] {
        append(
            &mut other,
            &complete(TIME, corr, "web-1", &[(LOGIN, "clean"), (ROOT, "clean")]),
        );
    }
    settle(&mut r.source);
    assert!(matches!(trouble(&r.source), Trouble::Lost { .. }));

    // A check does not accept the new record. A new source does.
    r.source.check_again();
    settle(&mut r.source);
    assert!(matches!(trouble(&r.source), Trouble::Lost { .. }));
    let mut source = Source::open(&r.dir);
    settle(&mut source);
    assert_eq!(source.view().unwrap().fold, &one_pass(&r.dir));
}

/// T7d. The fault that only this test finds: an alarm for a full disk, or a state without its line.
#[test]
fn a_newest_line_that_was_taken_back_gives_a_note() {
    // With this size, each line has a file of its own, so the gateway removes the file.
    for file_bytes in [1 << 20, 1] {
        for replaced in [false, true] {
            let tmp = TempDir::new();
            let dir = tmp.record();
            let mut writer = Writer::open(&dir, file_bytes).unwrap();
            append(
                &mut writer,
                &complete(TIME, "r1", "web-1", &[(LOGIN, "finding")]),
            );
            let seq = append(
                &mut writer,
                &complete(TIME, "r2", "web-1", &[(LOGIN, "clean")]),
            );
            let mut source = Source::open(&dir);
            settle(&mut source);
            assert_eq!(word(&source), Some(Word::Clean));

            // The line that goes is the `complete` line, which made the server clean.
            take_back(&dir);
            if replaced {
                let mut writer = Writer::open(&dir, file_bytes).unwrap();
                append(
                    &mut writer,
                    &[run(TIME, "check", "r2", "stopped", "strict", &["web-1"])],
                );
            }
            settle(&mut source);
            let case = format!("{file_bytes} {replaced}");
            assert_eq!(word(&source), Some(Word::Problem), "{case}");
            assert_eq!(source.view().unwrap().taken_back, Some(seq), "{case}");
            assert_eq!(source.view().unwrap().fold, &one_pass(&dir), "{case}");

            // New lines keep the note, and so does a check: nothing else shows the loss.
            let mut writer = Writer::open(&dir, file_bytes).unwrap();
            append(
                &mut writer,
                &complete(TIME, "r3", "web-1", &[(LOGIN, "clean")]),
            );
            settle(&mut source);
            assert_eq!(word(&source), Some(Word::Clean), "{case}");
            assert_eq!(source.view().unwrap().taken_back, Some(seq), "{case}");
            source.check_again();
            settle(&mut source);
            assert_eq!(source.view().unwrap().taken_back, Some(seq), "{case}");
            assert_eq!(source.view().unwrap().fold, &one_pass(&dir), "{case}");
        }
    }
    // A record of one line.
    for replaced in [false, true] {
        let tmp = TempDir::new();
        let dir = tmp.record();
        let start = |corr: &str| run(TIME, "check", corr, "started", "strict", &["web-1"]);
        append(&mut Writer::open(&dir, FILE_BYTES).unwrap(), &[start("r1")]);
        let mut source = Source::open(&dir);
        settle(&mut source);
        assert_eq!(source.view().unwrap().fold.runs().len(), 1);
        take_back(&dir);
        if replaced {
            append(&mut Writer::open(&dir, FILE_BYTES).unwrap(), &[start("r2")]);
        }
        settle(&mut source);
        let view = source.view().unwrap();
        assert_eq!(view.taken_back, Some(1), "{replaced}");
        let ids: Vec<&str> = view.fold.runs().iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, if replaced { vec!["r2"] } else { vec![] });
    }
}

/// T7d, between two reads of one read of the whole record: the gateway takes back the only line of
/// the last file, and its next line goes into the file before, which was read already.
#[test]
fn a_line_taken_back_during_a_read_of_everything_gives_no_alarm() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let line = |state| result(TIME, "check", "r1", "web-1", LOGIN, state);
    // Each line has a file of its own, and one read ends just before the last file.
    let at_once = at_once();
    let events = vec![line("clean"); at_once + 1];
    let seq = append(&mut Writer::open(&dir, 1).unwrap(), &events);
    let mut source = Source::open(&dir);
    settle(&mut source);
    source.check_again();
    assert!(source.advance(now()));
    assert_eq!(trouble(&source), Trouble::Reading);

    take_back(&dir);
    append(
        &mut Writer::open(&dir, 1 << 20).unwrap(),
        &[line("finding")],
    );
    append(&mut Writer::open(&dir, 1).unwrap(), &[line("clean")]);
    assert_eq!(files(&dir).len(), at_once + 1);
    verify_chain(&dir).unwrap();
    settle(&mut source);
    let view = source.view().unwrap();
    assert_eq!(view.taken_back, Some(seq));
    assert_eq!(view.fold, &one_pass(&dir));
}

/// T7e. The fault that only this test finds: an alarm, or a read of everything, for a normal write.
#[test]
fn half_a_line_is_not_a_line_yet() {
    let mut r = Followed::new();
    let path = last_file(&r.dir);
    let before = fs::metadata(&path).unwrap().len();
    // One more line in the same file, written by a second writer with room for it.
    let more = [run(TIME, "check", "r5", "started", "strict", &["web-1"])];
    append(&mut Writer::open(&r.dir, 1 << 20).unwrap(), &more);
    let text = fs::read(&path).unwrap();
    let (half, runs) = (before + 40, r.source.view().unwrap().fold.runs().len());
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    // One look each time: a read of everything would first hide the states.
    let look = |source: &mut Source, count: usize, what: &str| {
        assert!(!source.advance(now()), "{what}");
        assert_eq!(source.view().unwrap().fold.runs().len(), count, "{what}");
    };
    file.set_len(half).unwrap();
    look(&mut r.source, runs, "half a line");
    file.set_len(before).unwrap();
    look(&mut r.source, runs, "taken back");
    // The same between two looks: the length stays and the ctime does not.
    file.set_len(half).unwrap();
    file.set_len(before).unwrap();
    look(&mut r.source, runs, "taken back unseen");
    file.write_all(&text[before as usize..half as usize])
        .unwrap();
    look(&mut r.source, runs, "half a line again");
    file.write_all(&text[half as usize..]).unwrap();
    look(&mut r.source, runs + 1, "the rest");
    assert_eq!(r.source.view().unwrap().taken_back, None);

    // A source that starts at half a line.
    file.write_all(b"{\"v\":4,").unwrap();
    let mut source = Source::open(&r.dir);
    settle(&mut source);
    assert_eq!(source.view().unwrap().fold.runs().len(), runs + 1);
}

/// T7f. The fault that only this test finds: a state beside a broken line.
#[test]
fn a_line_that_does_not_fit_hides_every_state_until_it_is_checked_again() {
    let mut r = Followed::new();
    let path = last_file(&r.dir);
    let good = fs::metadata(&path).unwrap().len();
    let stray = result(TIME, "check", "x", "web-1", LOGIN, "clean").to_line(99, &"a".repeat(64));
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    writeln!(file, "{stray}").unwrap();
    settle(&mut r.source);
    let broken = trouble(&r.source);
    let line = fs::read_to_string(&path).unwrap().lines().count();
    assert!(
        matches!(&broken, Trouble::Broken { file, line: l, .. } if *file == path && *l == line),
        "{broken:?}"
    );
    for _ in 0..3 {
        settle(&mut r.source);
        assert_eq!(trouble(&r.source), broken);
        assert_eq!(r.source.lines(1, 1), Err(broken.clone()));
    }
    // A repair alone opens nothing. The check does.
    file.set_len(good).unwrap();
    settle(&mut r.source);
    assert_eq!(trouble(&r.source), broken);
    r.source.check_again();
    assert_eq!(trouble(&r.source), Trouble::Reading);
    settle(&mut r.source);
    assert_eq!(word(&r.source), Some(Word::Problem));

    // An error of `lines` changes nothing, so the view stays open and the next call works.
    let aside = r.tmp.0.join("aside");
    fs::rename(&r.dir, &aside).unwrap();
    assert!(matches!(r.source.lines(1, 1), Err(Trouble::Unreadable(_))));
    assert_eq!(word(&r.source), Some(Word::Problem));
    fs::rename(&aside, &r.dir).unwrap();
    assert_eq!(r.source.lines(1, 1).unwrap().len(), 1);

    fs::rename(&r.dir, &aside).unwrap();
    settle(&mut r.source);
    assert!(matches!(trouble(&r.source), Trouble::Unreadable(_)));
    assert!(matches!(r.source.lines(1, 1), Err(Trouble::Unreadable(_))));
    fs::rename(&aside, &r.dir).unwrap();
    settle(&mut r.source);
    assert_eq!(word(&r.source), Some(Word::Problem));
}

/// T7g. The fault that only this test finds: an edit hides behind new lines.
#[test]
fn an_edit_that_came_with_new_lines_is_found_at_the_next_file() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut writer = Writer::open(&dir, 1 << 20).unwrap();
    append(
        &mut writer,
        &complete(TIME, "r1", "web-1", &[(LOGIN, "finding")]),
    );
    let mut source = Source::open(&dir);
    settle(&mut source);
    edit(&last_file(&dir), 0);
    append(
        &mut writer,
        &complete(TIME, "r2", "web-1", &[(LOGIN, "finding")]),
    );
    settle(&mut source);
    // Until the next file, the states come from the lines as they were when they were checked.
    assert_eq!(word(&source), Some(Word::Problem));
    let mut writer = Writer::open(&dir, 1).unwrap();
    append(
        &mut writer,
        &[run(TIME, "check", "r3", "started", "strict", &["web-1"])],
    );
    settle(&mut source);
    assert!(matches!(trouble(&source), Trouble::Broken { line: 2, .. }));
}

/// T7h. The fault that only this test finds: the first line of a file that had no line at the last
/// look passes with nothing before it.
#[test]
fn the_first_line_of_a_file_that_was_empty_continues_the_chain() {
    let line = |version, seq, prev: &str| {
        let mut event = result(TIME, "check", "x", "web-1", LOGIN, "clean");
        event.version = version;
        event.to_line(seq, prev)
    };
    let current = evidence::VERSION;
    let stray = "a".repeat(64);
    for first_file in [false, true] {
        for (how, fault) in [
            ("alone", "none"),
            ("alone", "seq"),
            ("alone", "prev"),
            ("alone", "version"),
            ("after half of it", "none"),
            ("after half of it", "seq"),
            ("with a next file", "none"),
            ("with a next file", "seq"),
        ] {
            if first_file && fault == "version" {
                // No version is lower than the start of the record.
                continue;
            }
            let tmp = TempDir::new();
            let dir = tmp.record();
            let mut writer = Writer::open(&dir, 1 << 20).unwrap();
            let (mut before, mut end) = (0, ZERO_FINGERPRINT.to_string());
            if !first_file {
                before = append(
                    &mut writer,
                    &complete(TIME, "r1", "web-1", &[(LOGIN, "clean")]),
                );
                end = verify_chain(&dir).unwrap();
            }
            let number = files(&dir).len() + 1;
            let path = dir.join(format!("evidence-{number:06}.jsonl"));
            let (seq, text) = match fault {
                "seq" => (before + 76, line(current, before + 76, &end)),
                "prev" => (before + 1, line(current, before + 1, &stray)),
                "version" => (before + 1, line(current - 1, before + 1, &end)),
                _ => (before + 1, line(current, before + 1, &end)),
            };
            let half = if how == "after half of it" { 40 } else { 0 };
            fs::write(&path, &text[..half]).unwrap();
            let mut source = Source::open(&dir);
            settle(&mut source);
            assert!(source.view().unwrap().whole);

            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            writeln!(file, "{}", &text[half..]).unwrap();
            if how == "with a next file" {
                let next = line(current, seq + 1, &fingerprint(&text));
                let name = format!("evidence-{:06}.jsonl", number + 1);
                fs::write(dir.join(name), next + "\n").unwrap();
            }
            settle(&mut source);
            let case = format!("first file {first_file}, {how}, {fault}");
            if fault == "none" {
                assert_eq!(source.lines(seq, seq).unwrap().len(), 1, "{case}");
            } else {
                assert!(
                    matches!(
                        source.view(),
                        Err(Trouble::Broken { file, line: 1, .. }) if *file == path
                    ),
                    "{case}: {:?}",
                    source.view()
                );
            }
        }
    }
}

/// T7i. The fault that only this test finds: an I/O error during a load throws away what was read, or
/// a line counts twice after it.
#[test]
fn an_error_during_a_load_loses_no_work() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let aside = tmp.0.join("aside");
    old_and_recent(&dir);
    let (mut smooth, mut disturbed) = (Source::open(&dir), Source::open(&dir));
    // One step of both. Before the one of `disturbed`, the folder is away for one call.
    let step = |smooth: &mut Source, disturbed: &mut Source| {
        let more = smooth.advance(now());
        fs::rename(&dir, &aside).unwrap();
        assert!(!disturbed.advance(now()));
        assert!(matches!(trouble(disturbed), Trouble::Unreadable(_)));
        fs::rename(&aside, &dir).unwrap();
        assert_eq!(disturbed.advance(now()), more);
        assert_eq!(seen(disturbed), seen(smooth));
        more
    };

    while smooth.view().is_err() {
        assert!(step(&mut smooth, &mut disturbed));
    }
    assert!(!smooth.view().unwrap().whole);
    // The next step is a look between two reads. It has to find this line, and only once. One step
    // earlier, only the source that had an error looks.
    assert!(step(&mut smooth, &mut disturbed));
    append(
        &mut Writer::open(&dir, 1).unwrap(),
        &[run(TIME, "check", "r3", "started", "strict", &["web-1"])],
    );
    while step(&mut smooth, &mut disturbed) {}
    assert!(smooth.view().unwrap().whole);
    assert_eq!(disturbed.view().unwrap().fold, &one_pass(&dir));

    // Lines after the last known one in its file, so the search for it has to read the file.
    append(
        &mut Writer::open(&dir, 1 << 20).unwrap(),
        &[
            result(TIME, "check", "r3", "web-1", LOGIN, "finding"),
            run(TIME, "check", "r3", "complete", "strict", &["web-1"]),
        ],
    );
    assert_eq!(files(&dir).len(), 61);
    smooth.check_again();
    disturbed.check_again();
    while step(&mut smooth, &mut disturbed) {}
    assert_eq!(word(&disturbed), Some(Word::Problem));
    assert_eq!(disturbed.view().unwrap().fold, &one_pass(&dir));
}

/// T7j. The fault that only this test finds: the source waits for ever for a file that is gone, and
/// nobody sees that the record is broken or lost.
#[test]
fn a_file_that_is_gone_during_a_load_is_no_error_to_wait_for() {
    // `Unreadable` gives `false`, so `settle` would stop there.
    let many_calls = |source: &mut Source| {
        for _ in 0..80 {
            source.advance(now());
        }
    };
    for replaced in [false, true] {
        let tmp = TempDir::new();
        let dir = tmp.record();
        old_and_recent(&dir);
        let mut source = Source::open(&dir);
        while source.view().is_err() {
            assert!(source.advance(now()));
        }
        assert!(!source.view().unwrap().whole);
        if replaced {
            // One file, because the next step reads 2 to 8 files, by the number of cores, and must
            // meet a missing one on each machine.
            fs::rename(&dir, tmp.0.join("aside")).unwrap();
            let events = complete(TIME, "o1", "web-1", &[(LOGIN, "clean")]);
            append(&mut Writer::open(&dir, 1 << 20).unwrap(), &events);
            assert_eq!(files(&dir).len(), 1);
        } else {
            fs::remove_file(&files(&dir)[0]).unwrap();
        }
        assert!(!source.advance(now()));
        assert!(matches!(trouble(&source), Trouble::Unreadable(_)));
        many_calls(&mut source);
        let trouble = trouble(&source);
        if replaced {
            assert!(matches!(trouble, Trouble::Lost { .. }), "{trouble:?}");
        } else {
            assert!(matches!(trouble, Trouble::Broken { .. }), "{trouble:?}");
        }
    }

    // The gateway takes back the only line of the last file before a read of everything gets there.
    let tmp = TempDir::new();
    let dir = tmp.record();
    let events = vec![run(TIME, "check", "r1", "started", "strict", &["web-1"]); at_once() + 1];
    let seq = append(&mut Writer::open(&dir, 1).unwrap(), &events);
    let mut source = Source::open(&dir);
    settle(&mut source);
    source.check_again();
    assert!(source.advance(now()));
    take_back(&dir);
    assert_eq!(files(&dir).len(), at_once());
    many_calls(&mut source);
    let view = source.view().unwrap();
    assert!(view.whole);
    assert_eq!(view.taken_back, Some(seq));
    assert_eq!(view.fold, &one_pass(&dir));
}

/// T7k. The fault that only this test finds: after an I/O error during a load, a healthy line of
/// another record is called broken, or the states of the old record are shown again.
#[test]
fn a_record_that_changed_during_an_error_of_a_load() {
    // The steps after the first view, or `None` for an error before it. Reads and looks take turns,
    // and the first step is a read, so each error comes before a read.
    for steps in [None, Some(0), Some(2)] {
        for replaced in [true, false] {
            let case = format!("steps {steps:?}, replaced {replaced}");
            let tmp = TempDir::new();
            let dir = tmp.record();
            let aside = tmp.0.join("aside");
            old_and_recent(&dir);
            let mut source = Source::open(&dir);
            assert!(source.advance(now()));
            assert!(source.view().is_err(), "{case}");
            if let Some(steps) = steps {
                while source.view().is_err() {
                    assert!(source.advance(now()));
                }
                for _ in 0..steps {
                    assert!(source.advance(now()));
                }
                assert!(!source.view().unwrap().whole, "{case}");
            }
            fs::rename(&dir, &aside).unwrap();
            assert!(!source.advance(now()));
            assert!(matches!(trouble(&source), Trouble::Unreadable(_)), "{case}");

            if replaced {
                // More files than before, so no file is missing.
                let line = run(TIME, "check", "o1", "started", "strict", &["web-1"]);
                append(&mut Writer::open(&dir, 1).unwrap(), &vec![line; 61]);
                assert!(source.advance(now()), "{case}: {:?}", source.view());
                assert_eq!(trouble(&source), Trouble::Reading, "{case}");
                settle(&mut source);
                let trouble = trouble(&source);
                assert!(
                    matches!(trouble, Trouble::Lost { .. }),
                    "{case}: {trouble:?}"
                );
                continue;
            }
            // The gateway goes on in the last file and in a new one. The order of the lines counts:
            // the last complete run has the finding.
            fs::rename(&aside, &dir).unwrap();
            let events = complete(TIME, "r3", "web-1", &[(LOGIN, "finding")]);
            append(&mut Writer::open(&dir, 1 << 20).unwrap(), &events[..2]);
            append(&mut Writer::open(&dir, 1).unwrap(), &events[2..]);
            assert_eq!(files(&dir).len(), 61);
            assert!(source.advance(now()));
            if steps.is_none() {
                while source.view().is_err() {
                    assert!(source.advance(now()));
                }
            }
            // A source that began again shows nothing before the whole record is read.
            assert!(!source.view().unwrap().whole, "{case}");
            assert_eq!(word(&source), Some(Word::Problem), "{case}");
            settle(&mut source);
            let view = source.view().unwrap();
            assert_eq!(view.taken_back, None, "{case}");
            assert_eq!(view.fold, &one_pass(&dir), "{case}");
        }
    }
}

/// S1. The fault that only this test finds: an alarm in normal work.
#[test]
fn a_record_that_grows_beside_the_source_gives_no_trouble() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    let mut writer = Writer::open(&dir, FILE_BYTES).unwrap();
    append(
        &mut writer,
        &complete(TIME, "r0", "web-1", &[(LOGIN, "clean")]),
    );
    let mut source = Source::open(&dir);
    settle(&mut source);
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            for i in 1..40 {
                let state = if i % 3 == 0 { "finding" } else { "clean" };
                let (check, retest) = (format!("r{i}"), format!("t{i}"));
                let mut events =
                    complete(TIME, &check, "web-1", &[(LOGIN, state), (ROOT, "clean")]);
                // A re-test goes beside the run.
                events.insert(1, run(TIME, "retest", &retest, "started", "", &["web-1"]));
                events.insert(3, result(TIME, "retest", &retest, "web-1", LOGIN, "clean"));
                events.push(run(TIME, "retest", &retest, "complete", "", &["web-1"]));
                append(&mut writer, &events);
            }
            done.store(true, Ordering::SeqCst);
        });
        while !done.load(Ordering::SeqCst) {
            source.advance(now());
            assert!(source.view().is_ok(), "{:?}", source.view());
        }
    });
    settle(&mut source);
    let view = source.view().unwrap();
    assert!(view.whole && view.checked == view.total && view.taken_back.is_none());
    assert_eq!(view.fold, &one_pass(&dir));
}

/// S2. The fault that only this test finds: a run or a plan across the cut of the first load is
/// lost, or an old problem looks like a server that was never checked.
#[test]
fn a_run_and_a_plan_across_the_cut_are_whole_at_the_end() {
    const OLD: &str = "2026-10-01T12:00:00Z";
    let tmp = TempDir::new();
    let dir = tmp.record();
    // Each line has a file of its own, and at most 8 files are read at once. So the first read
    // begins inside the run of web-1.
    let mut writer = Writer::open(&dir, 1).unwrap();
    append(
        &mut writer,
        &complete(OLD, "r1", "web-2", &[(LOGIN, "finding")]),
    );
    append(&mut writer, &[planned(OLD, "p1", "web-2")]);
    append(
        &mut writer,
        &[run(OLD, "check", "r2", "started", "strict", &["web-1"])],
    );
    let line = |n: usize, time| result(time, "check", "r2", "web-1", &format!("c-{n:02}"), "clean");
    let old: Vec<Event> = (0..30).map(|n| line(n, OLD)).collect();
    append(&mut writer, &old);
    let fix = |kind, action, outputs, state| {
        event(TIME, kind, action, "p1", Some("web-2"), outputs, state)
    };
    append(
        &mut writer,
        &[
            line(30, TIME),
            fix(Kind::Approval, "fix_approve", plan("p1"), None),
            fix(
                Kind::Outcome,
                "apply",
                json!({ "plan_id": "p1" }),
                Some(State::Applied),
            ),
            run(TIME, "check", "r2", "complete", "strict", &["web-1"]),
        ],
    );
    let mut source = Source::open(&dir);
    while source.view().is_err() {
        assert!(source.advance(now()));
    }
    let view = source.view().unwrap();
    assert!(!view.whole && view.checked < view.total);
    assert!(view.fold.plans().is_empty());
    assert_eq!(word_of(&source, "web-2"), None);
    assert_eq!(word_of(&source, "web-1"), None);
    // A line that comes during the load.
    append(
        &mut writer,
        &[run(TIME, "retest", "t1", "started", "", &["web-1"])],
    );
    while !source.view().unwrap().whole {
        assert_eq!(word_of(&source, "web-2"), None);
        source.advance(now());
    }
    settle(&mut source);
    assert_eq!(word_of(&source, "web-2"), Some(Word::Problem));
    assert_eq!(word_of(&source, "web-1"), Some(Word::Clean));
    let view = source.view().unwrap();
    assert_eq!(view.fold.plans()[0].state, PlanState::Applied);
    assert_eq!(view.fold, &one_pass(&dir));
}

/// The later of two breaks is named, a line after the break is shown, or the lines before it are not.
/// The trouble goes away while a person follows the steps of the recovery, which move the folder.
#[test]
fn the_lines_before_the_first_break_stay_readable() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    old_and_recent(&dir);
    let all = files(&dir);
    // Each line has a file of its own, so an edited line fails in the next file.
    edit(&all[9], 0);
    edit(&all[54], 0);
    let place = |source: &Source| match trouble(source) {
        Trouble::Broken { file, line, .. } => (file, line),
        other => panic!("{other:?}"),
    };
    let until_break = || {
        let mut source = Source::open(&dir);
        while !matches!(source.view(), Err(Trouble::Broken { .. })) {
            source.advance(now());
        }
        assert_eq!(source.before(), Before::Reading);
        assert_eq!(place(&source), (all[55].clone(), 1));
        source
    };
    let aside = tmp.0.join("aside");

    let mut source = until_break();
    assert!(source.record_lines(1, 60).is_err());
    fs::rename(&dir, &aside).unwrap();
    settle(&mut source);
    let still = (source.before(), place(&source));
    assert_eq!(still, (Before::Reading, (all[55].clone(), 1)));
    fs::rename(&aside, &dir).unwrap();
    settle(&mut source);
    assert_eq!(place(&source), (all[10].clone(), 1));
    assert_eq!(source.before(), Before::Read);
    let extent = source.extent();
    assert_eq!((extent.first, extent.last.unwrap().seq), (Some(1), 10));
    assert_eq!(source.record_lines(1, 60).unwrap().len(), 10);
    assert!(source.lines(1, 1).is_err(), "a state beside a break");

    // The person moves the damaged record away, and the gateway begins a new one.
    let broken = trouble(&source);
    fs::rename(&dir, &aside).unwrap();
    for new in [false, true] {
        if new {
            old_and_recent(&dir);
        }
        let lines = source.record_lines(1, 60);
        assert!(matches!(lines, Err(Trouble::Unreadable(_))), "{lines:?}");
        settle(&mut source);
        assert_eq!(
            (trouble(&source), source.before()),
            (broken.clone(), Before::Read)
        );
    }

    // The new record comes during the search for the first break, before and after the list of files.
    // It has as many files, or only one, as after the first line of a new gateway.
    let new = tmp.0.join("new");
    fs::rename(&dir, &new).unwrap();
    for (listed, short) in [(false, false), (true, false), (true, true)] {
        if short {
            for file in &files(&new)[1..] {
                fs::remove_file(file).unwrap();
            }
        }
        fs::rename(&aside, &dir).unwrap();
        let mut source = until_break();
        let first = trouble(&source);
        if listed {
            source.advance(now());
        }
        fs::rename(&dir, &aside).unwrap();
        fs::rename(&new, &dir).unwrap();
        settle(&mut source);
        assert_eq!(
            (trouble(&source), source.before()),
            (first, Before::NotRead),
            "{listed} {short}"
        );
        assert_eq!(source.extent().last, None);
        assert!(source.record_lines(1, 60).is_err());
        fs::rename(&dir, &new).unwrap();
    }
}

/// A record that is broken in its list of files, or at its first line, shows a line too many or none, or
/// the search for the break never ends. An error that passes ends the search, because a missing file
/// looks like another record.
#[test]
fn a_break_of_a_file_keeps_the_lines_before_it() {
    type Break = fn(&Path);
    let cases: [(&str, Break, usize, usize, u64); 4] = [
        (
            "a missing file",
            |path| fs::remove_file(path).unwrap(),
            1,
            0,
            1,
        ),
        (
            "a folder in its place",
            |path| {
                fs::remove_file(path).unwrap();
                fs::create_dir(path).unwrap();
            },
            2,
            0,
            2,
        ),
        // Without the file after it, half a line would be a write that goes on.
        (
            "half a line before a missing file",
            |path| {
                let len = fs::metadata(path).unwrap().len();
                let file = OpenOptions::new().write(true).open(path).unwrap();
                file.set_len(len - 1).unwrap();
                fs::remove_file(path.with_file_name("evidence-000005.jsonl")).unwrap();
            },
            3,
            1,
            3,
        ),
        (
            "a first line that is none",
            |path| fs::write(path, "{}\n").unwrap(),
            0,
            1,
            0,
        ),
    ];
    for (case, damage, at, wanted, last) in cases {
        let tmp = TempDir::new();
        let dir = tmp.record();
        old_and_recent(&dir);
        let all = files(&dir);
        damage(&all[at]);
        let mut source = Source::open(&dir);
        while !matches!(source.view(), Err(Trouble::Broken { .. })) {
            source.advance(now());
        }
        // The files are listed, and then the first one cannot be read for a moment.
        source.advance(now());
        let aside = tmp.0.join("aside");
        fs::rename(&all[0], &aside).unwrap();
        std::os::unix::fs::symlink("nowhere", &all[0]).unwrap();
        settle(&mut source);
        assert_eq!(source.before(), Before::Reading, "{case}");
        fs::rename(&aside, &all[0]).unwrap();
        settle(&mut source);
        assert!(
            matches!(trouble(&source), Trouble::Broken { file, line, .. } if file == all[at] && line == wanted),
            "{case}: {:?}",
            trouble(&source)
        );
        let before = if last == 0 {
            Before::NoneFits
        } else {
            Before::Read
        };
        assert_eq!(source.before(), before, "{case}");
        assert_eq!(
            source.extent().last.map_or(0, |tip| tip.seq),
            last,
            "{case}"
        );
        if last > 0 {
            assert_eq!(
                source.record_lines(1, 60).unwrap().len() as u64,
                last,
                "{case}"
            );
        }
    }
}

/// Each press on "check again" starts the read from its beginning, so it never ends.
#[test]
fn a_check_again_during_a_read_changes_nothing() {
    let tmp = TempDir::new();
    let dir = tmp.record();
    old_and_recent(&dir);
    let mut source = Source::open(&dir);
    assert_eq!(source.read_at(), None);
    // The first load, and then a read that a person asked for.
    for time in [now(), now() + 9] {
        let steps = (0..200).find(|_| {
            source.advance(time);
            let ends = source.view().is_ok_and(|view| view.whole);
            source.check_again();
            ends
        });
        assert!(steps.is_some());
        assert_eq!(source.read_at(), Some(time));
        assert_eq!(trouble(&source), Trouble::Reading);
    }
}
