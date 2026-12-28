//! The harness itself: a failure is found and made small, a run can be repeated, and a reader over a
//! limit ends the test program with a report.

use std::env;
use std::path::Path;
use std::process::Output;
use std::thread;
use std::time::Duration;

use generated_input::proptest::prelude::*;
use generated_input::proptest::test_runner::{TestError, TestRunner};
use generated_input::{Edit, Limits, config, edited, read, read_within, seeds};
use nix::time::{ClockId, clock_gettime};

/// Set for a child, so that its tests do nothing when a person runs the ignored tests.
const CHILD: &str = "SEAWALL_HARNESS_CHILD";

/// Runs one ignored test of this program as a child, with the mark of a child.
fn child(test: &str, variables: &[(&str, &str)]) -> Output {
    let variables = [&[(CHILD, "1")], variables].concat();
    generated_input::child(test, &variables, Duration::from_secs(20))
}

fn is_child() -> bool {
    env::var_os(CHILD).is_some()
}

#[test]
fn a_false_property_fails_with_the_smallest_input() {
    let texts = vec!["one two\nthree\n".to_string()];
    let result = TestRunner::new(config(256)).run(&edited(texts), |text| {
        prop_assert!(!text.contains('#'));
        Ok(())
    });
    let Err(TestError::Fail(_, smallest)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(smallest.matches('#').count(), 1, "{smallest:?}");
}

#[test]
fn a_panic_of_a_reader_is_a_failure() {
    let result = TestRunner::new(config(256)).run(&"[a-z]{0,20}", |text| {
        read("panics", &text, || assert!(!text.contains('q')));
        Ok(())
    });
    let Err(TestError::Fail(_, smallest)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(smallest, "q");
}

#[test]
fn every_edit_of_every_text_gives_a_text() {
    let texts = ["", "\n", " ", "é", "a\r\nb", "\u{feff}x y\n\n"].map(str::to_string);
    let kinds = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let strategy = (generated_input::edits(), 0..texts.len());
    let result = TestRunner::new(config(2000)).run(&strategy, |(edits, i)| {
        for edit in &edits {
            let text = edit.apply(&texts[i]);
            let kind = format!("{edit:?}");
            kinds
                .borrow_mut()
                .insert(kind.split('(').next().unwrap_or_default().to_string());
            if let Edit::Cut(_) = edit {
                prop_assert!(texts[i].starts_with(&text));
            }
        }
        Ok(())
    });
    result.unwrap();
    assert_eq!(kinds.borrow().len(), 9);
}

/// Prints the inputs of a run.
#[test]
#[ignore = "a child of the_seed_and_the_number_repeat_a_run"]
fn child_prints_its_inputs() {
    if !is_child() {
        return;
    }
    let result = TestRunner::new(config(5)).run(&any::<u64>(), |n| {
        println!("input {n}");
        Ok(())
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn the_seed_and_the_number_repeat_a_run() {
    let inputs = |variables: &[(&str, &str)]| {
        let out = child("child_prints_its_inputs", variables);
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        // The first line stands behind the name of the test.
        text.split("input ")
            .skip(1)
            .map(|l| l.lines().next().unwrap().to_string())
            .collect()
    };
    let first: Vec<String> = inputs(&[]);
    assert_eq!(first.len(), 5);
    assert_eq!(first, inputs(&[]));
    let longer = inputs(&[("PROPTEST_CASES", "9")]);
    assert_eq!(longer.len(), 9);
    assert_eq!(longer[..5], first);
    let other = inputs(&[("PROPTEST_RNG_SEED", "2")]);
    assert_eq!(other.len(), 5);
    assert_ne!(other, first);
    for variable in ["PROPTEST_CASES", "PROPTEST_RNG_SEED"] {
        let out = child("child_prints_its_inputs", &[(variable, "many")]);
        assert!(!out.status.success());
        let text = String::from_utf8(out.stderr).unwrap();
        assert!(
            text.contains(&format!("{variable} is no number: many")),
            "{text}"
        );
    }
}

/// One second of processor time and 1 MiB.
const SMALL: Limits = Limits {
    time: Duration::from_secs(1),
    wall: Duration::from_secs(600),
    memory: 1 << 20,
};

/// Little processor time.
const SHORT: Limits = Limits {
    time: Duration::from_millis(50),
    ..SMALL
};

#[test]
#[ignore = "a child of a_reader_over_a_limit_ends_the_program"]
fn child_never_returns() {
    if is_child() {
        let limits = Limits {
            wall: Duration::from_secs(1),
            ..SMALL
        };
        read_within(limits, "endless", "the input", || {
            loop {
                std::hint::spin_loop();
            }
        });
    }
}

/// The processor time that this thread has used.
fn processor_time() -> Duration {
    clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID)
        .unwrap()
        .into()
}

#[test]
#[ignore = "a child of a_reader_over_a_limit_ends_the_program"]
fn child_works_too_long() {
    if is_child() {
        read_within(SHORT, "slow", "the input", || {
            let start = processor_time();
            while processor_time() - start <= SHORT.time {}
        });
    }
}

#[test]
#[ignore = "a child of a_reader_over_a_limit_ends_the_program"]
fn child_holds_too_much() {
    if is_child() {
        read_within(SMALL, "large", "the input", || vec![1_u8; 2 << 20].len());
    }
}

#[test]
#[ignore = "a child of a_reader_over_a_limit_ends_the_program"]
fn child_grows_without_end() {
    if is_child() {
        read_within(SMALL, "growing", "the input", || {
            let mut all = Vec::new();
            loop {
                all.push(String::from("more"));
            }
        });
    }
}

#[test]
fn a_reader_over_a_limit_ends_the_program() {
    for (test, report) in [
        (
            "child_never_returns",
            "endless did not return in time. Its input:\nthe input\n",
        ),
        (
            "child_works_too_long",
            "slow used too much processor time. Its input:\nthe input\n",
        ),
        (
            "child_holds_too_much",
            "large held too much memory. Its input:\nthe input\n",
        ),
        (
            "child_grows_without_end",
            "growing held too much memory. Its input:\nthe input\n",
        ),
    ] {
        let out = child(test, &[]);
        assert_eq!(out.status.code(), Some(3), "{test}: {out:?}");
        let text = String::from_utf8(out.stderr).unwrap();
        assert!(text.contains(report), "{test}: {text}");
    }
}

/// Time in which the reader does not run is the load of the machine.
#[test]
fn a_reader_that_waits_uses_no_time() {
    read_within(SHORT, "waits", "", || {
        thread::sleep(Duration::from_millis(200));
    });
}

#[test]
fn memory_that_is_freed_does_not_count() {
    let sum = read_within(SMALL, "frees", "", || {
        (0..100).map(|i| vec![i; 100_000].len()).sum::<usize>()
    });
    assert_eq!(sum, 10_000_000);
}

#[test]
#[should_panic(expected = "changes: two results for one input")]
fn a_second_result_that_differs_is_a_failure() {
    let calls = std::cell::Cell::new(0);
    read("changes", "", || {
        calls.set(calls.get() + 1);
        calls.get()
    });
}

#[test]
fn the_texts_of_a_folder() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let names: Vec<String> = seeds(&folder).into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["edits.rs", "lib.rs", "limits.rs", "memory.rs"]);
}

#[test]
#[should_panic(expected = "no-such-folder")]
fn a_missing_folder_is_a_failure() {
    seeds(&Path::new(env!("CARGO_MANIFEST_DIR")).join("no-such-folder"));
}

#[test]
fn an_empty_folder_is_a_failure() {
    let folder = env::temp_dir().join(format!("generated-input-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let result = std::panic::catch_unwind(|| seeds(&folder));
    std::fs::remove_dir(&folder).unwrap();
    assert!(
        result
            .unwrap_err()
            .downcast_ref::<String>()
            .unwrap()
            .ends_with(": no fixture")
    );
}
