//! The answer of `GET /api/record`: a part of the lines, and whether the record is whole.
//!
//! The answer never holds a line that the source did not check. While a break hides the states, a line
//! has no state and no mark, and its text does not say what a check found.

use serde_json::{Value, json};

use crate::list::{Hidden, percent, trouble};
use crate::sentence::{Titles, sentence};
use crate::source::{Before, Source, Trouble};

/// The most lines of one answer.
const MOST_LINES: u64 = 100;
/// How many characters of a fingerprint stand beside a line.
const SHORT: usize = 16;

/// The newest lines, or the lines before the one with the `seq` `before`. The newest comes first.
///
/// `lines` is `null` when the lines cannot be read now, and when no line can be shown.
pub(crate) fn record(source: &mut Source, titles: &Titles, before: Option<u64>) -> Value {
    let read = source.progress();
    let reason = |why: &Trouble| trouble(Hidden::Record { trouble: why, read });
    let (mut answer, broken) = match source.view() {
        Ok(view) => (
            json!({
                "whole": view.whole,
                "percent": percent((view.checked, view.total)),
                "taken_back": view.taken_back,
            }),
            false,
        ),
        Err(why) => (
            json!({"trouble": reason(why)}),
            matches!(why, Trouble::Broken { .. }),
        ),
    };
    let extent = source.extent();
    if broken {
        let trouble = &mut answer["trouble"];
        trouble["percent"] = json!(percent(read));
        trouble["last_fit"] = json!(extent.last.as_ref().map(|last| last.seq));
        trouble["before"] = json!(match source.before() {
            Before::Reading => "reading",
            Before::Read => "read",
            Before::NoneFits => "none_fits",
            Before::NotRead => "not_read",
        });
    } else if answer.get("trouble").is_some() {
        return answer;
    }
    answer["checked"] = json!(source.read_at());
    answer["first"] = json!(extent.first);
    let (Some(first), Some(last)) = (extent.first, extent.last) else {
        // A record without a line, or a break that leaves none.
        answer["lines"] = if broken { Value::Null } else { json!([]) };
        return answer;
    };
    answer["last"] = json!({"seq": last.seq, "fingerprint": last.fingerprint});
    let to = before.map_or(last.seq, |before| before.saturating_sub(1).min(last.seq));
    let from = first.max((to + 1).saturating_sub(MOST_LINES));
    // The line after a line holds its fingerprint, so one more is read.
    let mut lines = match source.record_lines(from, to + 1) {
        Ok(lines) => lines,
        Err(_) if broken => {
            answer["lines"] = Value::Null;
            return answer;
        }
        Err(why) => return json!({"trouble": reason(&why)}),
    };
    let mut after = Some(last.fingerprint);
    if to < last.seq {
        let next = lines.pop();
        after = next.and_then(|next| Some(next["prev"].as_str()?.to_string()));
    }
    let mut shown = Vec::with_capacity(lines.len());
    for line in lines.iter().rev() {
        let mut own = sentence(line, titles, !broken);
        let short = after.map(|whole| whole.chars().take(SHORT).collect::<String>());
        own["fingerprint"] = json!(short);
        after = line["prev"].as_str().map(str::to_string);
        shown.push(own);
    }
    answer["lines"] = json!(shown);
    answer
}

#[cfg(test)]
mod tests {
    use std::fs;

    use checks::Library;
    use evidence::{Writer, fingerprint, record_files};

    use super::*;
    use crate::list_tests::{NOW, ago};
    use crate::support::{LOGIN, TempDir, append, complete, planned, result};

    fn seqs(answer: &Value) -> Vec<u64> {
        let lines = answer["lines"].as_array().unwrap().iter();
        lines.map(|line| line["seq"].as_u64().unwrap()).collect()
    }

    /// A line is missing or comes twice between two parts, a fingerprint stands at another line, a part
    /// goes over lines that nobody read, or a line of a broken record says something about a server.
    #[test]
    fn the_parts_make_the_record() {
        let library = Library::built_in().unwrap();
        let titles = Titles::new(&library);
        let folder = TempDir::new();
        let dir = folder.record();
        let mut writer = Writer::open(&dir, 2500).unwrap();
        let clean = result(&ago(1), "check", "r", "a", LOGIN, "clean");
        for hours in [24 * 60, 1] {
            append(
                &mut writer,
                &complete(&ago(hours), "r", "a", &[(LOGIN, "finding")]),
            );
            append(
                &mut writer,
                &vec![result(&ago(hours), "check", "r", "a", LOGIN, "clean"); 120],
            );
        }
        let last = append(&mut writer, &[planned(&ago(1), "p-1", "a"), clean]);
        let texts = record_files(&dir).unwrap();
        let texts: Vec<String> = texts
            .iter()
            .map(|p| fs::read_to_string(p).unwrap())
            .collect();
        let all: Vec<&str> = texts.iter().flat_map(|text| text.lines()).collect();

        let mut source = Source::open(&dir);
        while source.view().is_err() {
            source.advance(NOW);
        }
        let part = record(&mut source, &titles, None);
        let first = part["first"].as_u64().unwrap();
        assert!(part["whole"] == false && first > 1, "{part}");
        assert_eq!(part["checked"], Value::Null);
        let over = record(&mut source, &titles, Some(first + 5));
        assert_eq!(seqs(&over), (first..first + 5).rev().collect::<Vec<_>>());
        assert!(seqs(&record(&mut source, &titles, Some(first))).is_empty());

        while source.advance(NOW) {}
        let (mut before, mut parts, mut found) = (None, 0, Vec::new());
        loop {
            let part = record(&mut source, &titles, before);
            assert_eq!(
                (&part["whole"], &part["checked"]),
                (&json!(true), &json!(NOW))
            );
            assert_eq!(part["last"]["fingerprint"], fingerprint(all[all.len() - 1]));
            for line in part["lines"].as_array().unwrap() {
                let seq = line["seq"].as_u64().unwrap();
                let whole = fingerprint(all[usize::try_from(seq).unwrap() - 1]);
                assert_eq!(line["fingerprint"], whole[..SHORT], "{seq}");
                found.push(seq);
            }
            parts += 1;
            before = found.last().copied();
            if before == Some(1) {
                break;
            }
        }
        assert_eq!((found, parts), ((1..=last).rev().collect(), 3));
        for (before, wanted) in [(0, 0), (1, 0), (2, 1), (last + 900, last)] {
            let part = record(&mut source, &titles, Some(before));
            assert_eq!(
                seqs(&part).first().copied().unwrap_or(0),
                wanted,
                "{before}"
            );
        }

        // The last line that fits is a check of one server.
        let path = record_files(&dir).unwrap().pop().unwrap();
        fs::write(&path, fs::read_to_string(&path).unwrap() + "{}\n").unwrap();
        while source.advance(NOW) {}
        let part = record(&mut source, &titles, None);
        assert_eq!(seqs(&part), (last - 99..=last).rev().collect::<Vec<_>>());
        let trouble = &part["trouble"];
        assert_eq!(
            (&trouble["before"], &trouble["last_fit"]),
            (&json!("read"), &json!(last))
        );
        for line in part["lines"].as_array().unwrap() {
            assert!(line["state"].is_null() && line["mark"].is_null(), "{line}");
        }
        // The title of a clean check is the good state.
        assert_eq!(
            part["lines"][0]["text"],
            "A check was recorded: ssh-password-login"
        );
        fs::rename(&dir, folder.0.join("aside")).unwrap();
        let part = record(&mut source, &titles, None);
        assert_eq!((&part["lines"], &part["trouble"]), (&Value::Null, trouble));
    }
}
