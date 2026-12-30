//! What a scan left out, for the words beside `clean`: "clean, without /srv/data".
//!
//! `status`, `report` and the page all take the words from here, so a clean result with left-out folders
//! reads the same in each place, and never like one without.

use std::collections::BTreeSet;

use protocol::facts::Fact;
use serde_json::{Value, json};

/// The most folders that a text and a JSON answer name.
const SHOWN: usize = 3;

/// The most bytes of a folder that is shown: the longest excluded path of a scope file.
const MAX_PATH: usize = 201;

/// The places where containers and snap packages have their mounts. The paths below them change when a container
/// is made again or a package is updated.
const COME_AND_GO: [&str; 6] = [
    "/run/containerd/",
    "/snap/",
    "/var/lib/containerd/",
    "/var/lib/containers/",
    "/var/lib/docker/",
    "/var/lib/snapd/snap/",
];

/// The folders that the scan behind a clean line left out: the excluded paths of the target, then the
/// mounts that the scan did not look into.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// The folders that a text can show, each once.
    folders: Vec<String>,
    /// The number of the others. The scan gives only their number, or their path is not one that a text
    /// can show.
    more: u64,
}

/// Whether the path can stand in a text. The helper escapes every other byte, so such a path is not its
/// own, and it could change what a terminal or the page shows.
fn can_show(path: &str) -> bool {
    path.starts_with('/') && path.len() <= MAX_PATH && path.bytes().all(|c| c.is_ascii_graphic())
}

impl LeftOut {
    /// Reads the `results` of a check line. A line of an earlier version has no mounts. A line without a
    /// scan left out nothing.
    pub fn of(results: &Value) -> Self {
        let mut all = Self::default();
        let reads = results.as_array().into_iter().flatten();
        for read in reads.filter(|read| read["fact"] == Fact::Scan.name()) {
            let excluded = read["argument"].as_str().unwrap_or_default().split(' ');
            let excluded = excluded.filter(|path| !path.is_empty());
            let mounts = read["scan"]["left_out"].as_array().into_iter().flatten();
            let mounts = mounts.map(|path| path.as_str().unwrap_or_default());
            for path in excluded.chain(mounts) {
                if can_show(path) {
                    all.add(path);
                } else {
                    all.more = all.more.saturating_add(1);
                }
            }
            let more = read["scan"]["left_out_more"].as_u64().unwrap_or_default();
            all.more = all.more.saturating_add(more);
        }
        all
    }

    /// What several clean lines left out together, each folder once. The checks of a run share one scan, so
    /// the largest number of folders without a name counts. When the line of a re-test stands beside lines
    /// of an older run, that number is a lower bound.
    pub fn together<'a>(lines: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut all = Self::default();
        for line in lines {
            line.folders.iter().for_each(|path| all.add(path));
            all.more = all.more.max(line.more);
        }
        all
    }

    fn add(&mut self, path: &str) {
        if !self.folders.iter().any(|known| known == path) {
            self.folders.push(path.to_string());
        }
    }

    /// Whether the scan left out nothing.
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.more == 0
    }

    /// Whether a clean result with these folders means the same for a person as one with those of `other`. The
    /// order of the mounts changes with a restart, and the mounts of containers and snap packages come and go.
    pub fn means_the_same(&self, other: &Self) -> bool {
        let staying = |of: &Self| {
            let folders = of.folders.iter();
            let folders = folders.filter(|path| !COME_AND_GO.iter().any(|at| path.starts_with(at)));
            folders.cloned().collect::<BTreeSet<String>>()
        };
        self.is_empty() == other.is_empty()
            && (self.more > 0) == (other.more > 0)
            && staying(self) == staying(other)
    }

    /// The folders that the words show, and the number of all others.
    fn shown(&self) -> (&[String], u64) {
        let (shown, rest) = self.folders.split_at(self.folders.len().min(SHOWN));
        (shown, self.more.saturating_add(rest.len() as u64))
    }

    /// The words after `clean, `, such as `without /srv/data` and `without /a, /b, /c and 4 more`. `None`
    /// when the scan left out nothing.
    pub fn words(&self) -> Option<String> {
        let (shown, more) = self.shown();
        let paths = shown.join(", ");
        Some(match (shown.is_empty(), more) {
            (true, 0) => return None,
            (true, 1) => "without 1 folder".to_string(),
            (true, more) => format!("without {more} folders"),
            (false, 0) => format!("without {paths}"),
            (false, more) => format!("without {paths} and {more} more"),
        })
    }

    /// The words behind the state of a clean line: `, without /srv/data`, or nothing.
    pub fn after_clean(&self) -> String {
        self.words()
            .map_or_else(String::new, |words| format!(", {words}"))
    }

    /// The form of a JSON answer: `folders`, which the words show, and `more`, the number of all others.
    /// `None` when the scan left out nothing.
    pub fn answer(&self) -> Option<Value> {
        let (folders, more) = self.shown();
        (!self.is_empty()).then(|| json!({ "folders": folders, "more": more }))
    }

    /// Reads the form of [`LeftOut::answer`]. `None` for a value of another form.
    pub fn of_answer(answer: &Value) -> Option<Self> {
        let folders = answer.get("folders")?.as_array()?.iter();
        let folders = folders.map(|path| path.as_str().filter(|path| can_show(path)));
        let read = Self {
            folders: folders
                .map(|path| path.map(str::to_string))
                .collect::<Option<_>>()?,
            more: answer.get("more")?.as_u64()?,
        };
        (read.folders.len() <= SHOWN && !read.is_empty()).then_some(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The faults: a clean line with left-out folders reads like one without, a folder counts twice or not
    /// at all, or a text of a record goes to a terminal.
    #[test]
    fn the_words_name_or_count_each_folder() {
        let scan = |argument: Value, left_out: &[&str], more: u64| {
            json!([{ "fact": "scan", "argument": argument,
                "scan": { "left_out": left_out, "left_out_more": more } }])
        };
        let longest = format!("/{}", "a".repeat(200));
        let with_longest = format!("without {longest} and 1 more");
        let too_long = format!("{longest}a");
        let old = json!([{ "fact": "scan", "argument": "/srv", "scan": { "class": "setuid" } }]);
        for (lines, words) in [
            (vec![json!([{ "fact": "sysctl", "argument": "/a" }])], None),
            (vec![scan(Value::Null, &[], 0)], None),
            (
                vec![scan("/a /b".into(), &["/c"], 0)],
                Some("without /a, /b, /c"),
            ),
            (
                vec![scan("/a /b".into(), &["/c", "/d"], 3)],
                Some("without /a, /b, /c and 4 more"),
            ),
            (vec![old], Some("without /srv")),
            // A path that is not one of the helper.
            (
                vec![scan("/a".into(), &["/b\u{1b}[2J", "c"], 0)],
                Some("without /a and 2 more"),
            ),
            (
                vec![scan(Value::Null, &[&longest, &too_long], 0)],
                Some(&with_longest),
            ),
            (vec![scan(Value::Null, &["c"], 0)], Some("without 1 folder")),
            (vec![scan(Value::Null, &[], 7)], Some("without 7 folders")),
            // Two checks of one scan.
            (
                vec![scan("/a".into(), &["/n"], 2), scan("/a".into(), &["/n"], 2)],
                Some("without /a, /n and 2 more"),
            ),
        ] {
            let read: Vec<LeftOut> = lines.iter().map(LeftOut::of).collect();
            let all = LeftOut::together(&read);
            assert_eq!(all.words().as_deref(), words, "{lines:?}");
            // The command line gives the words of an answer of the gateway.
            let told = all
                .answer()
                .map(|answer| LeftOut::of_answer(&answer).unwrap());
            assert_eq!(told.and_then(|told| told.words()).as_deref(), words);
        }
    }
}
