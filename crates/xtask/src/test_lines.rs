//! `xtask test-lines`: counts the lines of tests and of the product at two commits.

use std::collections::HashSet;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Lines of tests and lines of the product.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Lines {
    tests: usize,
    product: usize,
}

/// The Markdown table of the lines at `base` and at `HEAD`.
pub fn table(base: &str) -> Result<String, String> {
    let base = commit(base)?;
    let head = commit("HEAD")?;
    let changed: HashSet<String> = names(&[
        "diff",
        "--name-only",
        "--no-renames",
        "--no-relative",
        "-z",
        &base,
        &head,
    ])?
    .into_iter()
    .collect();
    let mut blobs = Blobs::start()?;
    let mut before = Lines::default();
    let mut after = Lines::default();
    for path in files(&head)? {
        let lines = blobs.count(&head, &path)?;
        after.add(lines);
        // A file that did not change has the same lines at the base.
        if !changed.contains(&path) {
            before.add(lines);
        }
    }
    for path in files(&base)? {
        if changed.contains(&path) {
            before.add(blobs.count(&base, &path)?);
        }
    }
    let row = |name: &str, before: usize, after: usize| {
        let sign = match after.cmp(&before) {
            std::cmp::Ordering::Less => "-",
            std::cmp::Ordering::Equal => "",
            std::cmp::Ordering::Greater => "+",
        };
        let change = after.abs_diff(before);
        format!("| {name} | {before} | {after} | {sign}{change} |\n")
    };
    Ok(format!(
        "| Lines | Before | After | Change |\n| --- | ---: | ---: | ---: |\n{}{}",
        row("Tests", before.tests, after.tests),
        row("Product", before.product, after.product),
    ))
}

impl Lines {
    fn add(&mut self, other: Self) {
        self.tests += other.tests;
        self.product += other.product;
    }
}

/// What the lines of a file count as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tests,
    /// Product code, but for its items under `#[cfg(test)]`.
    Source,
    Neither,
}

fn kind(path: &str) -> Kind {
    if path.ends_with(".sh") {
        return if path.starts_with("scripts/tests/") || path.starts_with("range/") {
            Kind::Tests
        } else {
            Kind::Neither
        };
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts[..] {
        _ if !path.ends_with(".rs") => Kind::Neither,
        ["crates", "xtask", ..] => Kind::Neither,
        ["crates", "range-test" | "range-stubs", ..] => Kind::Tests,
        ["crates", _, "tests", _, ..] => Kind::Tests,
        ["crates", _, "src", .., "tests.rs" | "testing.rs"] => Kind::Tests,
        ["crates", ..] => Kind::Source,
        _ => Kind::Neither,
    }
}

/// The lines of one file. Blank lines and comments count.
fn count(path: &str, text: &str) -> Lines {
    let all = text.lines().count();
    let tests = match kind(path) {
        Kind::Neither => return Lines::default(),
        Kind::Tests => all,
        Kind::Source => test_items(text),
    };
    Lines {
        tests,
        product: all - tests,
    }
}

/// The number of lines of the items under `#[cfg(test)]` or `#[cfg(all(test, ...))]`, with their
/// attributes. `cargo fmt --check` guarantees the layout that this reads: an item that does not end
/// on its first line ends at the closing bracket with the indent of the attribute.
fn test_items(text: &str) -> usize {
    let lines: Vec<&str> = text.lines().collect();
    let mut tests = 0;
    let mut at = 0;
    while at < lines.len() {
        let start = at;
        let line = lines[at];
        at += 1;
        let item = line.trim_start();
        if !item.starts_with("#[cfg(test)]") && !item.starts_with("#[cfg(all(test,") {
            continue;
        }
        let indent = &line[..line.len() - item.len()];
        let closes = |line: &str, ends: &[&str]| {
            line.strip_prefix(indent)
                .is_some_and(|rest| ends.iter().any(|end| rest.starts_with(end)))
        };
        // The other attributes. One that covers more than one line ends in `)]`.
        let mut attribute = item;
        loop {
            if !attribute.ends_with(']') {
                while at < lines.len() && !closes(lines[at], &[")]"]) {
                    at += 1;
                }
                at += 1;
            }
            attribute = lines.get(at).map_or("", |line| line.trim_start());
            if !attribute.starts_with("#[") {
                break;
            }
            at += 1;
        }
        let first = lines.get(at).copied().unwrap_or("");
        at += 1;
        if !first.ends_with([';', ',', '}']) {
            while at < lines.len() && !closes(lines[at], &["}", "];", "],"]) {
                at += 1;
            }
            at += 1;
        }
        at = at.min(lines.len());
        tests += at - start;
    }
    tests
}

/// The full id of a commit.
fn commit(name: &str) -> Result<String, String> {
    let spec = format!("{name}^{{commit}}");
    let id = git(&["rev-parse", "--verify", "--end-of-options", &spec])?;
    Ok(id.trim_end().to_string())
}

/// The files of a commit that count.
fn files(commit: &str) -> Result<Vec<String>, String> {
    let mut files = names(&["ls-tree", "-r", "--name-only", "--full-tree", "-z", commit])?;
    files.retain(|path| kind(path) != Kind::Neither);
    Ok(files)
}

/// The names that a git command with `-z` prints.
fn names(args: &[&str]) -> Result<Vec<String>, String> {
    let text = git(args)?;
    Ok(text.split_terminator('\0').map(str::to_string).collect())
}

fn git(args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|err| format!("cannot start git: {err}"))?;
    if !output.status.success() {
        return Err(format!("git {} failed: {}", args[0], output.status));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("git {} printed no UTF-8", args[0]))
}

/// One `git cat-file --batch`, which gives the text of each file.
struct Blobs {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Blobs {
    fn start() -> Result<Self, String> {
        let mut child = Command::new("git")
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|err| format!("cannot start git: {err}"))?;
        let pipes = child.stdin.take().zip(child.stdout.take());
        let (input, output) = pipes.ok_or("git cat-file has no pipes")?;
        Ok(Self {
            child,
            input,
            output: BufReader::new(output),
        })
    }

    /// Counts the lines of one file of a commit.
    fn count(&mut self, commit: &str, path: &str) -> Result<Lines, String> {
        let failed = |err| format!("git cat-file failed on {path}: {err}");
        writeln!(self.input, "{commit}:{path}").map_err(failed)?;
        // `<id> blob <size>`, the bytes and a line feed, or another line for a missing file.
        let mut header = String::new();
        self.output.read_line(&mut header).map_err(failed)?;
        let size = match header.split_whitespace().collect::<Vec<_>>()[..] {
            [_, "blob", size] => size.parse::<usize>().ok(),
            _ => None,
        };
        let size = size.ok_or_else(|| format!("git cat-file has no file {path}"))?;
        let mut bytes = vec![0; size + 1];
        self.output.read_exact(&mut bytes).map_err(failed)?;
        Ok(count(path, &String::from_utf8_lossy(&bytes[..size])))
    }
}

impl Drop for Blobs {
    /// Ends the child, which has nothing left to do.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fault: lines of tests count as lines of the product, or the other way round.
    #[test]
    fn each_line_counts_as_test_product_or_neither() {
        const SRC: &str = "crates/a/src/lib.rs";
        let rows: &[(&str, &str, usize, usize)] = &[
            // Code after a test module is product again.
            (
                SRC,
                "fn a() {}\n\n#[cfg(test)]\nmod tests {\n    fn b() {\n    }\n}\n\nfn c() {}\n",
                5,
                4,
            ),
            (SRC, "#[cfg(all(test, unix))]\nmod tests {\n}\n", 3, 0),
            (
                SRC,
                "#[cfg(test)]\n#[path = \"../tests/support/mod.rs\"]\nmod support;\nfn a() {}\n",
                3,
                1,
            ),
            (
                SRC,
                "#[cfg(test)]\n#[expect(\n    dead_code\n)]\nfn a(\n    b: u8,\n) {\n}\nfn c() {}\n",
                8,
                1,
            ),
            (SRC, "#[cfg(test)]\nuse a::{\n    b,\n};\nuse c;\n", 4, 1),
            (
                SRC,
                "#[cfg(test)]\nconst A: [u8; 1] = [\n    1,\n];\nuse c;\n",
                4,
                1,
            ),
            (SRC, "#[cfg(test)]\nfn a() {}\nfn b() {}\n", 2, 1),
            // A list in a raw string has a closing bracket at the same indent.
            (
                SRC,
                "#[cfg(test)]\nmod tests {\n    const A: &str = r#\"b = [\n]\n\"#;\n}\n",
                6,
                0,
            ),
            (
                SRC,
                "struct A {\n    #[cfg(test)]\n    b: bool,\n    c: bool,\n}\n",
                2,
                3,
            ),
            (SRC, "#[cfg(any(unix, test))]\nmod a {\n}\n", 0, 3),
            ("crates/a/tests/a.rs", "fn a() {}\n", 1, 0),
            ("crates/a/tests/support/mod.rs", "fn a() {}\n", 1, 0),
            ("crates/a/src/facts/testing.rs", "fn a() {}\n", 1, 0),
            ("crates/a/src/retest.rs", "fn a() {}\n", 0, 1),
            ("crates/a/build.rs", "fn a() {}\n", 0, 1),
            ("crates/range-test/src/main.rs", "fn a() {}\n", 1, 0),
            ("scripts/tests/test_a.sh", "true\n", 1, 0),
            ("range/up.sh", "true\n", 1, 0),
            ("scripts/merge.sh", "true\n", 0, 0),
            ("crates/xtask/src/main.rs", "fn a() {}\n", 0, 0),
            ("crates/a/tests/fixtures/a.json", "{}\n", 0, 0),
        ];
        for (path, text, tests, product) in rows {
            let want = Lines {
                tests: *tests,
                product: *product,
            };
            assert_eq!(count(path, text), want, "{path}: {text}");
        }
    }
}
