//! Which test program holds each test file of a crate.
//!
//! The files of `tests/` of a crate are modules of one program, `tests/it/main.rs`, because cargo
//! links a program for each file otherwise. Cargo then looks for no test file itself, so a file that
//! nobody adds to a program would silently not run. The test of this module finds such a file.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The main file of the one test program, and its name.
const MAIN: &str = "tests/it/main.rs";
const NAME: &str = "it";

/// The program of each file of `tests/`. A key is the name of the file without `.rs`.
pub(crate) type Programs = BTreeMap<String, String>;

/// Reads the test files of a crate. The error has one line for each fault.
pub(crate) fn programs(folder: &Path) -> Result<Programs, Vec<String>> {
    let read = |path: &str| fs::read_to_string(folder.join(path));
    let (mut files, mut mains) = (Vec::new(), Vec::new());
    for entry in fs::read_dir(folder.join("tests")).into_iter().flatten() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        if path.extension().is_some_and(|end| end == "rs") {
            files.push(name);
        } else if path.join("main.rs").is_file() {
            mains.push(name);
        }
    }
    files.sort();
    let main = match mains.as_slice() {
        [] => None,
        [one] if one == NAME => Some(read(MAIN).unwrap()),
        _ => return Err(vec![format!("only {MAIN} can be a main file: {mains:?}")]),
    };
    programs_of(&read("Cargo.toml").unwrap(), main.as_deref(), &files)
}

/// The same for the text of the manifest, the text of the main file and the names of the files.
fn programs_of(
    manifest: &str,
    main: Option<&str>,
    files: &[String],
) -> Result<Programs, Vec<String>> {
    if !manifest.lines().any(|line| line == "autotests = false") {
        // Cargo makes a program of each file.
        return match (files, main) {
            ([] | [_], None) => Ok(files.iter().map(|f| (f.clone(), f.clone())).collect()),
            _ => Err(vec![format!(
                "more than one test program: make {MAIN} and set autotests = false"
            )]),
        };
    }
    let mut wrong = Vec::new();
    // Each file with its program, as the manifest and the main file name them.
    let mut found: Vec<(String, String)> = Vec::new();
    let mut has_main = false;
    for (name, path) in entries(manifest, &mut wrong) {
        if (name.as_str(), path.as_str()) == (NAME, MAIN) {
            has_main = true;
        } else if path == format!("tests/{name}.rs") {
            found.push((name.clone(), name));
        } else {
            wrong.push(format!("the program {name} has the path {path}"));
        }
    }
    if has_main != main.is_some() {
        wrong.push(format!("{MAIN} needs an entry [[test]], and the entry it"));
    }
    let modules = modules(main.unwrap_or_default(), &mut wrong);
    found.extend(modules.into_iter().map(|file| (file, NAME.to_string())));
    let mut programs = Programs::new();
    for (file, program) in found {
        if !files.contains(&file) {
            wrong.push(format!("{program} names tests/{file}.rs, which is missing"));
        }
        if programs.insert(file.clone(), program).is_some() {
            wrong.push(format!("tests/{file}.rs is in two test programs"));
        }
    }
    for file in files.iter().filter(|file| !programs.contains_key(*file)) {
        wrong.push(format!(
            "tests/{file}.rs is in no test program, so its tests do not run: add it to {MAIN}"
        ));
    }
    match wrong.is_empty() {
        true => Ok(programs),
        false => Err(wrong),
    }
}

/// The name and the path of each `[[test]]`. Another key is wrong, because some keys turn the tests
/// of a program off.
fn entries(manifest: &str, wrong: &mut Vec<String>) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for entry in manifest.split("[[test]]\n").skip(1) {
        let lines = entry.lines().take_while(|line| !line.starts_with('['));
        let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
        let value = |line: &str, key: &str| {
            let value = line.strip_prefix(key)?.strip_prefix(" = \"")?;
            Some(value.strip_suffix('"')?.to_string())
        };
        match lines.collect::<Vec<_>>()[..] {
            [name, path] if value(name, "name").is_some() && value(path, "path").is_some() => {
                found.push((value(name, "name").unwrap(), value(path, "path").unwrap()));
            }
            ref other => wrong.push(format!(
                "a [[test]] has a name and a path, and no other key: {other:?}"
            )),
        }
    }
    found
}

/// The files of `tests/` that the main file takes in. It holds only pairs of a `#[path]` and a
/// `mod` line, so that no other attribute can leave a file out.
fn modules(main: &str, wrong: &mut Vec<String>) -> Vec<String> {
    let mut found = Vec::new();
    let lines = main.lines().map(str::trim);
    let mut lines = lines.filter(|line| !line.is_empty() && !line.starts_with("//"));
    while let Some(line) = lines.next() {
        let path = line
            .strip_prefix("#[path = \"../")
            .and_then(|path| path.strip_suffix(".rs\"]"));
        let module = path.and_then(|_| lines.next()).and_then(|line| {
            let module = line.strip_prefix("mod ")?.strip_suffix(';')?;
            Some(module.to_string())
        });
        match (path, module) {
            // What the test files share is in a folder, and is no test file.
            (Some(path), Some(_)) if path.contains('/') => {}
            (Some(path), Some(module)) if path == module => found.push(module),
            _ => wrong.push(format!("{MAIN} has a line of another form: {line}")),
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fault: a test file is in no program, so its tests silently do not run.
    #[test]
    fn each_test_file_is_in_one_test_program() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let (mut wrong, mut count) = (Vec::new(), 0);
        for entry in fs::read_dir(crates).unwrap() {
            let folder = entry.unwrap().path();
            if !folder.join("Cargo.toml").is_file() {
                continue;
            }
            let name = folder.file_name().unwrap().to_str().unwrap();
            match programs(&folder) {
                Ok(programs) => count += programs.len(),
                Err(faults) => {
                    wrong.extend(faults.iter().map(|fault| format!("crates/{name}: {fault}")));
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
        assert!(count > 100, "{count} test files");
    }

    /// Fault: a way to leave a test file out passes.
    #[test]
    fn a_file_that_does_not_run_is_found() {
        let off = "[package]\nautotests = false\n\n";
        let it = "[[test]]\nname = \"it\"\npath = \"tests/it/main.rs\"\n\n";
        let own = "# Why.\n[[test]]\nname = \"b\"\npath = \"tests/b.rs\"\n\n[features]\nx = []\n";
        let a = "//! Doc.\n\n#[path = \"../common/mod.rs\"]\nmod common;\n\n#[path = \"../a.rs\"]\nmod a;\n";
        let b = "#[path = \"../b.rs\"]\nmod b;\n";
        // The manifest, the main file and the names of the files, then the programs or a fault.
        type Row<'a> = (String, Option<String>, &'a str, Result<&'a str, &'a str>);
        let main = |text: &str| Some(text.to_string());
        let rows: Vec<Row> = vec![
            ("[package]\n".into(), None, "", Ok("")),
            ("[package]\n".into(), None, "a", Ok("a=a")),
            (
                "[package]\n".into(),
                None,
                "a b",
                Err("more than one test program"),
            ),
            (
                "[package]\n".into(),
                main(a),
                "a",
                Err("more than one test program"),
            ),
            (
                format!("{off}{it}"),
                main(&[a, b].concat()),
                "a b",
                Ok("a=it b=it"),
            ),
            (format!("{off}{it}{own}"), main(a), "a b", Ok("a=it b=b")),
            (
                format!("{off}{it}"),
                main(a),
                "a b",
                Err("tests/b.rs is in no test program"),
            ),
            (
                format!("{off}{it}"),
                main(&[a, "// mod b;\n"].concat()),
                "a b",
                Err("tests/b.rs is in no"),
            ),
            (
                off.into(),
                None,
                "a",
                Err("tests/a.rs is in no test program"),
            ),
            (off.into(), main(a), "a", Err("needs an entry [[test]]")),
            (
                format!("{off}{it}"),
                None,
                "",
                Err("needs an entry [[test]]"),
            ),
            (
                format!("{off}{it}{own}"),
                main(&[a, b].concat()),
                "a b",
                Err("tests/b.rs is in two"),
            ),
            (
                format!("{off}{it}"),
                main(&[a, b].concat()),
                "a",
                Err("tests/b.rs, which is missing"),
            ),
            (
                format!("{off}{it}"),
                main(&[a, "#[cfg(x)]\n", b].concat()),
                "a b",
                Err("another form: #[cfg(x)]"),
            ),
            (
                format!("{off}{it}"),
                main(&[a, "mod b { }\n"].concat()),
                "a",
                Err("another form: mod b { }"),
            ),
            (
                format!("{off}{it}"),
                main(&a.replace("mod a;", "mod c;")),
                "a",
                Err("another form"),
            ),
            (
                format!("{off}{it}").replace("main.rs\"\n", "main.rs\"\ntest = false\n"),
                main(a),
                "a",
                Err("no other key"),
            ),
            (
                format!("{off}{it}{}", own.replace("b.rs", "c.rs")),
                main(a),
                "a",
                Err("the path tests/c.rs"),
            ),
        ];
        for (manifest, main, files, want) in rows {
            let files: Vec<String> = files.split_whitespace().map(str::to_string).collect();
            let got = programs_of(&manifest, main.as_deref(), &files);
            let case = format!("{manifest}\n{main:?}\n{files:?}\n{got:?}");
            match (got, want) {
                (Ok(got), Ok(want)) => {
                    let got: Vec<String> = got.iter().map(|(f, p)| format!("{f}={p}")).collect();
                    assert_eq!(got.join(" "), want, "{case}");
                }
                (Err(got), Err(want)) => {
                    assert!(got.iter().any(|fault| fault.contains(want)), "{case}");
                }
                _ => panic!("{case}"),
            }
        }
    }
}
