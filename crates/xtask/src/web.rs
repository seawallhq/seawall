//! `web-build`: builds the page of `web/` into `web/dist/`, and with `--check` also runs its tests
//! and compares the page with a second build in another folder.
//!
//! `web/build.mjs` holds the checks of the sources and the bundle. This module installs the
//! packages, calls it, and puts the result in place. crates/xtask/README.md describes the order.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// What the copy for the second build leaves out, at the top of `web/`: the packages and the
/// outputs of the first build.
const NOT_COPIED: [&str; 4] = ["node_modules", "dist", "dist.new", "dist.old"];

/// Builds the page. The error is the reason, for one line.
pub fn web_build(workspace: &Path, check: bool) -> Result<(), String> {
    let web = workspace.join("web");
    let work = workspace.join("target").join("xtask");
    fs::create_dir_all(&work).map_err(|err| cannot("create", &work, &err))?;
    // Held until the function returns. The system frees it when the process dies.
    let _lock = lock(&work.join("web.lock"))?;

    remove_leftovers(&web)?;
    install(&web)?;
    if check {
        // The files stand here by their names: with a folder, Node 22 fails, and a pattern without a
        // match passes.
        run(
            &web,
            "node",
            &[
                "--test",
                "test/build.test.mjs",
                "test/lane.test.mjs",
                "test/session.test.mjs",
                "test/state.test.mjs",
            ],
        )?;
    }
    run(&web, "node", &["build.mjs", "dist.new"])?;
    if check {
        // Without a Chrome this test says so and passes, unless CI is set.
        run(&web, "node", &["--test", "test/browser.test.mjs"])?;
        let second = work.join("web-second");
        remove_folder(&second)?;
        copy_folder(&web, &second, &NOT_COPIED)?;
        install(&second)?;
        run(&second, "node", &["build.mjs", "dist.new"])?;
        let differences = compare(&web.join("dist.new"), &second.join("dist.new"))?;
        if !differences.is_empty() {
            return Err(format!(
                "the second build in {} differs: {}",
                second.display(),
                differences.join(", ")
            ));
        }
        remove_folder(&second)?;
    }
    swap(&web)?;
    let sums = web.join("dist").join("SHA256SUMS");
    let text = fs::read_to_string(&sums).map_err(|err| cannot("read", &sums, &err))?;
    print!("{text}");
    Ok(())
}

fn cannot(verb: &str, path: &Path, err: &io::Error) -> String {
    format!("cannot {verb} {}: {err}", path.display())
}

/// Takes the lock of this worktree, and waits for another run that holds it.
fn lock(path: &Path) -> Result<File, String> {
    let file = File::create(path).map_err(|err| cannot("create", path, &err))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            eprintln!("xtask: waiting for another web-build");
            file.lock().map_err(|err| cannot("lock", path, &err))?;
        }
        Err(TryLockError::Error(err)) => return Err(cannot("lock", path, &err)),
    }
    Ok(file)
}

/// Installs the packages of the lock file. No package runs code here. The two `--include` bring the
/// build tools also when the caller has `NODE_ENV=production`.
fn install(dir: &Path) -> Result<(), String> {
    run(
        dir,
        "npm",
        &[
            "ci",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--prefer-offline",
            "--include=dev",
            "--include=optional",
        ],
    )
}

/// Runs a program in a folder, its output going through to the caller.
fn run(dir: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    let what = || format!("{program} {}", args[0]);
    match Command::new(program).args(args).current_dir(dir).status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{} failed in {}: {status}", what(), dir.display())),
        Err(err) => Err(format!("cannot start {program}: {err}")),
    }
}

/// Removes a folder with all it holds, if it is there.
fn remove_folder(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(cannot("remove", path, &err)),
        _ => Ok(()),
    }
}

/// Removes what a run that was stopped left beside the page.
fn remove_leftovers(web: &Path) -> Result<(), String> {
    remove_folder(&web.join("dist.new"))?;
    remove_folder(&web.join("dist.old"))
}

/// The entries of a folder as their paths, with whether each one is a folder.
fn entries(dir: &Path) -> Result<Vec<(PathBuf, bool)>, String> {
    let read = || -> io::Result<Vec<(PathBuf, bool)>> {
        fs::read_dir(dir)?
            .map(|entry| {
                let entry = entry?;
                Ok((entry.path(), entry.file_type()?.is_dir()))
            })
            .collect()
    };
    read().map_err(|err| cannot("read", dir, &err))
}

/// Copies a folder into a new one, without the names of `left_out` at its top.
fn copy_folder(from: &Path, to: &Path, left_out: &[&str]) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|err| cannot("create", to, &err))?;
    for (path, is_dir) in entries(from)? {
        let name = path.file_name().unwrap_or_default();
        if left_out.iter().any(|out| OsStr::new(out) == name) {
            continue;
        }
        let copy = to.join(name);
        if is_dir {
            copy_folder(&path, &copy, &[])?;
        } else {
            fs::copy(&path, &copy).map_err(|err| cannot("copy", &path, &err))?;
        }
    }
    Ok(())
}

/// Reads every file below `dir` into `files`, by its path relative to `root`.
fn read_files(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<PathBuf, Vec<u8>>,
) -> Result<(), String> {
    for (path, is_dir) in entries(dir)? {
        if is_dir {
            read_files(root, &path, files)?;
        } else {
            let bytes = fs::read(&path).map_err(|err| cannot("read", &path, &err))?;
            let name = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            files.insert(name, bytes);
        }
    }
    Ok(())
}

/// The names of the files that are not the same in both folders, or that only one of them has.
fn compare(first: &Path, second: &Path) -> Result<Vec<String>, String> {
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    read_files(first, first, &mut a)?;
    read_files(second, second, &mut b)?;
    let mut names: Vec<&PathBuf> = a.keys().chain(b.keys()).collect();
    names.sort();
    names.dedup();
    Ok(names
        .into_iter()
        .filter(|name| a.get(*name) != b.get(*name))
        .map(|name| name.display().to_string())
        .collect())
}

/// Puts `dist.new` in the place of `dist`. The old page moves aside in one step and is removed
/// last, so `dist` never holds a part of a page.
fn swap(web: &Path) -> Result<(), String> {
    let (dist, new, old) = (web.join("dist"), web.join("dist.new"), web.join("dist.old"));
    let had_page = match fs::rename(&dist, &old) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(cannot("rename", &dist, &err)),
    };
    if let Err(err) = fs::rename(&new, &dist) {
        let reason = cannot("rename", &new, &err);
        if had_page && let Err(back) = fs::rename(&old, &dist) {
            return Err(format!(
                "{reason}, and the old page stays in {}: {back}",
                old.display()
            ));
        }
        return Err(reason);
    }
    remove_folder(&old)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new, empty folder for one test.
    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-web-{}-{name}", std::process::id()));
        remove_folder(&dir).unwrap();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put(root: &Path, name: &str, text: &str) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn names(root: &Path) -> Vec<String> {
        let mut files = BTreeMap::new();
        read_files(root, root, &mut files).unwrap();
        files.keys().map(|p| p.display().to_string()).collect()
    }

    #[test]
    fn finds_each_difference_between_two_builds() {
        let root = folder("compare");
        let (a, b) = (root.join("a"), root.join("b"));
        for dir in [&a, &b] {
            put(dir, "app.js", "1");
            put(dir, "fonts/Geist.woff2", "2");
        }
        assert_eq!(compare(&a, &b), Ok(vec![]));
        put(&b, "fonts/Geist.woff2", "3");
        assert_eq!(compare(&a, &b), Ok(vec!["fonts/Geist.woff2".to_string()]));
        put(&b, "fonts/Geist.woff2", "2");
        put(&b, "extra", "");
        assert_eq!(compare(&a, &b), Ok(vec!["extra".to_string()]));
        assert_eq!(compare(&b, &a), Ok(vec!["extra".to_string()]));
        remove_folder(&root).unwrap();
    }

    #[test]
    fn copies_the_sources_without_packages_and_outputs() {
        let root = folder("copy");
        let web = root.join("web");
        for name in [
            ".npmrc",
            "build.mjs",
            "dist.new/app.js",
            "dist.old/app.js",
            "dist/app.js",
            "node_modules/x/index.js",
            "src/dist/kept.ts",
            "src/main.tsx",
        ] {
            put(&web, name, name);
        }
        let copy = root.join("copy");
        copy_folder(&web, &copy, &NOT_COPIED).unwrap();
        assert_eq!(
            names(&copy),
            [".npmrc", "build.mjs", "src/dist/kept.ts", "src/main.tsx"]
        );
        assert_eq!(
            fs::read_to_string(copy.join("src/main.tsx")).unwrap(),
            "src/main.tsx"
        );
        remove_folder(&root).unwrap();
    }

    #[test]
    fn swaps_the_page_whole_or_not_at_all() {
        let web = folder("swap");
        let page = || fs::read_to_string(web.join("dist/app.js")).unwrap();

        // No page yet.
        put(&web, "dist.new/app.js", "1");
        swap(&web).unwrap();
        assert_eq!((page().as_str(), names(&web).len()), ("1", 1));

        // An old page with a file that the new one lacks, and the leftovers of a run that was stopped.
        put(&web, "dist/old.js", "old");
        put(&web, "dist.old/part.js", "part");
        put(&web, "dist.new/part.js", "part");
        remove_leftovers(&web).unwrap();
        put(&web, "dist.new/app.js", "2");
        swap(&web).unwrap();
        assert_eq!(names(&web), ["dist/app.js"]);
        assert_eq!(page(), "2");

        // No new page: the old one stays.
        assert!(swap(&web).is_err());
        assert_eq!(names(&web), ["dist/app.js"]);
        assert_eq!(page(), "2");
        remove_folder(&web).unwrap();
    }
}
