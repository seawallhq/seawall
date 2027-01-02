//! Only the runner starts a program or changes a file for a step. This test reads the source of the
//! helper and of `protocol`, and holds each file to a table of what it may name. A file that the
//! table does not list may name nothing that is guarded, so a new file is refused until somebody
//! adds it here on purpose.
//!
//! The test reads text, with no types. It finds a mistake, and not an author who hides a call on
//! purpose. It runs on every host, because the write side compiles on Linux only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// One source file: its path from the folder `crates`, and its text.
type Source = (String, String);

// --- The table ----------------------------------------------------------------------------------

/// The crates whose files are read.
const ROOTS: [&str; 2] = ["helper/src", "protocol/src"];

/// Files that must be there. Without them the test looks in the wrong place.
const REQUIRED: [&str; 6] = [
    "helper/src/reader.rs",
    "helper/src/run.rs",
    "helper/src/runner.rs",
    "helper/src/saved.rs",
    "helper/src/write.rs",
    "protocol/src/recipe.rs",
];

/// Names that no file of the two crates may use outside an entry of [`ALLOWED`].
const GUARDED: [&str; 6] = ["process", "Program", "fs", "rustix", "libc", "extern"];

/// Modules of the helper that are also guarded there. `protocol` cannot reach them. The module
/// `fsops` is not guarded, but each of its functions that changes something is, by its name.
const GUARDED_IN_HELPER: [&str; 2] = ["run", "inspect"];

/// The methods of `Target` and the functions of `run` that start a program or read a fact. They are
/// guarded in the helper after a `::`, and after a `.` when a call follows.
const STARTERS: [&str; 10] = [
    "capture",
    "status",
    "status_with_input",
    "run_through",
    "run_with_input",
    "run_with_stderr",
    "run_within",
    "run_or_leave",
    "run_this_or_leave",
    "read_fact",
];

/// The functions of `fsops` that write a file of the target.
const TARGET_WRITERS: [&str; 5] = [
    "ensure_owned_dir",
    "remove_synced",
    "restore_copy",
    "write_replace",
    "write_replace_keep",
];

/// The functions of `fsops` that write the state folder.
const STATE_WRITERS: [&str; 11] = [
    "copy_new",
    "create_new",
    "ensure_dir_with_mode",
    "fill",
    "make_private_dir",
    "remove_tree",
    "rename",
    "sync_file",
    "sync_files",
    "touch",
    "write_new",
];

/// The functions of `fsops` that both sides need.
const SHARED_WRITERS: [&str; 2] = ["remove_file", "sync_dir"];

/// The functions of `fsops` that start a write mode: the lock file, which it makes when it is
/// missing, and the mask.
const MODE_WRITERS: [&str; 2] = ["open_lock", "private_umask"];

/// The functions of `fsops` that change nothing. They are free.
const READS: [&str; 52] = [
    "as_sshd",
    "check_owned_dir",
    "entry_at_mount",
    "exists",
    "exists_or_link",
    "folder_below",
    "glob",
    "glob_existing",
    "has_entry",
    "has_sign",
    "is_dir_no_follow",
    "is_directory",
    "is_executable",
    "is_file",
    "is_link",
    "is_read_only",
    "is_regular",
    "kernel_release",
    "kind",
    "list_config",
    "list_meta",
    "list_names",
    "list_owned_dir",
    "list_parts",
    "lock",
    "lock_behind_signs",
    "lock_is_free",
    "lock_within",
    "look_no_links",
    "lstat_meta",
    "matches_name",
    "meta_in",
    "mount_list",
    "null_stdin",
    "one_reading",
    "open_no_follow",
    "put_sign",
    "read_config",
    "read_config_max",
    "read_link",
    "read_no_follow_max",
    "read_owned_file",
    "read_self_cgroup",
    "read_self_mounts",
    "read_target_mounts",
    "read_text",
    "read_with_meta",
    "resolve",
    "stamp",
    "stat_meta",
    "take_sign_away",
    "temporary_name",
];

/// What a file may name: the end of its path, the guarded names, and the words around them. The
/// words are tokens with a blank between them, and the guarded name is one of them. `*` allows
/// every use. A path that ends in `/` is a folder.
const ALLOWED: &[(&str, &[&str], &[&str])] = &[
    ("helper/src/fsops.rs", &["fs", "rustix"], &["*"]),
    (
        "helper/src/fsops.rs",
        &["process"],
        &[
            "rustix :: process :: umask",
            // The sign of a run that waits for the lock.
            "rustix :: process :: Flock :: from",
            "rustix :: process :: FlockType",
            "rustix :: process :: fcntl_getlk",
        ],
    ),
    // The filter of the SSH fix and the firewall fix tries three calls on its own process, which it then may not make.
    (
        "helper/src/filter.rs",
        &["fs", "process", "rustix"],
        &[
            "use rustix :: fs :: FlockOperation",
            "use rustix :: io :: Errno",
            "use rustix :: process :: {",
            "std :: fs :: File :: open",
            "rustix :: fs :: flock",
            "rustix :: fs :: fcntl_lock",
        ],
    ),
    ("helper/src/fsops.rs", &TARGET_WRITERS, &["*"]),
    ("helper/src/fsops.rs", &STATE_WRITERS, &["*"]),
    ("helper/src/fsops.rs", &SHARED_WRITERS, &["*"]),
    ("helper/src/fsops.rs", &MODE_WRITERS, &["*"]),
    // The one file that starts a program.
    (
        "helper/src/run.rs",
        &["process"],
        &[
            "std :: process :: { Child , Command , Stdio , id }",
            "rustix :: process :: setpriority_process (",
        ],
    ),
    (
        "helper/src/run.rs",
        &["rustix"],
        &["rustix :: process :: setpriority_process ("],
    ),
    ("helper/src/run.rs", &["Program", "run"], &["*"]),
    ("helper/src/run.rs", &STARTERS, &["*"]),
    // The one file of the write side that uses it, and that changes a file of the target.
    ("helper/src/runner.rs", &["Program", "run"], &["*"]),
    ("helper/src/runner.rs", &STARTERS, &["*"]),
    (
        "helper/src/runner.rs",
        &["inspect"],
        &[
            "inspect :: { self , Host , PENDING_DIR , RealHost , STATE_DIR }",
            // The facts with no limit of time. The two reads of the SSH configuration are not here, because
            // they can wait for ever, and this process has the lock.
            "match self . time_for ( fact ) { None = > inspect :: run_on ( & self . host , fact",
            // The look, in a process of its own that has no lock.
            "pub fn look ( service : bool ) - > Result < ( ) , String > { inspect :: ssh_config_in_sight ( service )",
        ],
    ),
    // The two readers, each with one fixed program.
    (
        "helper/src/program_reader.rs",
        &["Program"],
        &[
            "protocol :: tables :: Program ;",
            "program : Program ,",
            "Program :: Sshd",
            "Program :: Nft",
        ],
    ),
    (
        "helper/src/program_reader.rs",
        &["run", "run_with_stderr"],
        &[
            "crate :: run :: { self , Output , RunError }",
            "run :: run ( Program :: Sshd , call",
            "run :: run_with_stderr ( Program :: Nft , call",
        ],
    ),
    ("helper/src/runner.rs", &TARGET_WRITERS, &["*"]),
    ("helper/src/runner.rs", &SHARED_WRITERS, &["*"]),
    // The state folder: the saved state of a plan with its name, and the nonces.
    (
        "helper/src/saved.rs",
        &[
            "copy_new",
            "create_new",
            "ensure_dir_with_mode",
            "make_private_dir",
            "remove_file",
            "remove_tree",
            "rename",
            "sync_dir",
            "sync_file",
            "sync_files",
            "touch",
            "write_new",
        ],
        &["*"],
    ),
    (
        "helper/src/signature.rs",
        &[
            "create_new",
            "fill",
            "make_private_dir",
            "remove_file",
            "sync_dir",
            "sync_file",
        ],
        &["*"],
    ),
    // The order of the modes.
    (
        "helper/src/write.rs",
        &["process"],
        &["std :: process :: id ( )"],
    ),
    (
        "helper/src/write.rs",
        &["inspect"],
        &["crate :: inspect :: LOCK_FILE ;"],
    ),
    ("helper/src/write.rs", &MODE_WRITERS, &["*"]),
    // The read side.
    ("helper/src/inspect/", &["Program"], &["*"]),
    ("protocol/src/", &["Program"], &["*"]),
    (
        "helper/src/inspect/mod.rs",
        &["run"],
        &[
            "crate :: run :: { self , Output , RunError }",
            "run :: run ( program , args , self . family ( ) )",
            // The same start of sshd, which ends after a time in a fix.
            "run :: run_or_leave ( Program :: Sshd , args , self . family ( ) , limit )",
            "run :: run_with_stderr ( program , args , self . family ( ) )",
            "run :: run_through ( program , args , input , self . family ( ) )",
            "run :: run_within ( program , args , family , time , MAX_ANSWER )",
            "run :: lowest_priority ( )",
        ],
    ),
    (
        "helper/src/inspect/mod.rs",
        &["run_within"],
        &["run :: run_within ( program , args , family , time , MAX_ANSWER )"],
    ),
    (
        "helper/src/inspect/mod.rs",
        &["run_or_leave"],
        &["run :: run_or_leave ( Program :: Sshd , args , self . family ( ) , limit )"],
    ),
    // The walk names its programs and starts them through the function that `inspect` gives it.
    ("helper/src/scan.rs", &["Program"], &["*"]),
    (
        "helper/src/scan.rs",
        &["inspect", "run"],
        &[
            "crate :: inspect :: Cannot ;",
            "crate :: run :: { RunError , Within }",
        ],
    ),
    (
        "helper/src/scan/time.rs",
        &["Program", "run"],
        &[
            "tables :: Program ;",
            "program : Program ,",
            "crate :: run :: { Output , Within }",
        ],
    ),
    (
        "helper/src/scan/owners.rs",
        &["Program"],
        &["tables :: Program ;", "Program :: Getent"],
    ),
    (
        "helper/src/scan/packages.rs",
        &["Program"],
        &["tables :: Program ;", "Program :: Dpkg"],
    ),
    (
        "helper/src/inspect/",
        &["run_through"],
        &[
            "run :: run_through ( program , args , input , self . family ( ) )",
            "own . run_through ( program , args , input )",
            ". run_through ( Program :: Cvtsudoers",
        ],
    ),
    // The host of the check service passes its calls on, and it is a file of that folder.
    (
        "helper/src/inspect/service.rs",
        &["run", "run_with_stderr"],
        &[
            "crate :: run :: { Output , RunError }",
            "own . run_with_stderr ( program , args )",
        ],
    ),
    (
        "helper/src/inspect/mod.rs",
        &["run_with_stderr"],
        &[
            "run :: run_with_stderr ( program , args , self . family ( ) )",
            ". run_with_stderr ( Program :: Nft",
        ],
    ),
    (
        "helper/src/inspect/listening_ports.rs",
        &["run_with_stderr"],
        &[". run_with_stderr ( Program :: Ss"],
    ),
    (
        "helper/src/inspect/kmod.rs",
        &["run_with_stderr"],
        &[". run_with_stderr ( Program :: Modprobe"],
    ),
    ("helper/src/inspect/", &["run"], &["fn run", ". run ("]),
    (
        "helper/src/inspect/mod.rs",
        &["fs"],
        &["rustix :: fs :: FileType ;", "std :: fs :: File :: from ("],
    ),
    (
        "helper/src/inspect/mod.rs",
        &["rustix"],
        &["rustix :: fs :: FileType ;"],
    ),
    (
        "helper/src/files.rs",
        &["inspect"],
        &["use crate :: inspect :: { Cannot ,"],
    ),
    ("helper/src/lib.rs", &["inspect"], &["pub mod inspect ;"]),
    ("helper/src/lib.rs", &["run"], &["pub mod run ;"]),
    (
        "helper/src/main.rs",
        &["process"],
        &["use std :: process :: ExitCode ;"],
    ),
    (
        "helper/src/main.rs",
        &["inspect"],
        &[
            "use helper :: inspect :: { self , PENDING_DIR } ;",
            "inspect :: run (",
            "inspect :: batch (",
            "inspect :: service :: run (",
            "inspect :: service :: batch (",
            "inspect :: Cannot (",
        ],
    ),
    (
        "helper/src/main.rs",
        &["run"],
        &["inspect :: run (", "inspect :: service :: run ("],
    ),
];

// --- The reader of Rust text --------------------------------------------------------------------

/// The tokens of a Rust text: names, numbers, `::` and single signs. Comments are left out. A
/// string or a character is the token `""`, and a lifetime is left out.
fn tokens(source: &str) -> Vec<String> {
    let text: Vec<char> = source.chars().collect();
    let at = |i: usize| text.get(i).copied().unwrap_or('\0');
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    // The index after a string or character that starts with the sign at i.
    let quoted = |mut i: usize| {
        let end = at(i);
        i += 1;
        while i < text.len() && at(i) != end {
            i += if at(i) == '\\' { 2 } else { 1 };
        }
        i + 1
    };
    let mut found = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let c = at(i);
        if c == '/' && at(i + 1) == '/' {
            while i < text.len() && at(i) != '\n' {
                i += 1;
            }
        } else if c == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            while i < text.len() {
                match (at(i), at(i + 1)) {
                    ('/', '*') => (depth, i) = (depth + 1, i + 2),
                    ('*', '/') => (depth, i) = (depth - 1, i + 2),
                    _ => i += 1,
                }
                if depth == 0 {
                    break;
                }
            }
        } else if c == '"' {
            i = quoted(i);
            found.push("\"\"".to_string());
        } else if c == '\'' {
            if at(i + 1) == '\\' || at(i + 2) == '\'' {
                i = quoted(i);
                found.push("\"\"".to_string());
            } else {
                i += 1;
                while is_word(at(i)) {
                    i += 1;
                }
            }
        } else if is_word(c) {
            let start = i;
            while is_word(at(i)) {
                i += 1;
            }
            let word: String = text[start..i].iter().collect();
            let raw = matches!(word.as_str(), "r" | "br" | "cr");
            let hashes = (i..).take_while(|&k| at(k) == '#').count();
            if raw && at(i + hashes) == '"' {
                i += hashes + 1;
                while i < text.len() && !(at(i) == '"' && (1..=hashes).all(|k| at(i + k) == '#')) {
                    i += 1;
                }
                i += hashes + 1;
                found.push("\"\"".to_string());
            } else if word == "r" && hashes == 1 && is_word(at(i + 1)) {
                // A raw name: the name without its prefix is the next token.
                i += 1;
            } else if matches!(word.as_str(), "b" | "c") && matches!(at(i), '"' | '\'') {
                i = quoted(i);
                found.push("\"\"".to_string());
            } else {
                found.push(word);
            }
        } else if c == ':' && at(i + 1) == ':' {
            found.push("::".to_string());
            i += 2;
        } else {
            if !c.is_whitespace() {
                found.push(c.to_string());
            }
            i += 1;
        }
    }
    found
}

/// The index after the bracket that closes the one at `open`.
fn after_bracket(tokens: &[String], open: usize) -> usize {
    let mut depth = 0;
    for (i, token) in tokens.iter().enumerate().skip(open) {
        match token.as_str() {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return i + 1;
        }
    }
    tokens.len()
}

/// Whether the tokens at `i` are these words.
fn starts_with(tokens: &[String], i: usize, words: &str) -> bool {
    words
        .split(' ')
        .enumerate()
        .all(|(k, word)| tokens.get(i + k).is_some_and(|t| t == word))
}

/// The attributes that keep an item out of every build but a test build.
const TEST_ONLY: [&str; 2] = ["# [ cfg ( test ) ]", "# [ cfg ( all ( test ,"];

/// The tokens of the production code of a file, and the modules that it declares with a file of
/// their own: the name, and whether the line has an attribute of [`TEST_ONLY`]. A test module in
/// the file is left out.
fn production(source: &str) -> (Vec<String>, Vec<(String, bool)>) {
    let all = tokens(source);
    let (mut kept, mut modules) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < all.len() {
        let is_test = TEST_ONLY.iter().any(|cfg| starts_with(&all, i, cfg));
        // The item after the attributes and the visibility.
        let mut item = i;
        if is_test {
            while starts_with(&all, item, "# [") {
                item = after_bracket(&all, item + 1);
            }
            if starts_with(&all, item, "pub") {
                item += 1;
                if starts_with(&all, item, "(") {
                    item = after_bracket(&all, item);
                }
            }
        }
        if starts_with(&all, item, "mod") {
            let name = all.get(item + 1).cloned().unwrap_or_default();
            if starts_with(&all, item + 2, ";") {
                modules.push((name, is_test));
                // The attributes of a test module are left out, so its `#[path]` is free.
                kept.extend_from_slice(&all[item..item + 3]);
                i = item + 3;
                continue;
            }
            if is_test && starts_with(&all, item + 2, "{") {
                i = after_bracket(&all, item + 2);
                continue;
            }
        }
        kept.push(all[i].clone());
        i += 1;
    }
    (kept, modules)
}

/// The two places of the file of a module that `parent` declares.
fn module_files(parent: &str, name: &str) -> [String; 2] {
    let (folder, file) = parent.rsplit_once('/').unwrap_or(("", parent));
    let folder = match file {
        "lib.rs" | "main.rs" | "mod.rs" => folder.to_string(),
        _ => format!("{folder}/{}", file.trim_end_matches(".rs")),
    };
    [
        format!("{folder}/{name}.rs"),
        format!("{folder}/{name}/mod.rs"),
    ]
}

// --- The check ----------------------------------------------------------------------------------

/// Whether an entry of the table allows the name at `i`.
fn is_allowed(file: &str, tokens: &[String], i: usize) -> bool {
    let name = tokens[i].as_str();
    ALLOWED
        .iter()
        .filter(|(path, names, _)| {
            let same_file = if path.ends_with('/') {
                file.starts_with(path)
            } else {
                file == *path
            };
            same_file && names.contains(&name)
        })
        .flat_map(|(_, _, contexts)| contexts.iter())
        .any(|context| {
            *context == "*"
                || context
                    .split(' ')
                    .enumerate()
                    .filter(|(_, word)| *word == name)
                    .any(|(k, _)| i >= k && starts_with(tokens, i - k, context))
        })
}

/// Whether the name at `i` needs an entry of the table.
fn is_guarded(file: &str, tokens: &[String], i: usize) -> bool {
    let name = tokens[i].as_str();
    if GUARDED.contains(&name) {
        return true;
    }
    if !file.starts_with("helper/") {
        return false;
    }
    let before = i.checked_sub(1).map_or("", |k| tokens[k].as_str());
    let is_call = starts_with(tokens, i + 1, "(");
    let is_function = before == "::" || (before == "." && is_call);
    // `Result::inspect` is something else than the module.
    (GUARDED_IN_HELPER.contains(&name) && !(name == "inspect" && before == "." && is_call))
        || (STARTERS.contains(&name) && is_function)
        || (writers().any(|writer| writer == name) && !(before == "." && is_call))
}

/// The functions of `fsops` that need an entry of the table.
fn writers() -> impl Iterator<Item = &'static str> {
    TARGET_WRITERS
        .into_iter()
        .chain(STATE_WRITERS)
        .chain(SHARED_WRITERS)
        .chain(MODE_WRITERS)
}

/// Every use of a guarded name that the table does not allow, as `<file>: <words around it>`.
fn refused(sources: &[Source]) -> Vec<String> {
    let read: Vec<_> = sources
        .iter()
        .map(|(file, source)| (file.as_str(), seen(file, source)))
        .collect();
    let files_of = |test: bool| -> BTreeSet<String> {
        read.iter()
            .flat_map(|(file, s)| s.1.iter().map(move |module| (file, module)))
            .filter(|(_, (_, is_test))| *is_test == test)
            .flat_map(|(file, (name, _))| module_files(file, name))
            .collect()
    };
    let (test_files, other_files) = (files_of(true), files_of(false));
    let mut found = Vec::new();
    for (file, s) in &read {
        if test_files.contains(*file) && !other_files.contains(*file) {
            continue;
        }
        found.extend_from_slice(&s.2);
    }
    found
}

/// The production tokens of a file, its modules, and what it refuses.
type Seen = std::sync::Arc<(Vec<String>, Vec<(String, bool)>, Vec<String>)>;

/// Reads one file, and keeps the result for the next case with the same file name and the same text.
fn seen(file: &str, source: &str) -> Seen {
    static SEEN: std::sync::Mutex<std::collections::BTreeMap<(String, String), Seen>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let key = (file.to_string(), source.to_string());
    if let Some(s) = SEEN.lock().unwrap().get(&key) {
        return s.clone();
    }
    let (tokens, modules) = production(source);
    let found = refused_in(file, &tokens);
    let s = Seen::new((tokens, modules, found));
    SEEN.lock().unwrap().insert(key, s.clone());
    s
}

/// What the production tokens of one file refuse.
fn refused_in(file: &str, tokens: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    let mut refuse = |i: usize| {
        let around = i.saturating_sub(4)..tokens.len().min(i + 5);
        found.push(format!("{file}: {}", tokens[around].join(" ")));
    };
    for i in 0..tokens.len() {
        if is_guarded(file, tokens, i) && !is_allowed(file, tokens, i) {
            refuse(i);
        }
        // Text from another file, which this test would not see.
        if starts_with(tokens, i, "include !") {
            refuse(i);
        }
        if starts_with(tokens, i, "# [") || starts_with(tokens, i, "# ! [") {
            let open = if tokens[i + 1] == "[" { i + 1 } else { i + 2 };
            (open..after_bracket(tokens, open))
                .filter(|&k| tokens[k] == "path")
                .for_each(&mut refuse);
        }
        // A second way to a guarded module.
        if tokens[i] == "pub" {
            let mut start = i + 1;
            if starts_with(tokens, start, "(") {
                start = after_bracket(tokens, start);
            }
            if starts_with(tokens, start, "use")
                && tokens[start..].iter().take_while(|t| *t != ";").any(|t| {
                    t == "std"
                        || GUARDED.contains(&t.as_str())
                        || GUARDED_IN_HELPER.contains(&t.as_str())
                })
            {
                refuse(i);
            }
        }
    }
    found
}

// --- The files of the repository ----------------------------------------------------------------

fn crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the folder crates")
        .to_path_buf()
}

fn read_folder(crates: &Path, folder: &Path, sources: &mut Vec<Source>) {
    for entry in fs::read_dir(folder).expect("a source folder") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            read_folder(crates, &path, sources);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path.strip_prefix(crates).expect("a path in crates");
            let text = fs::read_to_string(&path).expect("a source file");
            sources.push((name.to_str().expect("a UTF-8 path").to_string(), text));
        }
    }
}

/// Every source file of the two crates.
fn sources() -> Vec<Source> {
    let (crates, mut sources) = (crates(), Vec::new());
    for root in ROOTS {
        read_folder(&crates, &crates.join(root), &mut sources);
    }
    sources.sort();
    for file in REQUIRED {
        assert!(sources.iter().any(|(name, _)| name == file), "no {file}");
    }
    sources
}

/// What the check refuses when `code` stands before the text of `file`, which can be a new file.
fn refused_with(file: &str, code: &str) -> Vec<String> {
    let mut sources = sources();
    match sources.iter_mut().find(|(name, _)| name == file) {
        Some((_, text)) => *text = format!("{code}\n{text}"),
        None => sources.push((file.to_string(), code.to_string())),
    }
    refused(&sources)
}

// --- The tests ----------------------------------------------------------------------------------

#[test]
fn only_the_runner_starts_a_program_or_changes_a_file() {
    let found = refused(&sources());
    assert!(
        found.is_empty(),
        "runner_only: a step starts a program or changes a file outside crates/helper/src/runner.rs. \
         Describe it in crates/protocol/src/recipe.rs, so that the runner does it:\n{}",
        found.join("\n")
    );
}

/// Each case of a file and a text that must be refused, with the name that gives it away.
#[test]
fn a_side_door_is_refused() {
    const WRITE: &str = "helper/src/write.rs";
    const SAVED: &str = "helper/src/saved.rs";
    const READER: &str = "helper/src/reader.rs";
    const RECIPE: &str = "protocol/src/recipe.rs";
    let start = "fn f() { std::process::Command::new(\"/bin/true\").status(); }";
    for (file, code, name) in [
        (WRITE, start, "process"),
        (WRITE, "use std::process as p;", "process"),
        (WRITE, "use std::process::*;", "process"),
        (WRITE, "use std::{process::Command, io};", "process"),
        (WRITE, "use std::process::{Command, id};", "process"),
        (WRITE, "use std::r#process::Command;", "process"),
        (WRITE, "fn f() { crate::run::status(p, &[]); }", "run"),
        (WRITE, "use crate::run as go;", "run"),
        (WRITE, "use crate::{run, saved};", "run"),
        (WRITE, "fn f() { target.status(p, &[]); }", "status"),
        (WRITE, "fn f() { target.capture(p, &[]); }", "capture"),
        (
            WRITE,
            "fn f() { target.status_with_input(p, &[], b\"\"); }",
            "status_with_input",
        ),
        (
            WRITE,
            "fn f() { target.read_fact(fact, None); }",
            "read_fact",
        ),
        (
            WRITE,
            "fn f() { Target::status(target, p, &[]); }",
            "status",
        ),
        (WRITE, "const F: X = Target::status;", "status"),
        (WRITE, "const P: X = Program::Nft;", "Program"),
        (
            WRITE,
            "fn f() { fsops::write_replace(d, n, b, o, m); }",
            "write_replace",
        ),
        (
            WRITE,
            "use crate::fsops::remove_synced as gone;",
            "remove_synced",
        ),
        (WRITE, "fn f() { fsops::write_new(p, b\"\"); }", "write_new"),
        (WRITE, "fn f() { std::fs::write(p, b\"\"); }", "fs"),
        (WRITE, "use rustix::io::write;", "rustix"),
        (
            WRITE,
            "use crate::inspect::{Host, RealHost};\nfn f() { RealHost.run(call.program(), &[\"-t\"]); }",
            "inspect",
        ),
        (WRITE, "use crate::inspect::*;", "inspect"),
        (WRITE, "use crate::inspect as i;", "inspect"),
        (WRITE, "fn f() { crate::inspect::batch(b\"\"); }", "inspect"),
        (WRITE, "extern crate std as s;", "extern"),
        (WRITE, "include!(\"other.txt\");", "include"),
        (WRITE, "#[path = \"other.txt\"] mod other;", "path"),
        (
            WRITE,
            "#[cfg_attr(unix, path = \"other.txt\")] mod other;",
            "path",
        ),
        (SAVED, "fn f() { target.status(p, &[]); }", "status"),
        (
            SAVED,
            "fn f() { fsops::write_replace(d, n, b, o, m); }",
            "write_replace",
        ),
        (
            SAVED,
            "fn f() { fsops::restore_copy(p, d, n); }",
            "restore_copy",
        ),
        (
            SAVED,
            "fn f() { fsops::remove_synced(p); }",
            "remove_synced",
        ),
        ("helper/src/runner.rs", start, "process"),
        (
            "helper/src/runner.rs",
            "fn f() { std::fs::write(p, b\"\"); }",
            "fs",
        ),
        (
            "helper/src/runner.rs",
            "fn f() { fsops::write_new(p, b\"\"); }",
            "write_new",
        ),
        (
            "helper/src/runner.rs",
            "pub use crate::run::status as go;",
            "pub",
        ),
        (
            "helper/src/runner.rs",
            "pub(crate) use crate::run::{self};",
            "pub",
        ),
        (
            "helper/src/fsops.rs",
            "pub use std::fs::write as put;",
            "pub",
        ),
        ("helper/src/fsops.rs", start, "process"),
        ("helper/src/steps/new.rs", start, "process"),
        (
            "helper/src/steps/new.rs",
            "fn f() { target.status(p, &[]); }",
            "status",
        ),
        (
            "helper/src/steps/new.rs",
            "fn f() { fsops::touch(p); }",
            "touch",
        ),
        (READER, start, "process"),
        (READER, "fn f() { crate::run::run(p, &[]); }", "run"),
        (
            READER,
            "fn f() { fsops::write_new(p, b\"\"); }",
            "write_new",
        ),
        (READER, "fn f() { std::fs::write(p, b\"\"); }", "fs"),
        (RECIPE, start, "process"),
        (RECIPE, "fn f() { std::fs::write(p, b\"\"); }", "fs"),
    ] {
        let found = refused_with(file, code);
        assert!(
            found.iter().any(|line| {
                line.starts_with(file) && line.split(' ').any(|token| token == name)
            }),
            "{file} may hold: {code}\n{found:?}"
        );
    }
}

/// A program start right after a text that a reader can take for the start or the end of a string,
/// a comment or a test module. Each must be refused, so the reader does not lose its place.
#[test]
fn a_program_start_after_a_string_or_a_comment_is_refused() {
    for before in [
        "const Q: char = '\"';",
        "const Q: u8 = b'\"';",
        "const Q: char = '\\'';",
        "const Q: char = '\\\\';",
        "const Q: char = '\\u{22}';",
        "const Q: &str = \"a \\\" b\";",
        "const Q: &str = \"a \\\\\";",
        "const Q: &[u8] = b\"a \\\" b\";",
        "const Q: &str = r\"a \\\";",
        "const Q: &str = r#\"a \" b\"#;",
        "const Q: &[u8] = br##\"a \"# b\"##;",
        "/* a /* b */ \" */",
        "/** a ' */",
        "// a \" b",
        "fn g<'a>(x: &'a str) -> &'a str { x }",
        "fn g() { 'a: loop { break 'a; } }",
        "#[cfg(test)] mod t { const Q: &str = \"}\"; fn g() { } }",
        "#[cfg(test)] #[allow(unused)] pub(crate) mod t { }",
    ] {
        let code = format!("{before}\nfn f() {{ std::process::Command::new(p); }}");
        assert_eq!(
            refused_with("helper/src/write.rs", &code).len(),
            1,
            "{before}"
        );
    }
}

#[test]
fn a_comment_a_string_and_a_test_module_may_name_everything() {
    for code in [
        "// std::process::Command::new(p)",
        "/// std::process::Command::new(p)\nfn f() {}",
        "/* a /* b */ std::process::Command::new(p) */",
        "const Q: &str = \"std::process::Command::new(p)\";",
        "const Q: &str = r#\"a \" std::process::Command::new(p)\"#;",
        "const Q: &[u8] = b\"std::process::Command::new(p)\";",
        "#[cfg(test)] mod t { fn f() { std::process::Command::new(p); } }",
        "#[cfg(test)]\n#[allow(unused)]\npub(crate) mod t { fn f() { std::fs::write(p, b\"\"); } }",
        "fn f() { let status = 1; saved.status == status; }",
        "fn f() { result.inspect(|x| go(x)); }",
    ] {
        let found = refused_with("helper/src/write.rs", code);
        assert!(found.is_empty(), "{code}\n{found:?}");
    }
    // Only the test build leaves a module out.
    let code = "#[cfg(not(test))] mod t { fn f() { std::process::Command::new(p); } }";
    assert_eq!(refused_with("helper/src/write.rs", code).len(), 1);
}

/// A file of test code counts as test code only by the `mod` line of its parent.
#[test]
fn a_test_file_is_read_when_its_mod_line_loses_the_attribute() {
    let (parent, file) = ("helper/src/inspect/mod.rs", "helper/src/inspect/testing.rs");
    let line = "#[cfg(test)]\npub(crate) mod testing;";
    let mut sources = sources();
    let (_, text) = sources
        .iter_mut()
        .find(|(name, _)| name == parent)
        .expect("the parent file");
    assert!(text.contains(line), "{parent} has no line {line}");
    *text = text.replace(line, "pub(crate) mod testing;");
    let found = refused(&sources);
    assert!(found.iter().any(|l| l.starts_with(file)), "{found:?}");
}

/// The names of the functions in production code that have any form of `pub`, such as
/// `pub(crate) fn` or `pub const fn`.
fn public_functions(source: &str) -> BTreeSet<String> {
    let (tokens, _) = production(source);
    let name_after = |visibility: usize| {
        let mut i = visibility + 1;
        if starts_with(&tokens, i, "(") {
            i = after_bracket(&tokens, i);
        }
        while tokens.get(i).is_some_and(|t| {
            matches!(
                t.as_str(),
                "const" | "async" | "unsafe" | "safe" | "extern" | "\"\""
            )
        }) {
            i += 1;
        }
        let is_function = starts_with(&tokens, i, "fn");
        tokens.get(i + 1).filter(|_| is_function).cloned()
    };
    (0..tokens.len())
        .filter(|&i| tokens[i] == "pub")
        .filter_map(name_after)
        .collect()
}

/// A new function of `fsops` needs a place in one of the lists, so that a new way to change a file
/// is never free by mistake.
#[test]
fn every_function_of_fsops_is_in_a_list() {
    let sources = sources();
    let (_, text) = sources
        .iter()
        .find(|(name, _)| name == "helper/src/fsops.rs")
        .expect("fsops.rs");
    // The methods of `FsError` and `Meta`.
    let methods = [
        "from_raw",
        "is_denied",
        "is_missing",
        "known_kind",
        "raw_mode",
    ];
    let listed: BTreeSet<String> = writers()
        .chain(READS)
        .chain(methods)
        .map(str::to_string)
        .collect();
    assert_eq!(public_functions(text), listed);
    for form in [
        "pub",
        "pub(crate)",
        "pub(super)",
        "pub(in crate::inspect)",
        "pub const",
        "pub(crate) unsafe extern \"C\"",
    ] {
        let planted = format!("{form} fn wipe(p: &Path) {{ }}\n{text}");
        assert!(public_functions(&planted).contains("wipe"), "{form}");
    }
}
