//! The wording rules of the explanations, on every built-in text, and the rule that the list of the
//! missing ones only gets shorter. "Explain a check" of CONTRIBUTING.md gives the rules to a writer.
//! The loader checks the form of a text (tests/format_tests.rs).

use std::collections::BTreeSet;

use checks::{Explanation, Library};

/// Words that no text has, in lower case: commands, words that promise or frighten, and technical
/// words that have a plain one.
const REFUSED: [&str; 34] = [
    "chmod",
    "chown",
    "sudo",
    "systemctl",
    "sshd",
    "ssh-keygen",
    "apt",
    "ufw",
    "nft",
    "secure",
    "insecure",
    "safe",
    "unsafe",
    "healthy",
    "hacker",
    "hackers",
    "finding",
    "findings",
    "vulnerability",
    "vulnerabilities",
    "issue",
    "issues",
    "cipher",
    "ciphers",
    "mac",
    "macs",
    "daemon",
    "daemons",
    "loopback",
    "drop-in",
    "drop-ins",
    "tcp",
    "config",
    "configs",
];

/// The forms of each term, in lower case, and the words that explain it.
const TERMS: [(&[&str], &str); 9] = [
    (&["ssh"], "over the network"),
    (&["root"], "the account that can do everything"),
    (&["key", "keys"], "a file that proves"),
    (&["encryption"], "so that nobody on the way can read it"),
    (&["fips"], "a standard of the United States government"),
    (&["pam"], "the login rules of this server"),
    (&["x11"], "windows of programs"),
    (&["kerberos"], "a central login service"),
    (&["log", "logs"], "the server's diary of events"),
];

/// The words of a text in lower case: a word with hyphens as a whole, and each of its parts. The
/// verb "log in", "log on" or "log out" gives no word "log".
fn words(text: &str) -> Vec<String> {
    let mark = |c: char| !c.is_ascii_alphanumeric();
    let text = text.to_lowercase();
    let tokens: Vec<&str> = text.split(' ').collect();
    let mut words = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let next = tokens.get(i + 1).map(|next| next.trim_end_matches(mark));
        if matches!(token.trim_start_matches(mark), "log" | "logs")
            && matches!(next, Some("in" | "on" | "out"))
        {
            continue;
        }
        for word in token.split(|c| mark(c) && c != '-') {
            words.push(word.to_string());
            words.extend(word.split('-').map(str::to_string));
        }
    }
    words
}

/// What the wording rules refuse in an explanation.
fn problems(explanation: &Explanation) -> Vec<String> {
    let mut problems = Vec::new();
    // The loader allows the placeholder once, and it is no word of the text.
    let one = explanation.problem_one.as_deref().unwrap_or_default();
    let one = one.replacen("{item}", "", 1);
    let texts = [
        ("problem", explanation.problem.as_str()),
        ("problem_one", one.as_str()),
        ("means", explanation.means.as_str()),
        ("why", explanation.why.as_str()),
    ];
    for (key, text) in texts {
        let allowed = |c: char| c.is_ascii_alphanumeric() || " .,:'?()-".contains(c);
        if let Some(c) = text.chars().find(|c| !allowed(*c)) {
            problems.push(format!("{key}: the character {c:?}"));
        }
        let option = |token: &str| token.trim_start_matches(['(', '\'']).starts_with('-');
        if text.split(' ').any(option) {
            problems.push(format!("{key}: a word that starts with -"));
        }
        let words = words(text);
        for word in REFUSED {
            if words.iter().any(|w| w == word) {
                problems.push(format!("{key}: the word {word}"));
            }
        }
        for (forms, meaning) in TERMS {
            let Some(form) = forms.iter().find(|f| words.iter().any(|w| w == *f)) else {
                continue;
            };
            let explains = |text: &str| text.to_lowercase().contains(&meaning.to_lowercase());
            // A person reads the three texts in order, so `why` can use what `means` explained.
            if !explains(&explanation.means) && !(key == "why" && explains(text)) {
                problems.push(format!("{key}: {form} without {meaning:?}"));
            }
        }
    }
    problems
}

fn explanation(problem: &str, means: &str, why: &str) -> Explanation {
    Explanation {
        problem: problem.to_string(),
        problem_one: None,
        means: means.to_string(),
        why: why.to_string(),
    }
}

#[test]
fn the_rules_refuse() {
    let none: [&str; 0] = [];
    // The sample that the owner accepted.
    let sample = explanation(
        "SSH accepts passwords",
        "People can log in to this server over the network with a user name and a password.",
        "Anyone who can reach this server can try passwords, as often as they like.",
    );
    assert_eq!(problems(&sample), none);

    // One text of each kind, in `means`.
    for (means, wanted) in [
        ("Read /etc/passwd.", "means: the character '/'"),
        ("Run `it`.", "means: the character '`'"),
        ("Set a=b.", "means: the character '='"),
        (
            "Use the option -t here.",
            "means: a word that starts with -",
        ),
        (
            "Use an option (-t) here.",
            "means: a word that starts with -",
        ),
        ("Now use Sudo.", "means: the word sudo"),
        ("Use ssh-keygen.", "means: the word ssh-keygen"),
        ("The server is secure.", "means: the word secure"),
        ("Hackers like it.", "means: the word hackers"),
        ("A drop-in file has it.", "means: the word drop-in"),
        ("It is only for root.", "means: root without"),
        ("A root-only file.", "means: root without"),
        ("The log holds too little.", "means: log without"),
        ("Read the log, in full.", "means: log without"),
        ("Two logs.", "means: logs without"),
    ] {
        let found = problems(&explanation("P", means, "W"));
        assert!(
            found.iter().any(|p| p.starts_with(wanted)),
            "{means}: {found:?}"
        );
    }
    for verb in ["People log in.", "She logs in, he can log out."] {
        assert_eq!(problems(&explanation(verb, verb, verb)), none, "{verb}");
    }
    for (forms, meaning) in TERMS {
        for form in forms {
            let bare = format!("It has {form}.");
            let explained = format!("It has {form}, {meaning}.");
            assert_eq!(problems(&explanation("P", &explained, &bare)), none);
            assert_eq!(problems(&explanation("P", "M", &explained)), none);
            assert_eq!(problems(&explanation("P", "M", &bare)).len(), 1, "{form}");
            // `means` explains a term of `problem`, because `why` comes too late.
            let late = problems(&explanation(&bare, "M", &explained));
            assert_eq!(late.len(), 1, "{form}: {late:?}");
        }
    }

    // The rules read `problem_one` too, without its placeholder.
    let mut one = explanation("P", "M", "W");
    one.problem_one = Some("The port {item} is open".to_string());
    assert_eq!(problems(&one), none);
    one.problem_one = Some("The config {item}".to_string());
    assert_eq!(problems(&one), ["problem_one: the word config"]);
}

#[test]
fn every_explanation_follows_the_rules() {
    let library = Library::built_in().unwrap_or_else(|e| panic!("{e}"));
    let mut found = Vec::new();
    for id in library.ids() {
        if let Some(explanation) = library.check(id).unwrap().explanation() {
            found.extend(problems(explanation).iter().map(|p| format!("{id}: {p}")));
        }
    }
    let none: [&str; 0] = [];
    assert_eq!(found, none);
}

/// The loader holds the list equal to the checks without an explanation. So a new check without one
/// can only get past it with a new line in the list, and this test refuses that line.
#[test]
fn the_list_only_gets_shorter() {
    let list = include_str!("../../../checks-library/explanation-missing.txt");
    let first: BTreeSet<&str> = include_str!("fixtures/explanation-missing-2026-12-24.txt")
        .lines()
        .collect();
    let new: Vec<&str> = list.lines().filter(|id| !first.contains(id)).collect();
    let none: [&str; 0] = [];
    assert_eq!(new, none, "write the explanation of a new check");
}
