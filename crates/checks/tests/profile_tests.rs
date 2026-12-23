//! Tests of custom profiles: "Custom profiles" of docs/designs/check_library_profiles.md. The
//! expected checks come from the built-in profiles, so a new check changes no test.

use std::collections::BTreeSet;

use checks::{BuiltIn, Check, CustomProfile, Library, ProfileError, parse_profile};

/// A check of `strict` only, and two checks of `baseline`.
const STRICT_ONLY: &str = "accounts-existing-inactive";
const IN_BASELINE: &str = "ssh-password-login";
const ALSO_IN_BASELINE: &str = "default-account-unlocked";

fn built_in() -> Library {
    Library::built_in().unwrap_or_else(|e| panic!("{e}"))
}

fn ids<'a>(checks: &[&'a Check]) -> Vec<&'a str> {
    checks.iter().map(|c| c.id()).collect()
}

/// The ids of a built-in profile, with `add` and without `remove`, in id order.
fn expected<'a>(
    library: &'a Library,
    base: &str,
    add: &[&'a str],
    remove: &[&'a str],
) -> Vec<&'a str> {
    let mut set: BTreeSet<&str> = ids(&library.profile(base).unwrap()).into_iter().collect();
    for id in add {
        assert!(set.insert(id), "{id} is in {base}");
    }
    for id in remove {
        assert!(set.remove(id), "{id} is not in {base}");
    }
    set.into_iter().collect()
}

/// The ids that a valid text resolves to.
fn resolved<'a>(library: &'a Library, text: &str) -> Vec<&'a str> {
    let profile = parse_profile("custom", text, library).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(profile.name, "custom");
    ids(&library.resolve(&profile))
}

/// The error of a text under a valid name.
fn refused(library: &Library, text: &str) -> ProfileError {
    parse_profile("custom", text, library).unwrap_err()
}

/// The message of a text that is refused with `form`.
fn form(library: &Library, text: &str) -> String {
    let error = refused(library, text);
    assert_eq!(error.detail(), "form", "{error}");
    assert!(matches!(error, ProfileError::Form(_)));
    error.to_string()
}

/// A list of `n` entries of one id.
fn repeated(id: &str, n: usize) -> String {
    format!("[{}]", vec![format!("\"{id}\""); n].join(", "))
}

#[test]
fn add_puts_a_check_on_the_base() {
    let library = built_in();
    assert_eq!(
        resolved(
            &library,
            &format!("base = \"baseline\"\nadd = [\"{STRICT_ONLY}\"]")
        ),
        expected(&library, "baseline", &[STRICT_ONLY], &[])
    );
}

#[test]
fn remove_takes_a_check_off_the_base() {
    let library = built_in();
    assert_eq!(
        resolved(
            &library,
            &format!("base = \"strict\"\nremove = [\"{STRICT_ONLY}\"]")
        ),
        expected(&library, "strict", &[], &[STRICT_ONLY])
    );
}

#[test]
fn add_and_remove_together() {
    let library = built_in();
    let text =
        format!("base = \"baseline\"\nadd = [\"{STRICT_ONLY}\"]\nremove = [\"{IN_BASELINE}\"]");
    assert_eq!(
        resolved(&library, &text),
        expected(&library, "baseline", &[STRICT_ONLY], &[IN_BASELINE])
    );
}

#[test]
fn changes_without_effect() {
    let library = built_in();
    for base in ["baseline", "strict"] {
        let all = expected(&library, base, &[], &[]);
        for rest in [
            String::new(),
            "add = []\nremove = []".to_string(),
            format!("add = [\"{IN_BASELINE}\"]"),
        ] {
            assert_eq!(
                resolved(&library, &format!("base = \"{base}\"\n{rest}")),
                all,
                "{base} {rest}"
            );
        }
    }
    assert_eq!(
        resolved(
            &library,
            &format!("base = \"baseline\"\nremove = [\"{STRICT_ONLY}\"]")
        ),
        expected(&library, "baseline", &[], &[])
    );
    // An id repeated in one list counts once.
    let add = repeated(STRICT_ONLY, 2);
    let remove = repeated(IN_BASELINE, 2);
    assert_eq!(
        resolved(
            &library,
            &format!("base = \"baseline\"\nadd = {add}\nremove = {remove}")
        ),
        expected(&library, "baseline", &[STRICT_ONLY], &[IN_BASELINE])
    );
}

#[test]
fn a_profile_can_remove_every_check() {
    let library = built_in();
    let all = expected(&library, "baseline", &[], &[]);
    let text = format!("base = \"baseline\"\nremove = {all:?}");
    assert!(resolved(&library, &text).is_empty());
}

#[test]
fn resolve_of_a_profile_built_by_hand() {
    let library = built_in();
    let set = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect();
    let profile = CustomProfile {
        name: "custom".into(),
        base: BuiltIn::Baseline,
        add: set(&["no-such-check", STRICT_ONLY, ALSO_IN_BASELINE]),
        remove: set(&["another-unknown", STRICT_ONLY, ALSO_IN_BASELINE]),
    };
    assert_eq!(
        ids(&library.resolve(&profile)),
        expected(&library, "baseline", &[], &[ALSO_IN_BASELINE])
    );
}

#[test]
fn names() {
    let library = built_in();
    let text = "base = \"strict\"";
    let longest = "a".repeat(32);
    for name in ["a", "0", "9-lives", "containers", "strict-2", &longest] {
        let profile = parse_profile(name, text, &library).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(profile.name, name);
    }
    let too_long = "a".repeat(33);
    for name in [
        "", &too_long, "-a", "Web", "a_b", "a.b", "a/b", "a b", "a\n", "é",
    ] {
        let error = parse_profile(name, text, &library).unwrap_err();
        assert_eq!(error.detail(), "form", "{name:?}");
        assert!(error.to_string().contains("1 to 32 characters"), "{error}");
    }
    for name in ["baseline", "strict", "requirement"] {
        let error = parse_profile(name, text, &library).unwrap_err();
        assert_eq!(error.detail(), "form", "{name}");
        assert_eq!(
            error.to_string(),
            format!("the profile name `{name}` is reserved")
        );
    }
}

#[test]
fn wrong_forms() {
    let library = built_in();
    let has = |text: &str, part: &str| {
        let message = form(&library, text);
        assert!(message.contains(part), "{text:?}: {message}");
    };
    has("base = ", "line 1: ");
    has("", "missing field `base`");
    has("add = []", "missing field `base`");
    has(
        "base = \"strict\"\nadd = []\nremoved = []",
        "line 3: unknown field `removed`",
    );
    has("base = \"strict\"\n[extra]\na = 1", "unknown field `extra`");
    has("base = \"strict\"\nbase = \"strict\"", "duplicate key");
    for base in ["\"loose\"", "\"Strict\"", "\"\""] {
        has(
            &format!("base = {base}"),
            "`base` is not `baseline` or `strict`",
        );
    }
    for base in ["1", "{ strict = {} }"] {
        has(&format!("base = {base}"), "invalid type");
    }
    has(
        &format!("base = \"strict\"\nadd = \"{IN_BASELINE}\""),
        "expected a sequence",
    );
    has("base = \"strict\"\nremove = [1]", "expected a string");
    let too_long = "a".repeat(65);
    for key in ["add", "remove"] {
        for id in ["", "SSH-password-login", "ssh_password_login", &too_long] {
            has(
                &format!("base = \"strict\"\n{key} = [\"{IN_BASELINE}\", \"{id}\"]"),
                &format!("entry 2 of `{key}` does not have the form of a check id"),
            );
        }
    }
}

#[test]
fn limits() {
    let library = built_in();
    let text = "base = \"strict\"\n#";
    let full = format!("{text}{}", "x".repeat(65536 - text.len()));
    assert_eq!(full.len(), 65536);
    assert_eq!(
        resolved(&library, &full),
        expected(&library, "strict", &[], &[])
    );
    let error = refused(&library, &format!("{full}x"));
    assert_eq!(error.detail(), "file");
    assert_eq!(error.to_string(), "the profile is over 65536 bytes");

    for key in ["add", "remove"] {
        let list = |n| format!("base = \"strict\"\n{key} = {}", repeated(IN_BASELINE, n));
        assert!(parse_profile("custom", &list(512), &library).is_ok());
        assert_eq!(
            form(&library, &list(513)),
            format!("`{key}` has more than 512 entries")
        );
    }
}

#[test]
fn messages_are_bounded() {
    let library = built_in();
    let long_key = format!("{} = 1", "k".repeat(60000));
    for text in [long_key.as_str(), "\"a\\nb\" = 1"] {
        let message = form(&library, text);
        assert!(message.contains("unknown field"), "{message}");
        assert!(message.chars().count() <= 220, "{message}");
        assert!(!message.chars().any(char::is_control), "{message:?}");
    }
}

#[test]
fn unknown_checks() {
    let library = built_in();
    for (lists, id) in [
        ("add = [\"no-such-check\"]", "no-such-check"),
        ("remove = [\"no-such-check\"]", "no-such-check"),
        // `add` comes first, whatever the order of the keys and of the ids.
        (
            "remove = [\"a-unknown\"]\nadd = [\"z-unknown\", \"b-unknown\"]",
            "z-unknown",
        ),
    ] {
        let error = refused(&library, &format!("base = \"strict\"\n{lists}"));
        assert_eq!(error, ProfileError::UnknownCheck(id.into()));
        assert_eq!(error.detail(), "unknown_check");
        assert_eq!(
            error.to_string(),
            format!("the library has no check `{id}`")
        );
    }
}

#[test]
fn added_and_removed() {
    let library = built_in();
    let both = |ids: &[&str]| {
        refused(
            &library,
            &format!("base = \"strict\"\nadd = {ids:?}\nremove = {ids:?}"),
        )
    };
    let error = both(&[IN_BASELINE]);
    assert_eq!(error, ProfileError::AddAndRemove(IN_BASELINE.into()));
    assert_eq!(error.detail(), "add_and_remove");
    assert_eq!(
        error.to_string(),
        format!("`{IN_BASELINE}` is in both `add` and `remove`")
    );
    // The first in id order, not in list order.
    assert_eq!(
        both(&[IN_BASELINE, STRICT_ONLY]),
        ProfileError::AddAndRemove(STRICT_ONLY.into())
    );
    assert_eq!(
        both(&[IN_BASELINE, "no-such-check"]),
        ProfileError::UnknownCheck("no-such-check".into())
    );
}

#[test]
fn the_first_fault_in_order_gives_the_reason() {
    let library = built_in();
    let oversized = "x".repeat(65537);
    assert_eq!(
        parse_profile("Bad", &oversized, &library)
            .unwrap_err()
            .detail(),
        "file"
    );
    let too_many = repeated("no-such-check", 513);
    assert!(
        form(&library, &format!("base = \"strict\"\nadd = {too_many}")).contains("512 entries")
    );
    assert!(
        form(
            &library,
            "base = \"strict\"\nadd = [\"no-such-check\"]\nremove = [\"Bad\"]"
        )
        .contains("entry 1 of `remove`")
    );
}

#[test]
fn a_removed_requirement_leaves_its_dependents() {
    let library = built_in();
    let ids = resolved(
        &library,
        "base = \"strict\"\nremove = [\"pam-faillock-present\"]",
    );
    assert!(ids.contains(&"pam-faillock-deny"));
    assert!(!ids.contains(&"pam-faillock-present"));
    let dependent = library.check("pam-faillock-deny").unwrap();
    assert!(
        dependent
            .requires()
            .iter()
            .any(|id| id == "pam-faillock-present")
    );
    assert!(library.check("pam-faillock-present").is_some());
}
