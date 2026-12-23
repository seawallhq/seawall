//! The stand-in names of the targets.

use model::Route;
use model::chat::{Inputs, build};
use model::filter::{ScopeValues, check};
use model::pseudonym::Pseudonyms;

/// Three names in the order of a scope file, which is not their sorted order. One of them looks like
/// a stand-in.
fn names() -> Vec<String> {
    ["web", "target-2", "db"].map(String::from).to_vec()
}

#[test]
fn the_hosted_route_numbers_the_targets_in_the_order_of_the_scope_file() {
    let set = Pseudonyms::new(Route::Hosted, &names());
    let entries: Vec<(&str, &str)> = set
        .entries()
        .iter()
        .map(|(name, stand_in)| (name.as_str(), stand_in.as_str()))
        .collect();
    assert_eq!(
        entries,
        [
            ("web", "target-1"),
            ("target-2", "target-2"),
            ("db", "target-3")
        ]
    );
    assert_eq!(set.field("web"), Some("target-1"));
    assert_eq!(set.field("target-2"), Some("target-2"));
    assert_eq!(set.field("db"), Some("target-3"));
}

#[test]
fn a_target_with_the_form_of_a_stand_in_gets_the_one_of_its_place() {
    let names = ["target-2".to_string(), "target-1".to_string()];
    let set = Pseudonyms::new(Route::Hosted, &names);
    assert_eq!(set.field("target-2"), Some("target-1"));
    assert_eq!(set.field("target-1"), Some("target-2"));
}

#[test]
fn the_hosted_route_gives_nothing_for_an_unknown_name() {
    let set = Pseudonyms::new(Route::Hosted, &names());
    for name in ["mail", "Web", "", "target-1"] {
        assert_eq!(set.field(name), None, "{name}");
    }
}

#[test]
fn the_local_route_has_no_stand_in() {
    let set = Pseudonyms::new(Route::Local, &names());
    assert!(set.entries().is_empty());
    assert_eq!(set.field("web"), Some("web"));
}

/// `draft_check` has no target field, and a stand-in never changes a text.
#[test]
fn the_stand_in_names_change_no_advisory() {
    let text = "The package target-1 is fixed in 1.2-3.";
    let body = |route| {
        build(&Inputs {
            model: "gpt-oss-120b",
            max_output_tokens: 4096,
            pseudonyms: &Pseudonyms::new(route, &names()),
            advisory: check(text, &ScopeValues::default(), "").expect("a clean text"),
        })
    };
    let hosted = body(Route::Hosted);
    assert_eq!(hosted, body(Route::Local));
    assert!(String::from_utf8(hosted).expect("UTF-8").contains(text));
}
