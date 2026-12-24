//! The names under a domain from the answers of crt.sh and Cert Spotter.

use domain::ct::{LoggedName, MAX_NAMES, Names, Page, Source, certspotter_url};
use domain::lookup::Malformed;

const CRTSH: &str = include_str!("../../../range/domain/fixtures/crtsh/range.test.json");
const CERTSPOTTER: &str =
    include_str!("../../../range/domain/fixtures/certspotter/range.test.json");

fn logged(name: &str, sources: &[Source], wildcard_below: bool) -> LoggedName {
    LoggedName {
        name: name.to_owned(),
        sources: sources.to_vec(),
        wildcard_below,
    }
}

/// An answer of crt.sh with one certificate for each text.
fn crtsh(texts: &[&str]) -> String {
    let entry = |text: &&str| serde_json::json!({"id": 1, "name_value": text});
    serde_json::Value::from_iter(texts.iter().map(entry)).to_string()
}

/// A page of Cert Spotter with one certificate for `n0.example.org` and the ones after it.
fn page(names: std::ops::Range<usize>, id: &str) -> String {
    let names: Vec<String> = names.map(|n| format!("n{n}.example.org")).collect();
    serde_json::json!([{"id": id, "dns_names": names}]).to_string()
}

#[test]
fn the_answers_of_both_services_give_one_list() {
    let mut names = Names::new("range.test");
    let page = names.read_crtsh(CRTSH.as_bytes()).expect("crt.sh");
    assert_eq!((page.cut, page.next), (false, None));
    let page = names.read_certspotter(CERTSPOTTER.as_bytes(), None);
    let last = Some("8000000006".to_owned());
    assert_eq!(page.expect("Cert Spotter").next, last);
    let both = [Source::CrtSh, Source::CertSpotter];
    let expected = [
        ("intranet.range.test", false),
        ("mail.range.test", false),
        ("old.range.test", false),
        ("range.test", true),
        ("shop.range.test", false),
        ("ssh.range.test", false),
        ("www.range.test", false),
    ];
    let expected = expected.map(|(name, wildcard)| logged(name, &both, wildcard));
    assert_eq!(names.into_list(), expected);
}

#[test]
fn only_names_under_the_domain_stay() {
    let crt = [Source::CrtSh];
    for (text, expected) in [
        ("example.org", vec![logged("example.org", &crt, false)]),
        (
            "WWW.Example.ORG",
            vec![logged("www.example.org", &crt, false)],
        ),
        ("*.example.org", vec![logged("example.org", &crt, true)]),
        ("*.A.example.org", vec![logged("a.example.org", &crt, true)]),
        (
            "b.example.org\na.example.org",
            vec![
                logged("a.example.org", &crt, false),
                logged("b.example.org", &crt, false),
            ],
        ),
        ("example.net", vec![]),
        ("notexample.org", vec![]),
        ("*.notexample.org", vec![]),
        ("org", vec![]),
        ("example.org.net", vec![]),
        ("admin@example.org", vec![]),
        ("*.*.example.org", vec![]),
        ("a b.example.org", vec![]),
        ("", vec![]),
    ] {
        let mut names = Names::new("example.org");
        names.read_crtsh(crtsh(&[text]).as_bytes()).expect(text);
        assert_eq!(names.into_list(), expected, "{text}");
    }
}

#[test]
fn a_malformed_answer_adds_no_name() {
    let good = r#"{"id": "1", "name_value": "a.example.org", "dns_names": ["a.example.org"]}"#;
    for bad in [
        "",
        "{}",
        "null",
        "[",
        &format!("[{good}"),
        &format!("[{good}] x"),
        &format!("[{good}, 1]"),
        &format!("[{good}, {{}}]"),
        &format!(r#"[{good}, {{"id": "2", "name_value": null, "dns_names": null}}]"#),
        &format!(r#"[{good}, {{"id": "2", "name_value": ["a"], "dns_names": "a"}}]"#),
        &format!(r#"[{good}, {{"id": "2", "name_value": 1, "dns_names": [1]}}]"#),
    ] {
        let mut names = Names::new("example.org");
        assert_eq!(names.read_crtsh(bad.as_bytes()), Err(Malformed), "{bad}");
        let page = names.read_certspotter(bad.as_bytes(), None);
        assert_eq!(page, Err(Malformed), "{bad}");
        assert_eq!(names.into_list(), [], "{bad}");
    }
}

#[test]
fn the_limit_of_names_counts_both_services() {
    let mut names = Names::new("example.org");
    let half = MAX_NAMES / 2;
    let first = page(0..half, "1");
    assert!(
        !names
            .read_certspotter(first.as_bytes(), None)
            .expect("a page")
            .cut
    );
    // The second half, and names that are there already.
    let texts: Vec<String> = (0..MAX_NAMES)
        .map(|n| format!("n{n}.example.org"))
        .collect();
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    assert!(
        !names
            .read_crtsh(crtsh(&texts).as_bytes())
            .expect("an answer")
            .cut
    );
    // One more is a cut, and the known name after it still gets its second source.
    let more = serde_json::json!([
        {"id": "2", "dns_names": ["one-more.example.org", "n9999.example.org"]}
    ]);
    let page = names.read_certspotter(more.to_string().as_bytes(), Some("1"));
    assert!(page.expect("a page").cut);
    let list = names.into_list();
    assert_eq!(list.len(), MAX_NAMES);
    let both = [Source::CrtSh, Source::CertSpotter];
    assert!(list.contains(&logged("n9999.example.org", &both, false)));
}

#[test]
fn the_id_of_the_next_page_must_move_the_search_on() {
    let long = "1".repeat(256);
    let too_long = "1".repeat(257);
    for (id, after, good) in [
        ("2", Some("1"), true),
        ("aB-_", None, true),
        (&long, None, true),
        ("1", Some("1"), false),
        ("", None, false),
        (&too_long, None, false),
    ] {
        let mut names = Names::new("example.org");
        let got = names.read_certspotter(page(0..1, id).as_bytes(), after);
        let next = Some(id.to_owned());
        let expected = good.then_some(Page { cut: false, next }).ok_or(Malformed);
        assert_eq!(got, expected, "{id}");
        assert_eq!(names.into_list().len(), usize::from(good), "{id}");
    }
    // An id must be there, and be a text.
    for bad in [r#"[{"dns_names": []}]"#, r#"[{"id": 1, "dns_names": []}]"#] {
        let page = Names::new("example.org").read_certspotter(bad.as_bytes(), None);
        assert_eq!(page, Err(Malformed), "{bad}");
    }
    let last = Names::new("example.org").read_certspotter(b"[]", Some("1"));
    assert_eq!(
        last,
        Ok(Page {
            cut: false,
            next: None
        })
    );
}

#[test]
fn an_id_stays_inside_its_value() {
    let url = certspotter_url("https://ct.example/", "example.org", Some("a&b=#%2F é/~"));
    assert_eq!(
        url,
        "https://ct.example/v1/issuances?domain=example.org&include_subdomains=true&expand=dns_names&after=a%26b%3D%23%252F%20%C3%A9%2F~"
    );
}
