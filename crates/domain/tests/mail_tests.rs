//! The rules for mail and DNS settings, on answers made by hand, with and without the feature
//! `test-ranges`. The keys in tests/fixtures/mail/ are public keys that `openssl` made.

use std::collections::{BTreeMap, BTreeSet};

use checks::outside::OBSERVATIONS;
use domain::lookup::{Answers, Caa, Mx, Rcode, ResolveError, Resolved};
use domain::mail::{
    Judged, Outcome, Reply, caa_record, cname_target, dkim_keys, dmarc_policy, dmarc_record,
    mta_sts_record, spf_all, spf_lookups, spf_names_needed, spf_record, spoofing_level,
};
use domain::reasons::Reason;

type Replies = BTreeMap<String, Reply>;

const DOMAIN: &str = "example.test";
const DMARC: &str = "_dmarc.example.test";

const RSA_1024: &str = include_str!("fixtures/mail/rsa-1024.spki.txt");
const RSA_1024_PKCS1: &str = include_str!("fixtures/mail/rsa-1024.pkcs1.txt");
const RSA_2047: &str = include_str!("fixtures/mail/rsa-2047.spki.txt");
const RSA_2047_PKCS1: &str = include_str!("fixtures/mail/rsa-2047.pkcs1.txt");
const RSA_2048: &str = include_str!("fixtures/mail/rsa-2048.spki.txt");
const RSA_2048_PKCS1: &str = include_str!("fixtures/mail/rsa-2048.pkcs1.txt");
const ED25519: &str = include_str!("fixtures/mail/ed25519.txt");

// Replies made by hand.

fn reply(name: &str, rcode: Rcode, error: Option<ResolveError>, answers: Answers) -> Reply {
    Ok(Resolved {
        name: name.to_owned(),
        rcode,
        error,
        answers,
    })
}

fn txt_answers(records: &[&str]) -> Answers {
    Answers {
        txt: Some(records.iter().map(|text| (*text).to_owned()).collect()),
        ..Answers::default()
    }
}

fn txt(name: &str, records: &[&str]) -> Reply {
    reply(name, Rcode::Noerror, None, txt_answers(records))
}

fn no_such_name(name: &str) -> Reply {
    reply(name, Rcode::Nxdomain, None, txt_answers(&[]))
}

fn servfail(name: &str, error: Option<ResolveError>) -> Reply {
    reply(name, Rcode::Servfail, error, Answers::default())
}

fn mx(exchanges: &[&str]) -> Reply {
    let records = exchanges.iter().map(|exchange| Mx {
        preference: 10,
        exchange: (*exchange).to_owned(),
    });
    let answers = Answers {
        mx: Some(records.collect()),
        ..Answers::default()
    };
    reply(DOMAIN, Rcode::Noerror, None, answers)
}

fn caa(count: usize) -> Reply {
    let record = Caa {
        flags: 0,
        tag: "issue".to_owned(),
        value: "ca.test".to_owned(),
    };
    let answers = Answers {
        caa: Some(vec![record; count]),
        ..Answers::default()
    };
    reply(DOMAIN, Rcode::Noerror, None, answers)
}

fn alias(rcode: Rcode, target: Option<&str>) -> Reply {
    let answers = Answers {
        a: Some(Vec::new()),
        aaaa: Some(Vec::new()),
        cname: Some(target.map(str::to_owned)),
        ..Answers::default()
    };
    reply("www.example.test", rcode, None, answers)
}

/// The replies for the domain with these TXT records and for these other names.
fn zone(own: &[&str], others: &[(&str, &[&str])]) -> Replies {
    let mut replies = Replies::from([(DOMAIN.to_owned(), txt(DOMAIN, own))]);
    for (name, records) in others {
        replies.insert((*name).to_owned(), txt(name, records));
    }
    replies
}

fn all_of(own: &[&str], others: &[(&str, &[&str])]) -> Judged {
    spf_all(DOMAIN, &zone(own, others)).result
}

fn lookups_of(own: &[&str], others: &[(&str, &[&str])]) -> Judged {
    spf_lookups(DOMAIN, &zone(own, others)).result
}

fn policy_of(record: &str) -> Judged {
    dmarc_policy(&txt(DMARC, &[record])).result
}

fn selector(name: &str, records: &[&str]) -> (String, Reply) {
    (name.to_owned(), txt(name, records))
}

fn rsa(key: &str) -> String {
    format!("v=DKIM1; k=rsa; p={}", key.trim())
}

/// Every reply that means a failure, for a request that asks for TXT, with its reason.
fn failures(name: &str) -> Vec<(Reply, Reason)> {
    vec![
        (servfail(name, Some(ResolveError::Timeout)), Reason::Timeout),
        (
            servfail(name, Some(ResolveError::Malformed)),
            Reason::Malformed,
        ),
        (servfail(name, Some(ResolveError::Limit)), Reason::Limit),
        (servfail(name, None), Reason::Servfail),
        (Err(Reason::LookupUnavailable), Reason::LookupUnavailable),
        (Err(Reason::LookupBadOutput), Reason::LookupBadOutput),
        (
            reply(name, Rcode::Noerror, None, Answers::default()),
            Reason::NoAnswer,
        ),
        (
            reply(name, Rcode::Nxdomain, None, Answers::default()),
            Reason::NoAnswer,
        ),
    ]
}

// SPF.

#[test]
fn an_spf_record_is_counted_by_its_version() {
    for (records, expected) in [
        (&[][..], "missing"),
        (
            &[
                "other text",
                "v=spf10 -all",
                "v=spf2.0/pra -all",
                " v=spf1 -all",
            ],
            "missing",
        ),
        (&["v=spf1"], "one"),
        (&["V=SPF1 -ALL", "site-verification=1"], "one"),
        (&["v=spf1 -all", "v=spf1 -all"], "multiple"),
    ] {
        let outcome = spf_record(DOMAIN, &zone(records, &[]));
        assert_eq!(outcome.result, Judged::Value(expected), "{records:?}");
    }
    let replies = Replies::from([(DOMAIN.to_owned(), no_such_name(DOMAIN))]);
    assert_eq!(
        spf_record(DOMAIN, &replies).result,
        Judged::Value("missing")
    );
    for outcome in [spf_all(DOMAIN, &replies), spf_lookups(DOMAIN, &replies)] {
        assert_eq!(outcome.result, Judged::NotChecked(Reason::NoSpf));
    }
}

#[test]
fn the_end_of_an_spf_policy_is_its_first_all() {
    for (record, expected) in [
        ("v=spf1 mx -all", "fail"),
        ("v=spf1 ~all", "softfail"),
        ("v=spf1 ?all", "neutral"),
        ("v=spf1 +all", "pass"),
        ("v=spf1 all", "pass"),
        ("v=spf1 -ALL +all", "fail"),
        ("v=spf1", "no_all"),
        ("v=spf1 mx", "no_all"),
        ("v=spf1  -all  redirect=other.test", "fail"),
        ("v=spf1 redirect=%{i}.other.test", "no_all"),
        ("v=spf1 redirect=bad..name", "no_all"),
    ] {
        assert_eq!(all_of(&[record], &[]), Judged::Value(expected), "{record}");
    }
    let two = ["v=spf1 -all", "v=spf1 -all"];
    assert_eq!(all_of(&two, &[]), Judged::Value("no_all"));
}

#[test]
fn a_redirect_takes_the_end_of_its_target() {
    let own = ["v=spf1 mx redirect=A.test."];
    for (others, expected) in [
        (&[("a.test", &["v=spf1 -all"][..])][..], "fail"),
        (
            &[
                ("a.test", &["v=spf1 redirect=b.test"]),
                ("b.test", &["v=spf1 ~all"]),
            ],
            "softfail",
        ),
        (&[("a.test", &[])], "no_all"),
        (&[("a.test", &["v=spf1 -all", "v=spf1 -all"])], "no_all"),
        (&[("a.test", &["v=spf1 redirect=example.test"])], "no_all"),
        (&[("a.test", &["v=spf1 redirect=a.test"])], "no_all"),
        (&[("a.test", &["v=spf1 nonsense -all"])], "no_all"),
    ] {
        assert_eq!(all_of(&own, others), Judged::Value(expected), "{others:?}");
    }
    let replies = zone(&own, &[("a.test", &["v=spf1 -all"])]);
    assert_eq!(
        spf_all(DOMAIN, &replies).evidence,
        [
            "example.test: v=spf1 mx redirect=A.test.",
            "a.test: v=spf1 -all"
        ]
    );
}

#[test]
fn a_term_that_lets_every_server_pass_is_the_end() {
    let open: &[(&str, &[&str])] = &[
        ("open.test", &["v=spf1 +all"]),
        ("wide.test", &["v=spf1 ip4:0.0.0.0/0 -all"]),
        ("deep.test", &["v=spf1 include:open.test -all"]),
        ("moved.test", &["v=spf1 redirect=open.test"]),
        ("closed.test", &["v=spf1 ip4:192.0.2.0/24 -all"]),
        ("refuses.test", &["v=spf1 -include:open.test -all"]),
        ("broken.test", &["v=spf1 nonsense +all"]),
        ("behind.test", &["v=spf1 nonsense include:open.test -all"]),
        ("two.test", &["v=spf1 +all", "v=spf1 +all"]),
        ("none.test", &[]),
        ("back.test", &["v=spf1 include:example.test -all"]),
    ];
    for (record, expected) in [
        ("v=spf1 include:open.test -all", "pass"),
        ("v=spf1 +include:OPEN.test. ~all", "pass"),
        ("v=spf1 include:open.test", "pass"),
        ("v=spf1 include:wide.test -all", "pass"),
        ("v=spf1 include:deep.test -all", "pass"),
        ("v=spf1 include:moved.test -all", "pass"),
        ("v=spf1 include:closed.test include:open.test -all", "pass"),
        ("v=spf1 redirect=deep.test", "pass"),
        ("v=spf1 ip4:0.0.0.0/0 -all", "pass"),
        ("v=spf1 +ip4:192.0.2.1/0 ?all", "pass"),
        ("v=spf1 ip6:::/0 -all", "pass"),
        // Not every server, or not a pass.
        ("v=spf1 ip4:192.0.2.0/10 -all", "fail"),
        (
            "v=spf1 -ip4:0.0.0.0/0 ~ip6:::/0 ?ip4:0.0.0.0/0 -all",
            "fail",
        ),
        ("v=spf1 -all ip4:0.0.0.0/0 include:open.test", "fail"),
        ("v=spf1 include:closed.test -all", "fail"),
        ("v=spf1 -include:open.test ~include:open.test -all", "fail"),
        ("v=spf1 include:refuses.test -all", "fail"),
        // Receivers get no pass from a name without one valid record.
        ("v=spf1 include:broken.test -all", "fail"),
        ("v=spf1 include:behind.test -all", "fail"),
        ("v=spf1 include:two.test -all", "fail"),
        ("v=spf1 include:none.test -all", "fail"),
        ("v=spf1 include:back.test -all", "fail"),
        ("v=spf1 include:open.test nonsense -all", "no_all"),
        ("v=spf1 ip4:0.0.0.0/0 nonsense -all", "no_all"),
    ] {
        assert_eq!(all_of(&[record], open), Judged::Value(expected), "{record}");
    }
    let replies = zone(&["v=spf1 include:deep.test -all"], open);
    let outcome = spf_all(DOMAIN, &replies);
    assert_eq!(
        outcome.evidence,
        [
            "example.test: v=spf1 include:deep.test -all",
            "deep.test: v=spf1 include:open.test -all",
            "open.test: v=spf1 +all"
        ]
    );
    let level = spoofing_level(DOMAIN, &replies, &txt(DMARC, &["v=DMARC1; p=reject"]));
    assert_eq!(level.result, Judged::Value("medium"));
    assert_eq!(level.evidence, ["spf_all: pass"]);
}

#[test]
fn the_macro_d_is_the_owner_of_the_record() {
    let all = zone(
        &["v=spf1 include:%{D}._spf.a.test redirect=%{d}._spf.b.test"],
        &[
            ("example.test._spf.a.test", &["v=spf1 include:x.%{d} -all"]),
            ("x.example.test._spf.a.test", &["v=spf1 -all"]),
            ("example.test._spf.b.test", &["v=spf1 -all"]),
        ],
    );
    let (asked, replies) = rounds(&all);
    assert_eq!(
        asked,
        [
            &["example.test._spf.a.test", "example.test._spf.b.test"][..],
            &["x.example.test._spf.a.test"]
        ]
    );
    assert_eq!(spf_all(DOMAIN, &replies).result, Judged::Value("fail"));
    assert_eq!(
        spf_lookups(DOMAIN, &replies).result,
        Judged::Value("within_limit")
    );
    let reject = txt(DMARC, &["v=DMARC1; p=reject"]);
    assert_eq!(
        spoofing_level(DOMAIN, &replies, &reject).result,
        Judged::Value("low")
    );
    // The domain itself is a loop.
    assert_eq!(
        lookups_of(&["v=spf1 include:%{d} -all"], &[]),
        Judged::Value("loop")
    );

    // Any other macro is not followed, and the evidence says so.
    for name in ["%{i}.a.test", "%{d2}.a.test", "%{dr}.a.test", "%%{d}.test"] {
        let own = format!("v=spf1 redirect={name}");
        let replies = zone(&[&own], &[]);
        assert_eq!(spf_names_needed(DOMAIN, &replies), [""; 0], "{name}");
        let outcome = spf_all(DOMAIN, &replies);
        assert_eq!(outcome.result, Judged::Value("no_all"), "{name}");
        assert_eq!(
            outcome.evidence,
            [
                format!("example.test: {own}"),
                format!("example.test: redirect={name} was not followed")
            ]
        );
    }
}

/// A domain whose record leads over this many redirects to a record that ends in `-all`.
fn chain(links: usize) -> Replies {
    let mut replies = zone(&["v=spf1 redirect=r1.test"], &[]);
    for link in 1..=links {
        let name = format!("r{link}.test");
        let record = if link == links {
            "v=spf1 -all".to_owned()
        } else {
            format!("v=spf1 redirect=r{}.test", link + 1)
        };
        replies.insert(name.clone(), txt(&name, &[&record]));
    }
    replies
}

#[test]
fn a_chain_of_redirects_has_at_most_ten_links() {
    assert_eq!(spf_all(DOMAIN, &chain(10)).result, Judged::Value("fail"));
    assert_eq!(spf_all(DOMAIN, &chain(11)).result, Judged::Value("no_all"));
}

#[test]
fn a_syntax_error_leaves_the_policy_without_an_end() {
    for term in [
        "nonsense",
        "nonsense:a.test",
        "-",
        "all:a.test",
        "all/24",
        "include",
        "include:",
        "include:a.test/24",
        "exists",
        "exists:",
        "exists:a.test/24",
        "a:",
        "a/",
        "a/33",
        "a/024",
        "a/+4",
        "a:a.test/24/64",
        "a//129",
        "a//",
        "mx:",
        "mx/x",
        "ptr:",
        "ptr/24",
        "ip4",
        "ip4:",
        "ip4:192.0.2",
        "ip4:192.0.2.1/33",
        "ip4:2001:db8::1",
        "ip6",
        "ip6:192.0.2.1",
        "ip6:2001:db8::/129",
        "-redirect=a.test",
        "redirect=",
        "redirect=a.test redirect=a.test",
        "exp=",
        "exp=a.test exp=a.test",
        "a:ex\u{e4}mple.test",
        "mx\tptr",
        // A name that is none: an address, one label, a number or a hyphen at its end.
        "a:192.0.2.1",
        "mx:192.0.2.1",
        "include:192.0.2.1",
        "exists:192.0.2.1",
        "ptr:192.0.2.1",
        "redirect=192.0.2.1",
        "exp=192.0.2.1",
        "a:localhost",
        "include:localhost",
        "redirect=localhost",
        "exp=localhost",
        "a:a.test-",
        "a:a.-test",
        "a:a.te_st",
        "a:a.test..",
        "a:a..test",
        "a:.test",
        "include:a..test",
        // A macro out of its form.
        "a:%zz",
        "a:%",
        "a:a.test%",
        "exists:%{",
        "exists:%{}",
        "exists:%(i).a.test",
        "exists:%{i.a.test",
        "exists:%{x}.a.test",
        "exists:%{c}.a.test",
        "exists:%{i0}.a.test",
        "exists:%{ri}.a.test",
        "exists:%{i!}.a.test",
        "exists:%{i}.",
        "exists:%{i}a.1",
        "include:%{d}/24",
        "redirect=%{d",
        "exp=%{d",
        "unknown=%{d",
        // A prefix length beside a stray `}`.
        "a/24}",
        "a/}24",
        "mx/foo}",
        "a:%{d}/33",
        "a:a.test/24/16",
        "a:a.test//64/24",
        "a///64",
    ] {
        for record in [format!("v=spf1 {term} -all"), format!("v=spf1 -all {term}")] {
            assert_eq!(all_of(&[&record], &[]), Judged::Value("no_all"), "{record}");
        }
    }
    for term in [
        "a",
        "A:a.test",
        "a/24",
        "a//64",
        "a/0",
        "a:a.test/24//64",
        "a:%{d1r/}.a.test/24",
        "mx:a.test//128",
        "ptr",
        "ptr:a.test",
        "a:%{d}",
        "a:%{d}/24//64",
        "mx:%{D2R.-+,/_=}//64",
        "exists:%{l1r-}.%{o}.%%%_%-.a.test.",
        "exists:a%%",
        "include:_spf.a.xn--p1ai",
        "a:a.1-2",
        "a:a.t3st",
        "a:a/24.test",
        "+ip4:192.0.2.1",
        "ip4:192.0.2.0/24",
        "ip6:2001:db8::/32",
        "?exists:%{i}._spf.a.test",
        "~include:a.test",
        "exp=explain.a.test",
        "unknown=",
        "ip4=192.0.2.1",
        "x-tag.1_=any:thing/9",
        "unknown=%{d}/9",
    ] {
        let record = format!("v=spf1 {term} -all");
        let others: &[(&str, &[&str])] = &[("a.test", &[]), ("_spf.a.xn--p1ai", &[])];
        assert_eq!(
            all_of(&[&record], others),
            Judged::Value("fail"),
            "{record}"
        );
    }
    // The longest label, and one that is longer.
    for (length, expected) in [(63, "fail"), (64, "no_all")] {
        let record = format!("v=spf1 a:{}.test -all", "a".repeat(length));
        assert_eq!(all_of(&[&record], &[]), Judged::Value(expected), "{length}");
    }
}

fn a_terms(count: usize) -> String {
    vec!["a"; count].join(" ")
}

#[test]
fn an_spf_check_has_at_most_ten_lookups() {
    let within = Judged::Value("within_limit");
    let over = Judged::Value("over_limit");
    for (count, expected) in [(0, within), (10, within), (11, over)] {
        let record = format!("v=spf1 {} -all", a_terms(count));
        assert_eq!(lookups_of(&[&record], &[]), expected, "{count}");
    }
    // Each term that costs a lookup, and those that cost none.
    let nine = a_terms(9);
    for term in ["a:x.test", "mx", "ptr", "exists:x.test", "include:x.test"] {
        let ten = format!("v=spf1 {nine} {term} ip4:192.0.2.1 ip6:2001:db8::1 exp=x.test -all");
        let eleven = format!("v=spf1 {nine} {term} {term} -all");
        let x: &[(&str, &[&str])] = &[("x.test", &["v=spf1 -all"])];
        assert_eq!(lookups_of(&[&ten], x), within, "{term}");
        assert_eq!(lookups_of(&[&eleven], x), over, "{term}");
    }
    // Terms after `all`, and `redirect=` beside it.
    let after = format!("v=spf1 {nine} mx -all {nine} include:x.test redirect=x.test");
    assert_eq!(lookups_of(&[&after], &[]), within);
    let redirect = format!("v=spf1 {nine} mx redirect=x.test");
    assert_eq!(lookups_of(&[&redirect], &[]), over);
}

#[test]
fn lookups_add_up_over_included_records() {
    let own = ["v=spf1 include:a.test include:b.test -all"];
    let four = format!("v=spf1 {} -all", a_terms(4));
    let five = format!("v=spf1 {} -all", a_terms(5));
    for (first, second, expected) in [(&four, &four, "within_limit"), (&four, &five, "over_limit")]
    {
        let others: &[(&str, &[&str])] = &[("a.test", &[first]), ("b.test", &[second])];
        assert_eq!(lookups_of(&own, others), Judged::Value(expected));
    }
    // A name on two paths counts twice, and is no loop.
    let own = ["v=spf1 include:a.test include:b.test -all"];
    let others = |shared: &str| {
        let shared = shared.to_owned();
        zone(
            &own,
            &[
                ("a.test", &["v=spf1 include:c.test -all"]),
                ("b.test", &["v=spf1 include:c.test -all"]),
                ("c.test", &[&shared]),
            ],
        )
    };
    let three = format!("v=spf1 {} -all", a_terms(3));
    assert_eq!(
        spf_lookups(DOMAIN, &others(&three)).result,
        Judged::Value("within_limit")
    );
    assert_eq!(
        spf_lookups(DOMAIN, &others(&four)).result,
        Judged::Value("over_limit")
    );
}

#[test]
fn a_record_that_leads_back_to_itself_is_a_loop() {
    let looped = Judged::Value("loop");
    assert_eq!(
        lookups_of(&["v=spf1 include:example.test -all"], &[]),
        looped
    );
    assert_eq!(lookups_of(&["v=spf1 redirect=example.test"], &[]), looped);
    let own = ["v=spf1 include:a.test -all"];
    for others in [
        &[("a.test", &["v=spf1 include:EXAMPLE.test. -all"][..])][..],
        &[("a.test", &["v=spf1 include:a.test -all"])],
        &[
            ("a.test", &["v=spf1 include:b.test -all"]),
            ("b.test", &["v=spf1 include:a.test -all"]),
        ],
    ] {
        assert_eq!(lookups_of(&own, others), looped, "{others:?}");
    }
    // A loop holds before the limit, also behind the eleventh lookup.
    let both = format!("v=spf1 {} include:example.test -all", a_terms(11));
    assert_eq!(lookups_of(&[&both], &[]), looped);
}

#[test]
fn each_of_several_spf_records_is_counted_on_its_own() {
    let six = format!("v=spf1 {} -all", a_terms(6));
    let eleven = format!("v=spf1 {} -all", a_terms(11));
    let back = "v=spf1 include:example.test -all";
    for (records, expected) in [
        ([six.as_str(), six.as_str()], "within_limit"),
        ([&six, &eleven], "over_limit"),
        ([&eleven, back], "loop"),
        ([back, &six], "loop"),
    ] {
        assert_eq!(lookups_of(&records, &[]), Judged::Value(expected));
    }
}

#[test]
fn a_bad_record_behind_a_name() {
    let eleven = format!("v=spf1 {} -all", a_terms(11));
    for own in ["v=spf1 include:a.test -all", "v=spf1 redirect=a.test"] {
        // Receivers stop at a name without exactly one record.
        for records in [&[][..], &[eleven.as_str(), &eleven]] {
            assert_eq!(
                lookups_of(&[own], &[("a.test", records)]),
                Judged::Value("within_limit"),
                "{own}"
            );
        }
        // The known terms of a record with a syntax error count.
        for (count, expected) in [(9, "within_limit"), (10, "over_limit")] {
            let broken = format!("v=spf1 nonsense {} -all", a_terms(count));
            assert_eq!(
                lookups_of(&[own], &[("a.test", &[&broken])]),
                Judged::Value(expected),
                "{own}"
            );
        }
    }
}

/// Asks for the names until none is missing. Gives the names of each round, without the domain.
fn rounds(all: &Replies) -> (Vec<Vec<String>>, Replies) {
    let mut replies = Replies::new();
    let mut rounds = Vec::new();
    loop {
        let names = spf_names_needed(DOMAIN, &replies);
        if names.is_empty() {
            return (rounds.split_off(1), replies);
        }
        for name in &names {
            let reply = all.get(name).cloned();
            let before = replies.insert(name.clone(), reply.unwrap_or_else(|| no_such_name(name)));
            assert!(before.is_none(), "{name} was asked again");
        }
        rounds.push(names);
        assert!(rounds.len() < 30, "the rounds do not end");
    }
}

#[test]
fn the_names_to_ask_come_round_by_round() {
    assert_eq!(spf_names_needed(DOMAIN, &Replies::new()), [DOMAIN]);
    let mut all = zone(
        &[
            "v=spf1 include:a.test include:A.test include:b.test include:%{i}.c.test include:-.test a:d.test redirect=e.test",
        ],
        &[
            ("a.test", &["v=spf1 nonsense include:f.test -all"]),
            (
                "b.test",
                &["v=spf1 include:g.test -all", "v=spf1 include:h.test -all"],
            ),
            ("e.test", &["v=spf1 ~all"]),
        ],
    );
    let (asked, replies) = rounds(&all);
    assert_eq!(asked, [&["a.test", "b.test", "e.test"][..], &["f.test"]]);
    let outcome = spf_lookups(DOMAIN, &replies);
    assert_eq!(outcome.result, Judged::Value("within_limit"));
    for skipped in [
        "example.test: include:%{i}.c.test was not followed",
        "example.test: include:-.test was not followed",
    ] {
        assert!(outcome.evidence.iter().any(|e| e == skipped), "{skipped}");
    }
    assert_eq!(spf_all(DOMAIN, &replies).result, Judged::Value("softfail"));

    // A failed reply is not asked again, and the names beside it still are.
    all.insert("a.test".to_owned(), Err(Reason::LookupUnavailable));
    let (asked, replies) = rounds(&all);
    assert_eq!(asked, [["a.test", "b.test", "e.test"]]);
    assert_eq!(
        spf_lookups(DOMAIN, &replies).result,
        Judged::Failed(Reason::LookupUnavailable)
    );

    // A failed or empty reply for the domain ends the search.
    for own in [servfail(DOMAIN, None), txt(DOMAIN, &[])] {
        let replies = Replies::from([(DOMAIN.to_owned(), own)]);
        assert_eq!(spf_names_needed(DOMAIN, &replies), [""; 0]);
    }
}

#[test]
fn a_domain_with_one_spf_record_needs_at_most_twenty_other_names() {
    // The walk ends at the eleventh lookup, before the names of the second level.
    let first: Vec<String> = (0..9).map(|n| format!("include:i{n}.test")).collect();
    let mut all = chain(12);
    let own = format!("v=spf1 {} redirect=r1.test", first.join(" "));
    all.insert(DOMAIN.to_owned(), txt(DOMAIN, &[&own]));
    for n in 0..9 {
        let name = format!("i{n}.test");
        all.insert(name.clone(), txt(&name, &["v=spf1 include:deep.test -all"]));
    }
    let (asked, replies) = rounds(&all);
    let names: BTreeSet<String> = asked.concat().into_iter().collect();
    assert_eq!(names.len(), asked.concat().len());
    // Nine includes, and the ten links of the chain.
    assert_eq!(names.len(), 19);
    assert!(!names.contains("deep.test"));
    assert!(!names.contains("r11.test"));
    assert_eq!(
        spf_lookups(DOMAIN, &replies).result,
        Judged::Value("over_limit")
    );
    assert_eq!(spf_all(DOMAIN, &replies).result, Judged::Value("no_all"));

    // A record with 11 names is over the limit at once: only its chain is asked.
    let own = format!(
        "v=spf1 {} include:x.test include:y.test redirect=r1.test",
        first.join(" ")
    );
    all.insert(DOMAIN.to_owned(), txt(DOMAIN, &[&own]));
    assert_eq!(rounds(&all).0.concat().len(), 10);

    // Several records: at most 10 names for each.
    let many: Vec<String> = (0..3)
        .map(|r| {
            let names: Vec<String> = (0..10).map(|n| format!("include:m{r}-{n}.test")).collect();
            format!("v=spf1 {} -all", names.join(" "))
        })
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(rounds(&zone(&many, &[])).0.concat().len(), 30);
}

// DMARC.

#[test]
fn a_dmarc_record_is_counted_by_its_first_tag() {
    for (records, expected) in [
        (&[][..], "missing"),
        (
            &[
                "p=reject; v=DMARC1",
                "v=DMARC10; p=none",
                "v=dmarc1; p=none",
                ";v=DMARC1",
            ],
            "missing",
        ),
        (&["v=DMARC1"], "one"),
        (&["v = DMARC1 ; p = reject", "other text"], "one"),
        (&[" v=DMARC1; p=reject"], "one"),
        (&[" v=DMARC1; p=none", "v=DMARC1; p=reject"], "multiple"),
        (&["v=DMARC1; p=none; p=none"], "one"),
        (&["v=DMARC1; p=reject", "v=DMARC1; p=reject"], "multiple"),
    ] {
        let outcome = dmarc_record(&txt(DMARC, records));
        assert_eq!(outcome.result, Judged::Value(expected), "{records:?}");
    }
    let nothing = no_such_name(DMARC);
    assert_eq!(dmarc_record(&nothing).result, Judged::Value("missing"));
    assert_eq!(
        dmarc_policy(&nothing).result,
        Judged::NotChecked(Reason::NoDmarc)
    );
}

#[test]
fn the_dmarc_policy_is_what_receivers_apply() {
    for (tags, expected) in [
        ("p=reject", "reject"),
        ("p=quarantine", "quarantine"),
        ("p=none", "none"),
        ("p=REJECT", "reject"),
        (" p = reject ; rua = mailto:a@example.test ;", "reject"),
        ("rua=mailto:a@example.test", "none"),
        ("p=", "none"),
        ("p=deny", "none"),
        ("P=reject", "none"),
        // Policies for subdomains.
        ("p=reject; sp=none", "reject"),
        ("p=reject; np=none", "reject"),
        ("p=reject; sp=quarantine; np=Reject", "reject"),
        ("p=reject; sp=deny", "none"),
        ("p=reject; np=", "none"),
        // One level lower.
        ("p=reject; t=y", "reject_partial"),
        ("p=quarantine; t=Y", "quarantine_partial"),
        ("p=none; t=y", "none"),
        ("p=reject; t=n", "reject"),
        ("p=reject; t=maybe", "reject"),
        ("p=reject; t=y; pct=50", "reject_partial"),
        ("p=quarantine; t=n; pct=50", "quarantine_partial"),
        // The share of the mail.
        ("p=reject; pct=0", "reject_partial"),
        ("p=reject; pct=99", "reject_partial"),
        ("p=quarantine; pct=99", "quarantine_partial"),
        ("p=none; pct=99", "none"),
        ("p=reject; pct=100", "reject"),
        ("p=reject; pct=101", "reject"),
        ("p=reject; pct=+50", "reject"),
        ("p=reject; pct=half", "reject"),
        ("p=reject; pct=", "reject"),
        // Repeated tags.
        ("p=reject; p=reject", "none"),
        ("p=reject; sp=reject; sp=reject", "none"),
        ("p=reject; pct=100; pct=100", "none"),
        (
            "p=reject; rua=mailto:a@example.test; rua=mailto:b@example.test",
            "none",
        ),
        ("p=reject; v=DMARC1", "none"),
        // Unknown parts.
        ("p=reject; x=1; text; =2", "reject"),
    ] {
        let record = format!("v=DMARC1; {tags}");
        assert_eq!(policy_of(&record), Judged::Value(expected), "{record}");
    }
    assert_eq!(
        policy_of("v = DMARC1 ; p = reject"),
        Judged::Value("reject")
    );
    // Whitespace before the first tag.
    for space in [" ", "\t", "\n"] {
        let record = format!("{space}v=DMARC1; p=reject");
        assert_eq!(policy_of(&record), Judged::Value("none"), "{record:?}");
    }
    let two = dmarc_policy(&txt(DMARC, &["v=DMARC1; p=reject", "v=DMARC1; p=reject"]));
    assert_eq!(two.result, Judged::Value("none"));
    let one = dmarc_policy(&txt(DMARC, &["v=DMARC1; p=reject"]));
    assert_eq!(one.evidence, ["_dmarc.example.test: v=DMARC1; p=reject"]);
}

// DKIM.

#[test]
fn an_rsa_key_below_2048_bits_is_weak() {
    for (key, bits, expected) in [
        (RSA_1024, 1024, "weak_rsa"),
        (RSA_1024_PKCS1, 1024, "weak_rsa"),
        (RSA_2047, 2047, "weak_rsa"),
        (RSA_2047_PKCS1, 2047, "weak_rsa"),
        (RSA_2048, 2048, "strong"),
        (RSA_2048_PKCS1, 2048, "strong"),
    ] {
        let key = key.trim();
        let (start, end) = key.split_at(60);
        for record in [
            rsa(key),
            format!("p={key}"),
            format!("k=rsa; p={}", key.trim_end_matches('=')),
            format!("v=DKIM1; s=email; p={start} \t{end} ;"),
        ] {
            let outcome = dkim_keys(&[selector("s1", &[&record])]);
            assert_eq!(outcome.result, Judged::Value(expected), "{record}");
            assert_eq!(outcome.evidence, [format!("s1: RSA key of {bits} bits")]);
        }
    }
}

#[test]
fn an_ed25519_key_is_strong() {
    let record = format!("v=DKIM1; k=ed25519; p={}", ED25519.trim());
    let outcome = dkim_keys(&[selector("s1", &[]), selector("s2", &[&record])]);
    assert_eq!(outcome.result, Judged::Value("strong"));
    assert_eq!(outcome.evidence, ["s2: Ed25519 key", "s1: no TXT record"]);
}

#[test]
fn a_domain_without_a_key_at_a_known_selector_is_never_clean() {
    let key = RSA_2048.trim();
    let nothing = Judged::NotChecked(Reason::NoSelector);
    assert_eq!(dkim_keys(&[]).result, nothing);
    let absent = [("s1".to_owned(), no_such_name("s1")), selector("s2", &[])];
    assert_eq!(dkim_keys(&absent).result, nothing);
    for record in [
        "other text".to_owned(),
        "v=DKIM1; p=".to_owned(),
        "v=DKIM1; k=rsa".to_owned(),
        "v=DKIM1; p=AAAA".to_owned(),
        "v=DKIM1; p=not base64!".to_owned(),
        format!("v=DKIM2; p={key}"),
        format!("k=rsa; v=DKIM1; p={key}"),
        format!("v=DKIM1; k=other; p={key}"),
        format!("v=DKIM1; k=ed25519; p={key}"),
        format!("v=DKIM1; k=rsa; p={}", ED25519.trim()),
        format!("v=DKIM1; p={key}; p={key}"),
        format!("v=DKIM1; p={}", &key[..key.len() - 8]),
    ] {
        let outcome = dkim_keys(&[selector("s1", &[&record])]);
        assert_eq!(outcome.result, nothing, "{record}");
        assert_eq!(outcome.evidence.len(), 1, "{record}");
    }
}

#[test]
fn one_weak_key_decides_and_is_the_only_evidence() {
    let (weak, strong) = (rsa(RSA_1024), rsa(RSA_2048));
    let mut selectors: Vec<(String, Reply)> = (0..51)
        .map(|n| selector(&format!("selector{n}"), &[&strong]))
        .collect();
    selectors.push(selector("last", &[&strong, &weak]));
    let outcome = dkim_keys(&selectors);
    assert_eq!(outcome.result, Judged::Value("weak_rsa"));
    assert_eq!(outcome.evidence, ["last: RSA key of 1024 bits"]);
}

// MTA-STS, CAA and aliases.

#[test]
fn an_mta_sts_record_is_present_only_in_its_form() {
    let name = "_mta-sts.example.test";
    let long = format!("v=STSv1; id={}", "a".repeat(32));
    let too_long = format!("v=STSv1; id={}", "a".repeat(33));
    let long_name = format!("v=STSv1; id=1; {}=1", "a".repeat(32));
    let too_long_name = format!("v=STSv1; id=1; {}=1", "a".repeat(33));
    for (records, expected) in [
        (&["v=STSv1; id=20260101T000000;"][..], "present"),
        (&["v=STSv1 ;id=1", "other text"], "present"),
        (&["v=STSv1\t; \tid=1 ; "], "present"),
        (&["v=STSv1; a.b-c_1=x:y; id=1"], "present"),
        (&[&long_name], "present"),
        (&[&long], "present"),
        (&[], "missing"),
        (&[&too_long], "missing"),
        (&["v=STSv1"], "missing"),
        (&["v=STSv1;"], "missing"),
        (&["v=STSv1; id="], "missing"),
        (&["v=STSv1; id=2026-01-01"], "missing"),
        (&["v=STSv1; id=1; id=2"], "missing"),
        (&["v=STSv10; id=1"], "missing"),
        (&[" v=STSv1; id=1"], "missing"),
        // One bad part makes the whole record invalid.
        (&["v=STSv1; id=1; junk"], "missing"),
        (&["v=STSv1; junk; id=1"], "missing"),
        (&["v=STSv1; id=1; mode: enforce"], "missing"),
        (&["v=STSv1; id=1; x=a b"], "missing"),
        (&["v=STSv1; id=1; x=a=b"], "missing"),
        (&["v=STSv1; id=1; x="], "missing"),
        (&["v=STSv1; id=1; x=\u{e9}"], "missing"),
        (&["v=STSv1; id=1; =x"], "missing"),
        (&["v=STSv1; id=1; -x=1"], "missing"),
        (&["v=STSv1; id=1; x+y=1"], "missing"),
        (&[&too_long_name], "missing"),
        (&["v=STSv1 ;id = 1"], "missing"),
        (&["v=STSv1; id= 1"], "missing"),
        (&["v=STSv1; ID=1"], "missing"),
        // An empty part, and whitespace that is not beside a `;`.
        (&["v=STSv1;; id=1"], "missing"),
        (&["v=STSv1; id=1;; "], "missing"),
        (&["v=STSv1; id=1 "], "missing"),
        (&["v=STSv1; id=1;\n"], "missing"),
        (&["id=1; v=STSv1;"], "missing"),
        (&["v=STSv1; id=1", "v=STSv1; id=1"], "missing"),
    ] {
        let outcome = mta_sts_record(&mx(&["mail.example.test"]), &txt(name, records));
        assert_eq!(outcome.result, Judged::Value(expected), "{records:?}");
    }
    let record = txt(name, &["v=STSv1; id=1"]);
    for exchanges in [&[][..], &["."]] {
        assert_eq!(
            mta_sts_record(&mx(exchanges), &record).result,
            Judged::NotChecked(Reason::NoMx)
        );
    }
    assert_eq!(
        mta_sts_record(&mx(&[".", "mail.example.test"]), &record).result,
        Judged::Value("present")
    );
}

#[test]
fn any_caa_record_of_the_domain_is_present() {
    assert_eq!(caa_record(&caa(0)).result, Judged::Value("missing"));
    let outcome = caa_record(&caa(1));
    assert_eq!(outcome.result, Judged::Value("present"));
    assert_eq!(outcome.evidence, ["example.test: 0 issue ca.test"]);
}

#[test]
fn an_alias_to_a_name_that_does_not_exist_dangles() {
    for (rcode, target, expected) in [
        (Rcode::Noerror, Some("a.test"), Judged::Value("resolves")),
        (Rcode::Nxdomain, Some("a.test"), Judged::Value("nxdomain")),
        (Rcode::Noerror, None, Judged::NotChecked(Reason::NoCname)),
        (Rcode::Nxdomain, None, Judged::NotChecked(Reason::NoCname)),
    ] {
        let outcome = cname_target(&alias(rcode, target));
        assert_eq!(outcome.result, expected);
        assert_eq!(outcome.evidence, Vec::from_iter(target));
    }
}

// The spoofing level.

#[test]
fn every_combination_of_dmarc_and_spf_has_its_spoofing_level() {
    #[derive(Clone, Copy, PartialEq)]
    enum Policy {
        /// No record, several, a policy of `none`, or one that `t=y` lowers to it: the first rule.
        Open,
        /// Not `p=reject` for all mail: the second rule.
        Partial,
        Reject,
    }
    let reject = "v=DMARC1; p=reject";
    let dmarc: [(&[&str], Policy); 16] = [
        (&[], Policy::Open),
        (&[reject, reject], Policy::Open),
        (&["v=DMARC1; p=none"], Policy::Open),
        (&["v=DMARC1; p=reject; p=reject"], Policy::Open),
        (&["v=DMARC1; p=none; sp=reject"], Policy::Open),
        (&[" v=DMARC1; p=reject"], Policy::Open),
        (&["v=DMARC1; p=quarantine; t=y"], Policy::Open),
        (&["v=DMARC1; p=quarantine; t=y; pct=50"], Policy::Open),
        (&["v=DMARC1; p=quarantine"], Policy::Partial),
        (&["v=DMARC1; p=quarantine; pct=50"], Policy::Partial),
        (&["v=DMARC1; p=reject; pct=50"], Policy::Partial),
        (&["v=DMARC1; p=reject; t=y"], Policy::Partial),
        (&["v=DMARC1; p=reject; sp=none"], Policy::Partial),
        (&["v=DMARC1; p=reject; np=none"], Policy::Partial),
        (&[reject], Policy::Reject),
        (
            &["v=DMARC1; p=reject; sp=quarantine; pct=100; t=n"],
            Policy::Reject,
        ),
    ];
    let over = format!("v=spf1 {} -all", a_terms(11));
    // Whether SPF holds: one record that ends in `-all` or `~all` within the limit.
    let spf: [(&[&str], bool); 12] = [
        (&[], false),
        (&["v=spf1 -all", "v=spf1 -all"], false),
        (&["v=spf1 -all"], true),
        (&["v=spf1 ~all"], true),
        (&["v=spf1 ?all"], false),
        (&["v=spf1 +all"], false),
        (&["v=spf1 mx"], false),
        (&["v=spf1 nonsense -all"], false),
        (&["v=spf1 a:192.0.2.1 -all"], false),
        (&[&over], false),
        (&["v=spf1 include:example.test -all"], false),
        (&["v=spf1 redirect=example.test"], false),
    ];
    for (dmarc, policy) in dmarc {
        for (spf, holds) in spf {
            let expected = match (policy, holds) {
                (Policy::Open, _) => "high",
                (Policy::Partial, _) | (Policy::Reject, false) => "medium",
                (Policy::Reject, true) => "low",
            };
            let outcome = spoofing_level(DOMAIN, &zone(spf, &[]), &txt(DMARC, dmarc));
            assert_eq!(outcome.result, Judged::Value(expected), "{dmarc:?} {spf:?}");
            assert!(!outcome.evidence.is_empty());
        }
    }
}

#[test]
fn the_evidence_of_the_spoofing_level_names_what_set_it() {
    for (dmarc, spf, expected) in [
        (&[][..], "v=spf1 +all", &["dmarc_record: missing"][..]),
        (
            &["v=DMARC1; p=none"],
            "v=spf1 +all",
            &["dmarc_policy: none"],
        ),
        (
            &["v=DMARC1; p=quarantine; t=y"],
            "v=spf1 -all",
            &["dmarc_policy: quarantine_partial", "t: y"],
        ),
        (
            &["v=DMARC1; p=reject; sp=none"],
            "v=spf1 -all",
            &["sp: none"],
        ),
        (
            &["v=DMARC1; p=quarantine; np=none"],
            "v=spf1 include:example.test ?all",
            &[
                "dmarc_policy: quarantine",
                "np: none",
                "spf_all: neutral",
                "spf_lookups: loop",
            ],
        ),
        (
            &["v=DMARC1; p=reject"],
            "no record",
            &["spf_record: missing"],
        ),
        (
            &["v=DMARC1; p=reject"],
            "v=spf1 -all",
            &[
                "dmarc_policy: reject",
                "spf_record: one",
                "spf_all: fail",
                "spf_lookups: within_limit",
            ],
        ),
    ] {
        let outcome = spoofing_level(DOMAIN, &zone(&[spf], &[]), &txt(DMARC, dmarc));
        assert_eq!(outcome.evidence, expected, "{dmarc:?} {spf}");
    }
}

// Answers that failed.

#[test]
fn a_failed_answer_is_never_a_value() {
    let good = zone(&["v=spf1 -all"], &[]);
    let mail = mx(&["mail.example.test"]);
    let strong = rsa(RSA_2048);
    let weak = rsa(RSA_1024);
    for (bad, reason) in failures(DOMAIN) {
        let failed = Judged::Failed(reason);
        let own = Replies::from([(DOMAIN.to_owned(), bad.clone())]);
        for outcome in [
            spf_record(DOMAIN, &own),
            spf_all(DOMAIN, &own),
            spf_lookups(DOMAIN, &own),
            dmarc_record(&bad),
            dmarc_policy(&bad),
            spoofing_level(DOMAIN, &good, &bad),
            // The DMARC reply alone would give `high`.
            spoofing_level(DOMAIN, &own, &txt(DMARC, &[])),
            spoofing_level(DOMAIN, &own, &txt(DMARC, &["v=DMARC1; p=none"])),
            dkim_keys(&[selector("s1", &[&strong]), ("s2".to_owned(), bad.clone())]),
            dkim_keys(&[selector("s1", &[&weak]), ("s2".to_owned(), bad.clone())]),
            mta_sts_record(&bad, &txt("_mta-sts.example.test", &[])),
            mta_sts_record(&bad, &bad),
            mta_sts_record(&mail, &bad),
            caa_record(&bad),
            cname_target(&bad),
        ] {
            assert_eq!(outcome.result, failed);
        }
        // Without mail, the second reply is not read.
        assert_eq!(
            mta_sts_record(&mx(&["."]), &bad).result,
            Judged::NotChecked(Reason::NoMx)
        );

        // A failed include. `spf_all` reads it unless the end is `pass` anyway, and `spf_record`
        // reads the domain only.
        for (record, expected) in [
            ("v=spf1 include:a.test -all", failed),
            ("v=spf1 include:a.test", failed),
            ("v=spf1 ip4:0.0.0.0/0 include:a.test -all", failed),
            (
                "v=spf1 include:a.test nonsense -all",
                Judged::Value("no_all"),
            ),
        ] {
            let mut replies = zone(&[record], &[]);
            replies.insert("a.test".to_owned(), bad.clone());
            assert_eq!(spf_all(DOMAIN, &replies).result, expected, "{record}");
        }
        let mut include = zone(&["v=spf1 include:a.test +all"], &[]);
        include.insert("a.test".to_owned(), bad.clone());
        assert_eq!(spf_lookups(DOMAIN, &include).result, failed);
        assert_eq!(
            spf_lookups(DOMAIN, &include).evidence,
            ["example.test: v=spf1 include:a.test +all"]
        );
        assert_eq!(spf_all(DOMAIN, &include).result, Judged::Value("pass"));
        assert_eq!(spf_record(DOMAIN, &include).result, Judged::Value("one"));
        let reject = txt(DMARC, &["v=DMARC1; p=reject"]);
        assert_eq!(spoofing_level(DOMAIN, &include, &reject).result, failed);

        // A failed redirect.
        let mut redirect = zone(&["v=spf1 redirect=a.test"], &[]);
        redirect.insert("a.test".to_owned(), bad);
        assert_eq!(spf_all(DOMAIN, &redirect).result, failed);
        assert_eq!(spf_lookups(DOMAIN, &redirect).result, failed);
    }
}

#[test]
fn a_name_or_type_that_was_not_asked_is_no_answer() {
    let failed = Judged::Failed(Reason::NoAnswer);
    let nothing = Replies::new();
    let open = zone(&["v=spf1 redirect=a.test"], &[]);
    let include = zone(&["v=spf1 include:a.test -all"], &[]);
    for outcome in [
        spf_record(DOMAIN, &nothing),
        spf_all(DOMAIN, &nothing),
        spf_lookups(DOMAIN, &nothing),
        spf_all(DOMAIN, &open),
        spf_all(DOMAIN, &include),
        spf_lookups(DOMAIN, &open),
        caa_record(&mx(&[])),
        mta_sts_record(&caa(1), &txt("_mta-sts.example.test", &[])),
        cname_target(&txt("www.example.test", &[])),
    ] {
        assert_eq!(outcome.result, failed);
    }
    // Without the address queries, nothing followed the alias to its end.
    for leave_out in [
        |answers: &mut Answers| answers.a = None,
        |answers: &mut Answers| answers.aaaa = None,
    ] {
        let mut resolved = alias(Rcode::Noerror, Some("a.test")).expect("a reply");
        leave_out(&mut resolved.answers);
        assert_eq!(cname_target(&Ok(resolved)).result, failed);
    }
}

#[test]
fn a_cut_answer_is_not_judged() {
    let cut = |records: &[&str]| {
        reply(
            DOMAIN,
            Rcode::Noerror,
            Some(ResolveError::Limit),
            txt_answers(records),
        )
    };
    let failed = Judged::Failed(Reason::Limit);
    let mut records = vec!["other text"; 63];
    // 63 TXT records beside a longer list of another type: the TXT list is whole.
    assert_eq!(
        dmarc_record(&cut(&records)).result,
        Judged::Value("missing")
    );
    records.push("v=spf1 -all");
    let own = Replies::from([(DOMAIN.to_owned(), cut(&records))]);
    for outcome in [
        spf_record(DOMAIN, &own),
        spf_all(DOMAIN, &own),
        spf_lookups(DOMAIN, &own),
        dmarc_record(&cut(&records)),
        dmarc_policy(&cut(&records)),
        dkim_keys(&[("s1".to_owned(), cut(&records))]),
        mta_sts_record(&mx(&["mail.example.test"]), &cut(&records)),
    ] {
        assert_eq!(outcome.result, failed);
    }
    // One record is enough for MX and CAA.
    let mut many = mx(&["mail.example.test"; 64]).expect("a reply");
    many.error = Some(ResolveError::Limit);
    let record = txt("_mta-sts.example.test", &["v=STSv1; id=1"]);
    assert_eq!(
        mta_sts_record(&Ok(many), &record).result,
        Judged::Value("present")
    );
    let mut many = caa(64).expect("a reply");
    many.error = Some(ResolveError::Limit);
    assert_eq!(caa_record(&Ok(many)).result, Judged::Value("present"));

    // A selected record that can be cut at 4 KiB, and a long one that no rule selects.
    for (length, whole) in [(4092, true), (4093, false), (4096, false)] {
        let start = "v=spf1 -all x=";
        let long = format!("{start}{}", "a".repeat(length - start.len()));
        let expected = if whole { Judged::Value("fail") } else { failed };
        assert_eq!(all_of(&[&long], &[]), expected, "{length}");
        let own = format!("{}{long}", "x");
        assert_eq!(
            all_of(&[&own[..length], "v=spf1 -all"], &[]),
            Judged::Value("fail")
        );
    }
}

// Hostile input.

/// The record with each prefix of it, and with each character replaced by each of a few others.
fn changed(record: &str) -> Vec<String> {
    let ends = record.char_indices().map(|(at, _)| at);
    let mut all: Vec<String> = ends.map(|at| record[..at].to_owned()).collect();
    for (at, c) in record.char_indices() {
        for new in [
            "", ";", "=", " ", "/", ":", "%", "\u{fffd}", "\0", "\u{202e}", "\u{200b}",
        ] {
            all.push(format!(
                "{}{new}{}",
                &record[..at],
                &record[at + c.len_utf8()..]
            ));
        }
    }
    all
}

/// Every function on one text in every place.
fn judge_all(text: &str) -> Vec<Outcome> {
    let own = zone(&[text], &[]);
    let included = zone(
        &["v=spf1 include:a.test redirect=a.test"],
        &[("a.test", &[text])],
    );
    let reply = txt(DMARC, &[text]);
    let mail = mx(&["mail.example.test"]);
    let mut hostile_caa = caa(1).expect("a reply");
    if let Some(record) = hostile_caa.answers.caa.iter_mut().flatten().next() {
        record.value = text.to_owned();
    }
    for replies in [&own, &included] {
        spf_names_needed(DOMAIN, replies);
    }
    vec![
        spf_record(DOMAIN, &own),
        spf_all(DOMAIN, &own),
        spf_lookups(DOMAIN, &own),
        spf_all(DOMAIN, &included),
        spf_lookups(DOMAIN, &included),
        dmarc_record(&reply),
        dmarc_policy(&reply),
        spoofing_level(DOMAIN, &own, &reply),
        spoofing_level(DOMAIN, &included, &txt(DMARC, &["v=DMARC1; p=reject"])),
        dkim_keys(&[selector("s1", &[text])]),
        mta_sts_record(&mail, &reply),
        caa_record(&Ok(hostile_caa)),
    ]
}

#[test]
fn no_text_causes_a_panic_or_reaches_a_terminal_unchanged() {
    let mut texts: Vec<String> = [
        "v=spf1 a:a.test/24//64 -include:b.test ip4:192.0.2.0/24 exists:%{i2r/}.%%.c.test redirect=%{d}.d.test ~all",
        "v=DMARC1; p=reject; sp=none; np=none; t=y; pct=50; rua=mailto:a@example.test",
        "v=STSv1; id=20260101T000000;",
        &rsa(RSA_1024),
        &rsa(RSA_1024_PKCS1),
        &format!("v=DKIM1; k=ed25519; p={}", ED25519.trim()),
    ]
    .iter()
    .flat_map(|record| changed(record))
    .collect();
    for start in ["", "v=spf1 ", "v=DMARC1;", "v=DKIM1; p=", "v=STSv1;"] {
        for filler in [
            "",
            "a",
            " a",
            " include:a.test",
            "%{i}",
            " a:%{",
            ";",
            "=",
            "\u{fffd}",
            "\u{202e}",
            "\0",
            "\u{200b}",
        ] {
            for length in [100, 4000, 4096] {
                let mut text = start.to_owned();
                while !filler.is_empty() && text.len() + filler.len() <= length {
                    text.push_str(filler);
                }
                texts.push(text);
            }
        }
    }
    for text in &texts {
        for outcome in judge_all(text) {
            let size: usize = outcome.evidence.iter().map(String::len).sum();
            assert!(size <= 4096, "{text:?}");
            for shown in outcome.evidence.iter().flat_map(|entry| entry.chars()) {
                assert!(
                    !shown.is_control() && !matches!(shown, '\u{202e}' | '\u{200b}'),
                    "{text:?}"
                );
            }
        }
    }
}

#[test]
fn an_evidence_entry_that_does_not_fit_is_left_out() {
    let long = format!("v=spf1 exp={}", "a".repeat(3000));
    let records = [long.as_str(), &long, "v=spf1 -all"];
    let outcome = spf_record(DOMAIN, &zone(&records, &[]));
    assert_eq!(outcome.result, Judged::Value("multiple"));
    assert_eq!(
        outcome.evidence,
        [
            format!("example.test: {long}"),
            "example.test: v=spf1 -all".to_owned()
        ]
    );
}

// The closed list.

#[test]
fn the_rules_give_exactly_the_values_of_the_closed_list() {
    let spf = |record: &str| zone(&[record], &[]);
    let over = format!("v=spf1 {}", a_terms(11));
    let spf_cases = [
        zone(&[], &[]),
        zone(&["v=spf1 -all", "v=spf1 -all"], &[]),
        spf("v=spf1 -all"),
        spf("v=spf1 ~all"),
        spf("v=spf1 ?all"),
        spf("v=spf1 +all"),
        spf("v=spf1 include:example.test"),
        spf(&over),
    ];
    let dmarc_cases = [
        txt(DMARC, &[]),
        txt(DMARC, &["v=DMARC1; p=none", "v=DMARC1; p=none"]),
        txt(DMARC, &["v=DMARC1; p=none"]),
        txt(DMARC, &["v=DMARC1; p=quarantine"]),
        txt(DMARC, &["v=DMARC1; p=quarantine; t=y"]),
        txt(DMARC, &["v=DMARC1; p=reject"]),
        txt(DMARC, &["v=DMARC1; p=reject; pct=1"]),
    ];
    let sts = txt("_mta-sts.example.test", &["v=STSv1; id=1"]);
    let mail = mx(&["mail.example.test"]);
    let mut outcomes: Vec<(&str, Outcome)> = Vec::new();
    for replies in &spf_cases {
        outcomes.push(("spf_record", spf_record(DOMAIN, replies)));
        outcomes.push(("spf_all", spf_all(DOMAIN, replies)));
        outcomes.push(("spf_lookups", spf_lookups(DOMAIN, replies)));
        for dmarc in &dmarc_cases {
            outcomes.push(("spoofing_level", spoofing_level(DOMAIN, replies, dmarc)));
        }
    }
    for dmarc in &dmarc_cases {
        outcomes.push(("dmarc_record", dmarc_record(dmarc)));
        outcomes.push(("dmarc_policy", dmarc_policy(dmarc)));
    }
    for records in [&[][..], &[&rsa(RSA_1024)], &[&rsa(RSA_2048)]] {
        let records: Vec<&str> = records.iter().map(|r| r.as_str()).collect();
        outcomes.push(("dkim_keys", dkim_keys(&[selector("s1", &records)])));
    }
    outcomes.extend([
        ("mta_sts_record", mta_sts_record(&mail, &sts)),
        ("mta_sts_record", mta_sts_record(&mail, &txt(DOMAIN, &[]))),
        ("mta_sts_record", mta_sts_record(&mx(&[]), &sts)),
        ("caa_record", caa_record(&caa(0))),
        ("caa_record", caa_record(&caa(1))),
        ("cname_target", cname_target(&alias(Rcode::Noerror, None))),
        (
            "cname_target",
            cname_target(&alias(Rcode::Noerror, Some("a.test"))),
        ),
        (
            "cname_target",
            cname_target(&alias(Rcode::Nxdomain, Some("a.test"))),
        ),
    ]);
    for observation in &OBSERVATIONS {
        let mut values = BTreeSet::new();
        let mut reasons = BTreeSet::new();
        for (name, outcome) in &outcomes {
            if *name == observation.name {
                match outcome.result {
                    Judged::Value(value) => values.insert(value),
                    Judged::NotChecked(reason) => reasons.insert(reason.as_str()),
                    Judged::Failed(reason) => panic!("{name}: {reason}"),
                };
            }
        }
        let listed = |list: &[&'static str]| -> BTreeSet<&str> {
            // The caller knows the proof method, and the rules do not.
            let known = list.iter().copied().filter(|v| *v != "file_proof_only");
            known.collect()
        };
        assert_eq!(values, listed(observation.values), "{}", observation.name);
        assert_eq!(
            reasons,
            listed(observation.not_checked),
            "{}",
            observation.name
        );
    }
}
