//! The hosts of a domain, folded from lines of the record.

use domain::hosts::Hosts;
use serde_json::{Value, json};

fn line(target: &str, outputs: Value) -> Value {
    json!({
        "seq": 7, "kind": "discovery", "action": "discover", "target": target, "outputs": outputs,
    })
}

/// The `outputs` of a host with one address.
fn host(name: &str) -> Value {
    json!({
        "names": [name, "lb.example"],
        "cname": "lb.example",
        "addresses": [{
            "address": "192.0.2.1",
            "class": "third_party",
            "provider": "aws",
            "rdap_owner": null,
            "rdap_reason": "http_404",
            "reverse": "one.example",
            "reverse_reason": null,
        }],
        "sources": ["crt.sh", "label"],
        "wildcard_certificate": false,
        "new": true,
        "gone": false,
    })
}

fn gone(name: &str) -> Value {
    let mut outputs = host(name);
    outputs["names"] = json!([name]);
    outputs["cname"] = Value::Null;
    outputs["addresses"] = json!([]);
    outputs["new"] = json!(false);
    outputs["gone"] = json!(true);
    outputs
}

#[test]
fn the_last_line_of_each_host_of_the_domain_counts() {
    let (www, mail) = ("www.a.example", "mail.a.example");
    let mut changed = host(www);
    changed["new"] = json!(false);
    let mut hosts = Hosts::new("a.example");
    for line in [
        json!({ "kind": "check", "action": "outside_check", "target": "a.example/x.a.example" }),
        line("a.example/www.a.example", host(www)),
        line("a.example/mail.a.example", host(mail)),
        // Another domain of the scope file, which is under this one.
        line("www.a.example/b.www.a.example", host("b.www.a.example")),
        line("www.a.example/www.a.example", gone(www)),
        line("a.example/mail.a.example", gone(mail)),
        line("a.example/www.a.example", changed.clone()),
    ] {
        hosts.add(&line).expect("a good line");
    }
    let all: Vec<_> = hosts
        .iter()
        .map(|(name, host)| (name, json!(host)))
        .collect();
    assert_eq!(all, [(mail, gone(mail)), (www, changed)]);
    let present: Vec<_> = hosts.present().map(|(name, _)| name).collect();
    assert_eq!(present, [www]);
}

#[test]
fn a_line_of_another_form_is_an_error() {
    const TARGET: &str = "a.example/www.a.example";
    let set = |path: &str, value: Value| {
        let mut line = line(TARGET, host("www.a.example"));
        *line.pointer_mut(path).expect("a field") = value;
        line
    };
    let without = |path: &str, field: &str| {
        let mut line = line(TARGET, host("www.a.example"));
        let object = line.pointer_mut(path).and_then(Value::as_object_mut);
        object.expect("an object").remove(field).expect("a field");
        line
    };
    let mut more = host("www.a.example");
    more["more"] = json!(1);
    let mut gone_with_alias = gone("www.a.example");
    gone_with_alias["cname"] = json!("lb.example");
    let address = host("www.a.example")["addresses"][0].clone();
    for (bad, problem) in [
        (set("/action", json!("other")), "action"),
        (set("/target", json!("a.example")), "target"),
        (set("/target", json!("a.example/www.b.example")), "target"),
        (
            set("/target", json!("b.example/mail.b.example")),
            "first of the names",
        ),
        (line(TARGET, more), "outputs"),
        (without("/outputs", "cname"), "outputs"),
        (without("/outputs/addresses/0", "reverse_reason"), "outputs"),
        (set("/outputs/sources", json!(["other"])), "outputs"),
        (set("/outputs/names/1", json!("LB.example")), "lower-case"),
        (
            set("/outputs/addresses", json!([address, address])),
            "order",
        ),
        (
            set("/outputs/addresses/0/provider", Value::Null),
            "provider",
        ),
        (
            set("/outputs/addresses/0/rdap_owner", json!("Net")),
            "reason why",
        ),
        (
            set("/outputs/addresses/0/rdap_reason", json!("other")),
            "one of the list",
        ),
        (
            set("/outputs/addresses/0/provider", json!("a\u{202e}b")),
            "plain text",
        ),
        (
            set("/outputs/addresses/0/reverse", json!("a b")),
            "reverse name",
        ),
        (line(TARGET, gone_with_alias), "gone"),
    ] {
        let mut hosts = Hosts::new("a.example");
        let error = hosts.add(&bad).expect_err(problem);
        assert_eq!(error.seq, Some(7));
        assert!(error.to_string().contains(problem), "{error}: {bad}");
        assert_eq!(hosts.iter().count(), 0);
    }
}
