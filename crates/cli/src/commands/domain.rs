//! `domain hosts`: lists the hosts that the runs of `discover` found under a domain, from the record.
//!
//! It prints one line for each address of a host:
//! `<host> <address> <class> <provider or -> <owner or -> <reverse or ->`. The owner is a JSON string,
//! because it comes from a registry and can hold spaces. A host without an address has one line with `-`
//! in each place. The words `gone` and `wildcard_certificate` come at the end when they apply. The exit
//! code is 1 when the record has no host of the domain, so a misspelled name does not look like an
//! empty domain.

use std::path::Path;
use std::thread;

use domain::hosts::{Host, HostAddress, Hosts};
use domain::state::BadLine;
use serde_json::{Value, json};

use crate::output::{Outcome, ascii};
use crate::record::{RETRY_DELAY, record_failure};

/// Runs the command. It reads the record once more after a short wait when the first read fails,
/// because the gateway can be in the middle of a line.
pub(crate) fn hosts(record: &Path, domain: &str) -> Outcome {
    let read = || {
        let mut hosts = Hosts::new(domain);
        let mut folded = Ok(());
        let fingerprint = evidence::read_chain(record, |line| {
            if folded.is_ok() {
                folded = hosts.add(&line);
            }
        })?;
        Ok((folded.map(|()| hosts), fingerprint))
    };
    let result = read().or_else(|_| {
        thread::sleep(RETRY_DELAY);
        read()
    });
    match result {
        Ok((hosts, fingerprint)) => outcome(domain, hosts, fingerprint),
        Err(e) => record_failure(&e),
    }
}

fn outcome(domain: &str, hosts: Result<Hosts, BadLine>, fingerprint: String) -> Outcome {
    let hosts = match hosts {
        Ok(hosts) => hosts,
        Err(e) => return Outcome::failure("record_malformed", e.to_string(), Some(fingerprint)),
    };
    let mut lines = Vec::new();
    let mut values = Vec::new();
    for (name, host) in hosts.iter() {
        lines.extend(host_lines(name, host));
        values.push(json!({
            "host": name,
            "names": host.names,
            "cname": host.cname,
            "addresses": host.addresses,
            "sources": host.sources,
            "wildcard_certificate": host.wildcard_certificate,
            "gone": host.gone,
        }));
    }
    if values.is_empty() {
        let detail = format!("the record has no host of {domain:?}: run discover first");
        return Outcome::failure("no_hosts", detail, Some(fingerprint));
    }
    let fields = vec![
        ("domain", Value::from(domain)),
        ("hosts", Value::from(values)),
    ];
    Outcome::success(fields, lines, Some(fingerprint))
}

fn host_lines(name: &str, host: &Host) -> Vec<String> {
    let mut marks = String::new();
    for (mark, applies) in [
        (" gone", host.gone),
        (" wildcard_certificate", host.wildcard_certificate),
    ] {
        if applies {
            marks.push_str(mark);
        }
    }
    let line = |address: &HostAddress| {
        let or_dash = |text: &Option<String>| text.clone().unwrap_or_else(|| "-".into());
        let owner = address.rdap_owner.as_ref();
        let owner = owner.map(|owner| ascii(&Value::from(owner.as_str()).to_string()));
        format!(
            "{name} {} {} {} {} {}{marks}",
            address.address,
            address.class.as_str(),
            or_dash(&address.provider),
            or_dash(&owner),
            or_dash(&address.reverse),
        )
    };
    if host.addresses.is_empty() {
        return vec![format!("{name} - - - - -{marks}")];
    }
    host.addresses.iter().map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;

    use evidence::{Event, Kind, VERSION, Writer};

    fn host(name: &str, addresses: Value, gone: bool) -> Value {
        json!({
            "names": [name],
            "cname": null,
            "addresses": addresses,
            "sources": ["crt.sh"],
            "wildcard_certificate": name != "a.example",
            "new": !gone,
            "gone": gone,
        })
    }

    #[test]
    fn domain_hosts() {
        let dir = std::env::temp_dir().join(format!("dmh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut writer = Writer::open(&dir, 1 << 20).unwrap();
        let mut write = |target: &str, outputs: Value| {
            let event = Event {
                version: VERSION,
                installation: "test-install".into(),
                time: "2026-12-23T09:00:00Z".into(),
                corr: Some("r0123456789abcdef".into()),
                kind: Kind::Discovery,
                component: Some("gateway".into()),
                target: Some(target.into()),
                action: Some("discover".into()),
                inputs: json!({}),
                outputs,
                state: None,
            };
            writer.append(&event).unwrap()
        };
        let addresses = json!([
            {
                "address": "192.0.2.1", "class": "third_party", "provider": "aws",
                "rdap_owner": "Ex\u{e4}mple \"Net\"", "rdap_reason": null,
                "reverse": "one.example", "reverse_reason": null,
            },
            {
                "address": "2001:db8::1", "class": "unconfirmed", "provider": null,
                "rdap_owner": null, "rdap_reason": "timeout",
                "reverse": null, "reverse_reason": null,
            },
        ]);
        write(
            "a.example/a.example",
            host("a.example", addresses.clone(), false),
        );
        write(
            "a.example/x.a.example",
            host("x.a.example", addresses.clone(), false),
        );
        write(
            "a.example/x.a.example",
            host("x.a.example", json!([]), true),
        );
        let end = write("b.example/b.example", host("b.example", json!([]), false));

        let found = hosts(&dir, "a.example");
        let expected = [
            r#"a.example 192.0.2.1 third_party aws "Ex\u00e4mple \"Net\"" one.example"#,
            "a.example 2001:db8::1 unconfirmed - - -",
            "x.a.example - - - - - gone wildcard_certificate",
        ];
        assert_eq!(
            (found.code, found.lines),
            (0, expected.map(str::to_owned).to_vec())
        );
        assert_eq!(found.fingerprint, Some(end));
        let entry = |name: &str, addresses: &Value, gone: bool| {
            let mut entry = host(name, addresses.clone(), gone);
            entry.as_object_mut().unwrap().remove("new");
            entry["host"] = json!(name);
            entry
        };
        assert_eq!(
            Value::Object(found.json),
            json!({
                "ok": true,
                "domain": "a.example",
                "hosts": [
                    entry("a.example", &addresses, false),
                    entry("x.a.example", &json!([]), true),
                ],
            })
        );

        let found = hosts(&dir, "c.example");
        assert_eq!((found.code, &found.json["error"]), (1, &json!("no_hosts")));
        write("a.example/a.example", json!({}));
        let found = hosts(&dir, "a.example");
        assert_eq!(
            (found.code, &found.json["error"]),
            (1, &json!("record_malformed"))
        );
        assert!(found.lines.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
