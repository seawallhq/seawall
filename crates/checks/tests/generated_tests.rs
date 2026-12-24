//! The import of OSV records on generated input. CONTRIBUTING.md, "Add a reader", says how to add a
//! reader and how to run more inputs.

use std::collections::BTreeMap;
use std::path::Path;

use checks::draft::{Map, Triple};
use checks::osv::{OsvError, SkipReason, Skipped, convert};
use generated_input::proptest::collection::vec;
use generated_input::proptest::prelude::*;
use generated_input::proptest::sample::select;
use generated_input::{check, edited, read, seeds};
use serde_json::{Value, json};

/// The inputs of each property. Not below 256, so that a rare form still comes up.
const CASES: u32 = 256;

/// The most entries of a built record: enough for each package on each release.
const ENTRIES: usize = 12;

fn map() -> Map {
    let entry = |name: &str| (name.to_string(), vec![name.to_string()]);
    ["libde265", "curl", "sudo"].map(entry).into()
}

#[test]
fn edited_records() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/osv");
    let texts = seeds(&folder).into_iter().map(|(_, text)| text).collect();
    check(CASES, edited(texts), |text| {
        let result = read("osv::convert", &text, || convert(&text, &map()));
        if let Err(error) = result {
            prop_assert!(!error.to_string().contains('\n'), "{}", error);
        }
        Ok(())
    });
}

#[test]
fn every_entry_has_its_triple_or_its_reason() {
    let ecosystems = &[
        ("Debian:12", Some("debian 12")),
        ("Debian:13", Some("debian 13")),
        ("Ubuntu:24.04:LTS", Some("ubuntu 24.04")),
        ("Ubuntu:Pro:24.04:LTS", None),
        ("Debian:7", None),
        ("Alpine:v3.20", None),
    ][..];
    let packages = &["libde265", "curl", "sudo", "unknown"][..];
    let entry = (
        select(packages),
        select(ecosystems),
        prop::option::of(1..99_u32),
    );
    check(
        CASES,
        (vec(entry, 0..ENTRIES), any::<bool>()),
        |(entries, withdrawn)| {
            let unique: BTreeMap<_, _> = entries.into_iter().map(|(p, e, n)| ((p, e), n)).collect();
            let (mut affected, mut triples, mut skipped) = (Vec::new(), Vec::new(), Vec::new());
            for ((package, (ecosystem, distribution)), fix) in &unique {
                let mut events = vec![json!({"introduced": "0"})];
                events.extend(fix.map(|n| json!({"fixed": format!("{n}-1")})));
                affected.push(json!({
                    "package": {"name": package, "ecosystem": ecosystem},
                    "ranges": [{"type": "ECOSYSTEM", "events": events}],
                }));
                let mut skip = |reason| {
                    skipped.push(Skipped {
                        package: package.to_string(),
                        ecosystem: ecosystem.to_string(),
                        reason,
                    });
                };
                match (distribution, fix) {
                    (None, _) => skip(SkipReason::OtherEcosystem),
                    (Some(_), None) => skip(SkipReason::Unfixed),
                    (Some(_), Some(_)) if *package == "unknown" => skip(SkipReason::NoMap),
                    (Some(distribution), Some(n)) => triples.push(Triple {
                        package: package.to_string(),
                        distribution: distribution.to_string(),
                        fixed_version: format!("{n}-1"),
                    }),
                }
            }
            let mut record = json!({"id": "EXAMPLE-1", "affected": affected});
            let text = record.to_string();
            let result = read("osv::convert", &text, || convert(&text, &map()));
            if triples.is_empty() {
                prop_assert_eq!(result, Err(OsvError::NoFixed(skipped)), "{}", text);
            } else {
                let import = result.map(|import| (import.triples, import.skipped));
                prop_assert_eq!(import, Ok((triples, skipped)), "{}", text);
            }
            if withdrawn {
                record["withdrawn"] = Value::from("2026-01-01T00:00:00Z");
                let text = record.to_string();
                let result = read("osv::convert", &text, || convert(&text, &map()));
                prop_assert!(matches!(result, Err(OsvError::Invalid(_))), "{:?}", result);
            }
            Ok(())
        },
    );
}
