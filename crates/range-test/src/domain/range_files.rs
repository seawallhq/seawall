//! The rules that the files of `range/domain/` keep and that no program of the range checks.

use std::collections::BTreeMap;

use domain::lookup::Rcode;

use super::discovery::{lookups_spf, planted};

fn pin(name: &str) -> &'static str {
    let pins = include_str!("../../../../range/domain/pins.env");
    pins.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .expect("a pin")
}

#[test]
fn the_pins_name_the_toolchain_and_digests() {
    let toolchain = include_str!("../../../../rust-toolchain.toml");
    let version = toolchain
        .lines()
        .find_map(|line| line.strip_prefix("channel = \"")?.strip_suffix('"'))
        .expect("a channel");
    for (name, tag) in [
        ("RUST_IMAGE", format!("rust:{version}-slim-trixie")),
        ("DEBIAN_IMAGE", "debian:13-slim".to_owned()),
    ] {
        let digest = pin(name)
            .strip_prefix(&format!("docker.io/library/{tag}@sha256:"))
            .unwrap_or_else(|| panic!("{name} is not {tag}"));
        assert_eq!(digest.len(), 64, "{name}");
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    let date = pin("DEBIAN_SNAPSHOT").as_bytes();
    assert_eq!((date.len(), date[8], date[15]), (16, b'T', b'Z'));
}

#[test]
fn the_two_range_test_zones_differ_only_in_the_proof() {
    let with = include_str!("../../../../range/domain/zones/range.test.zone");
    let without = include_str!("../../../../range/domain/zones/range.test-notoken.zone");
    let (proof, rest): (Vec<&str>, Vec<&str>) = with
        .lines()
        .partition(|line| line.starts_with("_seawall-proof "));
    assert_eq!(proof.len(), 1);
    assert_eq!(rest, without.lines().collect::<Vec<_>>());
}

/// The lines of one service of `compose.yaml`, without their indent.
fn service(name: &str) -> Vec<&'static str> {
    let compose = include_str!("../../../../range/domain/compose.yaml");
    let head = format!("  {name}:");
    compose
        .lines()
        .skip_while(|line| *line != head)
        .skip(1)
        .take_while(|line| line.starts_with("    "))
        .map(str::trim)
        .collect()
}

/// Compose before 5.6.0 refuses the context `service:builder` when the profile of `builder` is off. So
/// `builder` has no profile, and its scale keeps it from being started. Without `network_mode`, Compose
/// makes a default network for it, with a way out of the host.
#[test]
fn the_builder_is_always_enabled_and_never_started() {
    let builder = service("builder");
    assert!(builder.contains(&"scale: 0"), "{builder:?}");
    assert!(builder.contains(&"network_mode: none"), "{builder:?}");
    assert!(!builder.iter().any(|line| line.starts_with("profiles:")));
    for name in ["stub-ct", "tool"] {
        let lines = service(name);
        assert!(lines.contains(&r#"builder: "service:builder""#), "{name}");
        assert!(lines.contains(&"profiles: [lookup]"), "{name}");
    }
}

/// The image `builder` compiles the gateway, whose build script reads every input of the helper and
/// the generated sums. So the filtered build context holds them all, and gives the digest of the tree.
#[test]
fn the_builder_gets_every_input_of_the_helper() {
    let ignore = include_str!("../../../../range/domain/images/builder/Dockerfile.dockerignore");
    let rules: Vec<&str> = ignore
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(rules.first(), Some(&"*"));
    assert_eq!(rules.last(), Some(&"**/target"));
    let inner = &rules[1..rules.len() - 1];
    assert!(inner.iter().all(|rule| rule.starts_with('!')), "{inner:?}");
    let inputs = xtask::inputs::FILES.iter().chain(&xtask::inputs::FOLDERS);
    for path in inputs.chain(&[xtask::inputs::SUMS_PATH, xtask::inputs::INPUTS_PATH]) {
        let top = path.split('/').next().expect("a name");
        assert!(inner.contains(&format!("!{top}").as_str()), "{path}");
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in xtask::inputs::files(&root).expect("the inputs") {
        assert!(!file.split('/').any(|name| name == "target"), "{file}");
    }
}

/// `rust-toolchain.toml` is in the context, and rustup must not install what it lists.
#[test]
fn the_builder_keeps_the_toolchain_of_its_image() {
    let file = include_str!("../../../../range/domain/images/builder/Dockerfile");
    let at = |start: &str| file.lines().position(|line| line.starts_with(start));
    let toolchain = at("ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}").expect("the toolchain");
    assert!(at("FROM ").expect("an image") < toolchain);
    assert!(toolchain < at("COPY ").expect("the sources"));
}

/// The zones of a configuration file of NSD, each with its file.
fn zones_of(conf: &'static str) -> BTreeMap<&'static str, &'static str> {
    let values = |key: &str| -> Vec<&str> {
        let lines = conf.lines().map(str::trim);
        lines
            .filter_map(|line| line.strip_prefix(key))
            .map(|value| value.trim().trim_matches('"'))
            .collect()
    };
    let (names, files) = (values("name:"), values("zonefile:"));
    assert_eq!(names.len(), files.len());
    names.into_iter().zip(files).collect()
}

fn range_folder() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../range/domain")
}

fn zone_file(name: &str) -> String {
    let path = range_folder().join("zones").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn both_name_servers_have_the_zones_of_the_scope_file() {
    let zones = zones_of(include_str!(
        "../../../../range/domain/images/nsd/ns-a.conf"
    ));
    let other = zones_of(include_str!(
        "../../../../range/domain/images/nsd/ns-b.conf"
    ));
    assert_eq!(zones, other);
    for (zone, file) in &zones {
        let origin = format!("$ORIGIN {zone}.");
        assert!(zone_file(file).lines().any(|line| line == origin), "{file}");
    }
    let scope: toml::Table = include_str!("../../../../range/domain/config/scope.toml")
        .parse()
        .expect("scope.toml");
    let mut domains: Vec<&str> = scope["domain"]
        .as_array()
        .expect("domains")
        .iter()
        .map(|domain| domain["name"].as_str().expect("a name"))
        .collect();
    domains.sort_unstable();
    let forward = zones.keys().filter(|zone| !zone.ends_with(".arpa"));
    assert_eq!(domains, forward.copied().collect::<Vec<_>>());
}

/// A run gives a host outside every declared range another class. `intranet` is that host of `range.test`,
/// and the other hosts are the ones inside.
#[test]
fn only_intranet_is_in_no_declared_range() {
    let scope: toml::Table = include_str!("../../../../range/domain/config/scope.toml")
        .parse()
        .expect("scope.toml");
    let domains = scope["domain"].as_array().expect("domains").iter();
    let ranges: Vec<domain::net::ipnet::IpNet> = domains
        .filter_map(|domain| domain.get("ranges")?.as_array())
        .flatten()
        .map(|range| range.as_str().expect("a range").parse().expect("a range"))
        .collect();
    let records = records("range.test");
    for (host, declared) in [
        ("www", true),
        ("mail", true),
        ("ssh", true),
        ("shop", true),
        ("intranet", false),
    ] {
        let address = &records[&(format!("{host}.range.test"), "A".to_owned())][0];
        let address: std::net::IpAddr = address.parse().expect("an address");
        let inside = ranges.iter().any(|range| range.contains(&address));
        assert_eq!(inside, declared, "{host} {address}");
    }
}

#[test]
fn web_planted_has_the_addresses_of_www_and_its_own_profile() {
    let lines = service("web-planted");
    assert!(lines.contains(&"profiles: [discovery]"), "{lines:?}");
    let zone = zone_file("range.test.zone");
    for (record, key) in [
        ("www IN A ", "ipv4_address"),
        ("www IN AAAA ", "ipv6_address"),
    ] {
        let address = zone.lines().find_map(|line| line.strip_prefix(record));
        let address = address.expect("an address of www");
        let named = |line: &&str| {
            line.strip_prefix(key)
                .and_then(|value| value.strip_prefix(": "))
                .is_some_and(|value| value.trim_matches('"') == address)
        };
        assert!(lines.iter().any(named), "{address} is not in {lines:?}");
    }
}

/// The quoted strings of a line of a zone file. None of the files has an escaped quote.
fn strings(line: &str) -> Vec<&str> {
    line.split('"').skip(1).step_by(2).collect()
}

/// The records of a zone file by full name and type. The text of a TXT record is joined, as a reader
/// joins it.
fn records(domain: &str) -> BTreeMap<(String, String), Vec<String>> {
    let mut records: BTreeMap<_, Vec<String>> = BTreeMap::new();
    for line in zone_file(&format!("{domain}.zone")).lines() {
        let Some((name, rest)) = line.split_once(" IN ") else {
            continue;
        };
        let (kind, data) = rest.split_once(' ').expect("data");
        let name = match name {
            "@" => domain.to_owned(),
            name => format!("{name}.{domain}"),
        };
        let data = match kind {
            "TXT" => strings(data).concat(),
            _ => data.to_owned(),
        };
        let list = records.entry((name, kind.to_owned())).or_default();
        list.push(data);
    }
    records.values_mut().for_each(|list| list.sort());
    records
}

/// One string of a TXT record has at most 255 bytes (RFC 1035, section 3.3).
#[test]
fn no_string_of_a_zone_file_is_too_long() {
    for entry in std::fs::read_dir(range_folder().join("zones")).expect("zones") {
        let name = entry.expect("a file").file_name();
        let name = name.to_str().expect("a name");
        for line in zone_file(name)
            .lines()
            .filter(|line| !line.starts_with(';'))
        {
            assert_eq!(line.matches('"').count() % 2, 0, "{name}: {line}");
            for string in strings(line) {
                assert!(string.len() <= 255, "{name}: {} bytes", string.len());
            }
        }
    }
}

#[test]
fn the_spf_record_of_lookups_test_is_one_record_with_eleven_lookups() {
    let records = records("lookups.test");
    let texts = |name: &str| records.get(&(name.to_owned(), "TXT".to_owned()));
    assert_eq!(texts("lookups.test"), Some(&vec![lookups_spf()]));
    let spf = lookups_spf();
    let includes: Vec<&str> = spf
        .split(' ')
        .filter_map(|term| term.strip_prefix("include:"))
        .collect();
    assert_eq!(includes.len(), 11);
    for name in includes {
        let text = &texts(name).expect("a TXT record")[0];
        assert_eq!(text, "v=spf1 ip4:10.89.0.22 -all", "{name}");
    }
}

/// What `discovery-zones` asks the servers for is what the zone files hold.
#[test]
fn the_planted_records_are_in_the_zone_files() {
    for planted in planted() {
        let (_, domain) = planted.name.split_at(
            planted
                .name
                .trim_end_matches(".test")
                .rfind('.')
                .map_or(0, |dot| dot + 1),
        );
        let records = records(domain);
        let exists = records.keys().any(|(name, _)| *name == planted.name);
        let wildcard = format!("*.{domain}");
        let has_wildcard = records.keys().any(|(name, _)| *name == wildcard);
        // The wildcard answers only for a name that does not exist (RFC 4592, section 2.2.1).
        let asked = if exists { &planted.name } else { &wildcard };
        let rcode = if exists || has_wildcard {
            Rcode::Noerror
        } else {
            Rcode::Nxdomain
        };
        assert_eq!(planted.rcode, rcode, "{}", planted.name);
        let of = |kind: &str| {
            let key = (asked.clone(), kind.to_owned());
            records.get(&key).cloned().unwrap_or_default()
        };
        let mut lists = Vec::new();
        let answers = &planted.answers;
        if let Some(list) = &answers.a {
            lists.push(("A", list.iter().map(ToString::to_string).collect()));
        }
        if let Some(list) = &answers.aaaa {
            lists.push(("AAAA", list.iter().map(ToString::to_string).collect()));
        }
        if let Some(list) = &answers.txt {
            lists.push(("TXT", list.clone()));
        }
        if let Some(list) = &answers.mx {
            assert!(list.is_empty());
            lists.push(("MX", Vec::new()));
        }
        if let Some(list) = &answers.caa {
            assert!(list.is_empty());
            lists.push(("CAA", Vec::new()));
        }
        assert_eq!(lists.len(), planted.types.len(), "{}", planted.name);
        for (kind, list) in lists {
            assert_eq!(of(kind), list, "{} {kind}", planted.name);
        }
    }
}
