//! The rules that the files of `range/domain/` keep and that no program of the range checks.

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
