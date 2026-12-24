//! The plan block: its exact bytes, the round trip both ways, each refused form and the UTC
//! times at their edges.

use std::fs;
use std::path::Path;

use protocol::plan_block::{
    Finding, LINES, MAX_BLOCK, MAX_TIME, PlanBlock, PlanError, format_utc, parse_utc,
};
use protocol::steps::StepType;

const HOST_KEY: &str = "SHA256:hostkeyhostkeyhostkeyhostkeyhostkeyhostkeyA";

const RECIPE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

const BLOCK: &str = "seawall-plan 2
target web-1.example
host-key SHA256:hostkeyhostkeyhostkeyhostkeyhostkeyhostkeyA
plan p20261219a
finding management-port-public 22
step firewall_restrict_port
args 22 10.0.0.0/8
guard 120
recipe 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
not-after 2026-12-26T09:30:00Z
nonce 0123456789abcdef0123456789abcdef
";

fn block() -> PlanBlock {
    PlanBlock {
        target: "web-1.example".to_string(),
        host_key: HOST_KEY.to_string(),
        plan_id: "p20261219a".to_string(),
        finding: Finding {
            check: "management-port-public".to_string(),
            item: Some("22".to_string()),
        },
        step: StepType::FirewallRestrictPort,
        args: vec!["22".to_string(), "10.0.0.0/8".to_string()],
        guard: Some(120),
        recipe: RECIPE.to_string(),
        not_after: 1_798_277_400,
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
    }
}

/// The block's text with the line that starts with `prefix` replaced by `line`.
fn with_line(prefix: &str, line: &str) -> String {
    let mut found = false;
    let text: String = BLOCK
        .lines()
        .map(|l| {
            if l.starts_with(prefix) {
                found = true;
                format!("{line}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    assert!(found, "{prefix}");
    text
}

#[test]
fn the_block_has_its_exact_bytes() {
    assert_eq!(block().to_bytes().unwrap(), BLOCK.as_bytes());
    assert_eq!(PlanBlock::parse(BLOCK.as_bytes()), Ok(block()));
    assert_eq!(BLOCK.lines().count(), LINES);
}

/// The block of the `ssh-keygen` vectors has the form of version 1: nine lines, with no `finding`
/// and no `recipe`.
#[test]
fn a_block_of_the_old_form_is_refused() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sshsig/block.plan");
    let bytes = fs::read(path).unwrap();
    assert!(bytes.starts_with(b"seawall-plan 1\ntarget web-1.example\n"));
    assert_eq!(PlanBlock::parse(&bytes), Err(PlanError));
}

#[test]
fn the_round_trip_holds_both_ways() {
    let mut blocks = vec![block()];
    let mut no_args = block();
    no_args.finding.check = "ssh-password-login".to_string();
    no_args.finding.item = None;
    no_args.step = StepType::SshDisablePasswordLogin;
    no_args.args = Vec::new();
    no_args.guard = Some(30);
    no_args.not_after = 0;
    blocks.push(no_args);
    let mut lock = block();
    lock.finding.item = Some("guest".to_string());
    lock.step = StepType::AccountLock;
    lock.args = vec!["guest".to_string()];
    lock.guard = None;
    lock.not_after = MAX_TIME;
    lock.target = "a".repeat(63);
    lock.plan_id = format!("_{}", "x".repeat(63));
    blocks.push(lock);
    for b in blocks {
        let bytes = b.to_bytes().unwrap();
        let parsed = PlanBlock::parse(&bytes).unwrap();
        assert_eq!(parsed, b);
        assert_eq!(parsed.to_bytes().unwrap(), bytes);
    }
    let no_args = with_line("step", "step ssh_disable_password_login");
    let no_args = no_args.replace("args 22 10.0.0.0/8", "args -");
    let parsed = PlanBlock::parse(no_args.as_bytes()).unwrap();
    assert!(parsed.args.is_empty());
    assert_eq!(parsed.to_bytes().unwrap(), no_args.as_bytes());
    let no_guard = with_line("guard", "guard -");
    let parsed = PlanBlock::parse(no_guard.as_bytes()).unwrap();
    assert_eq!(parsed.guard, None);
    assert_eq!(parsed.to_bytes().unwrap(), no_guard.as_bytes());
}

#[test]
fn a_block_with_a_field_out_of_its_form_is_not_written() {
    let cases: [fn(&mut PlanBlock); 13] = [
        |b| b.target = "Web".to_string(),
        |b| b.host_key = "SHA256:abc".to_string(),
        |b| b.plan_id = "1p".to_string(),
        |b| b.args = vec!["22".to_string()],
        |b| b.args = vec!["22".to_string(), "10.0.0.0/8\nx".to_string()],
        |b| b.guard = Some(29),
        |b| b.guard = Some(0),
        |b| b.guard = Some(3601),
        |b| b.not_after = MAX_TIME + 1,
        |b| b.nonce = "0123".to_string(),
        |b| b.target = "web-1 x".to_string(),
        // The text of this one parses, as another finding.
        |b| {
            b.finding = Finding {
                check: "management-port-public 22".to_string(),
                item: None,
            }
        },
        |b| b.recipe = String::new(),
    ];
    for (i, change) in cases.into_iter().enumerate() {
        let mut b = block();
        change(&mut b);
        assert_eq!(b.to_bytes(), Err(PlanError), "case {i}");
    }
}

/// Nobody can sign a block for a step type that the helper does not perform.
#[test]
fn a_block_for_a_step_that_is_not_performed_is_refused() {
    let mut staged = block();
    staged.step = StepType::SshdSet;
    staged.args = vec!["permitrootlogin-no".to_string()];
    assert_eq!(staged.step.check_words(&["permitrootlogin-no"]), Ok(()));
    assert_eq!(staged.to_bytes(), Err(PlanError));
    let text = with_line("step", "step sshd_set").replace("22 10.0.0.0/8", "permitrootlogin-no");
    assert!(text.contains("\nargs permitrootlogin-no\n"));
    assert_eq!(PlanBlock::parse(text.as_bytes()), Err(PlanError));
}

#[test]
fn each_refused_form_is_plan_malformed() {
    let mut cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        (
            "no final line feed",
            BLOCK.trim_end_matches('\n').to_string(),
        ),
        ("a byte after the last line", format!("{BLOCK}x")),
        ("a line too many", format!("{BLOCK}extra 1\n")),
        ("an empty line too many", format!("{BLOCK}\n")),
        ("a line too few", BLOCK.replace("guard 120\n", "")),
        ("a carriage return", BLOCK.replace('\n', "\r\n")),
        ("a tab", with_line("guard", "guard\t120")),
        ("a byte above ASCII", with_line("target", "target w\u{e9}b")),
        ("a NUL byte", with_line("plan ", "plan p\0")),
        ("version 1", with_line("seawall-plan", "seawall-plan 1")),
        ("version 3", with_line("seawall-plan", "seawall-plan 3")),
        ("no version line", with_line("seawall-plan", "seawall 2")),
        (
            "fields out of order",
            BLOCK.replace(
                "step firewall_restrict_port\nargs 22 10.0.0.0/8",
                "args 22 10.0.0.0/8\nstep firewall_restrict_port",
            ),
        ),
        (
            "a doubled space",
            with_line("target", "target  web-1.example"),
        ),
        (
            "a missing space",
            with_line("target", "targetweb-1.example"),
        ),
        (
            "a trailing space",
            with_line("target", "target web-1.example "),
        ),
        ("an empty value", with_line("target", "target ")),
        ("no value", with_line("target", "target")),
        (
            "a field name in capitals",
            with_line("target", "Target web-1.example"),
        ),
        ("target", with_line("target", "target -web")),
        (
            "target too long",
            with_line("target", &format!("target {}", "a".repeat(64))),
        ),
        (
            "host-key not SHA256",
            with_line("host-key", &format!("host-key MD5:{}", &HOST_KEY[7..])),
        ),
        (
            "host-key short",
            with_line(
                "host-key",
                &HOST_KEY[..49].replace("SHA256:", "host-key SHA256:"),
            ),
        ),
        (
            "host-key last character",
            with_line(
                "host-key",
                "host-key SHA256:hostkeyhostkeyhostkeyhostkeyhostkeyhostkeyB",
            ),
        ),
        ("plan", with_line("plan ", "plan 1p")),
        (
            "finding with a bad check id",
            with_line("finding", "finding Management-port 22"),
        ),
        (
            "finding with two items",
            with_line("finding", "finding management-port-public 22 80"),
        ),
        (
            "finding with an item that is no account and no port",
            with_line("finding", "finding management-port-public 65536"),
        ),
        ("step", with_line("step", "step reboot")),
        (
            "args for a step that takes none",
            with_line("step", "step ssh_disable_password_login"),
        ),
        ("args with a missing word", with_line("args", "args 22")),
        (
            "args with a doubled space",
            with_line("args", "args 22  10.0.0.0/8"),
        ),
        (
            "args with a bad word",
            with_line("args", "args 0 10.0.0.0/8"),
        ),
        ("args - for a step with words", with_line("args", "args -")),
        ("guard below 30", with_line("guard", "guard 29")),
        ("guard above 3600", with_line("guard", "guard 3601")),
        ("guard 0", with_line("guard", "guard 0")),
        ("guard --", with_line("guard", "guard --")),
        (
            "guard with a leading zero",
            with_line("guard", "guard 0120"),
        ),
        (
            "recipe with 63 digits",
            with_line("recipe", &format!("recipe {}", &RECIPE[1..])),
        ),
        (
            "recipe in capitals",
            with_line("recipe", &format!("recipe {}", RECIPE.to_uppercase())),
        ),
        (
            "not-after",
            with_line("not-after", "not-after 2026-12-26 09:30:00"),
        ),
        (
            "not-after without Z",
            with_line("not-after", "not-after 2026-12-26T09:30:00+00:00"),
        ),
        ("nonce short", with_line("nonce", "nonce 0123456789abcdef")),
        (
            "nonce in capitals",
            with_line("nonce", "nonce 0123456789ABCDEF0123456789ABCDEF"),
        ),
        (
            "nonce not hexadecimal",
            with_line("nonce", "nonce 0123456789abcdef0123456789abcdeg"),
        ),
    ];
    let long = with_line(
        "args",
        &format!("args 22 {}", vec!["10.0.0.0/8"; 400].join(",")),
    );
    assert!(long.len() > MAX_BLOCK);
    cases.push(("over 4096 bytes", long));
    for (name, text) in cases {
        assert_eq!(PlanBlock::parse(text.as_bytes()), Err(PlanError), "{name}");
    }
    assert_eq!(PlanError.reason(), "plan_malformed");
    assert_eq!(PlanError.to_string(), "plan_malformed");
}

#[test]
fn utc_times_at_their_edges() {
    let good = [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T23:59:59Z", 86_399),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("2024-02-29T12:00:00Z", 1_709_208_000),
        ("2026-12-26T09:30:00Z", 1_798_277_400),
        ("2100-03-01T00:00:00Z", 4_107_542_400),
        ("9999-12-31T23:59:59Z", MAX_TIME),
    ];
    for (text, seconds) in good {
        assert_eq!(parse_utc(text), Ok(seconds), "{text}");
        assert_eq!(format_utc(seconds).as_deref(), Ok(text), "{text}");
    }
    assert_eq!(MAX_TIME, 253_402_300_799);
    for bad in [
        "1969-12-31T23:59:59Z",
        "2023-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
        "2026-01-01T00:00:00",
        "2026-01-01 00:00:00Z",
        "2026-1-01T00:00:00Z",
        "+026-01-01T00:00:00Z",
        "2026-01-01T00:00:00z",
        "",
    ] {
        assert_eq!(parse_utc(bad), Err(PlanError), "{bad}");
    }
    assert_eq!(format_utc(MAX_TIME + 1), Err(PlanError));
    assert_eq!(format_utc(u64::MAX), Err(PlanError));
}

#[test]
fn every_day_round_trips() {
    // Each day from 1970 to 2200 and around the last year, at its first and last second.
    let days = (0..84_000u64).chain(2_932_000..=2_932_896);
    let mut last = None;
    for day in days {
        for seconds in [day * 86_400, day * 86_400 + 86_399] {
            let text = format_utc(seconds).unwrap();
            assert_eq!(parse_utc(&text), Ok(seconds), "{text}");
            if let Some(previous) = &last {
                assert!(text > *previous, "{text}");
            }
            last = Some(text);
        }
    }
}
