//! The read of `listening`: the sockets of one port and the ruleset.

use protocol::parse::{nft, ss};
use protocol::tables::Program;

use super::{Cannot, Host, ruleset, run_ok};

pub(super) fn listening(host: &dyn Host, port: &str) -> Result<String, Cannot> {
    // parse_args checked the port, so this does not fail.
    let port: u16 = port
        .parse()
        .map_err(|_| Cannot::new("the port is not valid"))?;
    let out = run_ok(host, Program::Ss, &["-Hltn"], "ss failed")?;
    let (v4, v6) = match ss::listening(&out, port)? {
        ss::Listening::NotListening => return Ok("not-listening".to_string()),
        ss::Listening::LocalOnly => return Ok("local-only".to_string()),
        ss::Listening::NonLocal { v4, v6 } => (v4, v6),
    };
    let firewall = nft::firewall(&ruleset(host)?, port, v4, v6)?;
    Ok(format!("non-local firewall={}", firewall.name()))
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    #[test]
    fn listening_reads_the_fixtures() {
        for machine in MACHINES {
            let fake = Fake::new()
                .program("ss -Hltn", 0, &fixture("ss", &format!("{machine}.ss")))
                .program(
                    "nft list ruleset",
                    0,
                    &fixture("nft", &format!("{machine}.nft")),
                );
            let read = |port| fake.read(Fact::Listening, Some(port)).unwrap();
            assert_eq!(read("22"), "non-local firewall=allowed", "{machine}");
            assert_eq!(read("53"), "local-only", "{machine}");
            let www = if machine.ends_with("planted") {
                "non-local firewall=allowed"
            } else {
                "not-listening"
            };
            assert_eq!(read("8080"), www, "{machine}");
        }
    }

    #[test]
    fn listening_reasons() {
        let ss = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n";
        let read = |fake: Fake| fake.read(Fact::Listening, Some("22"));
        for fake in [
            Fake::new(),
            Fake::new().program("ss -Hltn", 1, ss),
            Fake::new().signal("ss -Hltn"),
        ] {
            assert_eq!(read(fake).unwrap_err(), "ss failed");
        }
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, "LISTEN 0 128 nowhere 0.0.0.0:*\n"))
                .unwrap_err(),
            "ss printed a local address of an unexpected form"
        );
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, ss)).unwrap_err(),
            "nft list ruleset failed: entity not found"
        );
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hltn", 0, ss)
                    .program("nft list ruleset", 1, "")
            )
            .unwrap_err(),
            "nft list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)"
        );
        assert_eq!(
            read(Fake::new().program("ss -Hltn", 0, ss).program(
                "nft list ruleset",
                0,
                "table inet f {\n"
            ))
            .unwrap_err(),
            "nft printed a ruleset of an unexpected form"
        );
        // No ruleset: nothing filters the port.
        assert_eq!(
            read(
                Fake::new()
                    .program("ss -Hltn", 0, ss)
                    .program("nft list ruleset", 0, "")
            )
            .unwrap(),
            "non-local firewall=allowed"
        );
    }
}
