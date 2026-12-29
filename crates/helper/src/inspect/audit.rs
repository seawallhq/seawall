//! The reads of `audit_status`, `audit_ruleset` and `audit_ruleset_persisted`: `auditctl` and the
//! rule files of `augenrules`. No read loads or changes a rule.

use std::path::Path;

use protocol::parse::audit_rules;
use protocol::sums::Arch;
use protocol::tables::Program;

use super::{Budget, Cannot, Host, MAX_LISTED_FILES, no_known_name, run_ok};

/// The folder whose files `augenrules` puts together to the rules of a boot.
const RULES_D: &str = "/etc/audit/rules.d";

/// The most bytes of all rule files together.
const MAX_RULES_BYTES: usize = 1024 * 1024;

/// The architecture of this helper, and so of the server.
const ARCH: Arch = if cfg!(target_arch = "aarch64") {
    Arch::Aarch64
} else {
    Arch::X86_64
};

pub(super) fn audit_status(host: &dyn Host) -> Result<String, Cannot> {
    let path = Program::Auditctl.path().get(host.family());
    let there = host
        .exists_or_link(Path::new(path.ok_or_else(|| no_known_name("auditctl"))?))
        .map_err(|_| Cannot::new("/sbin/auditctl cannot be read"))?;
    if !there {
        return Ok("not-installed".to_string());
    }
    let out = run_ok(host, Program::Auditctl, &["-s"], "auditctl -s failed")?;
    Ok(audit_rules::audit_status(&out)?)
}

pub(super) fn audit_ruleset(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    let out = run_ok(host, Program::Auditctl, &["-l"], "auditctl -l failed")?;
    let rules = audit_rules::loaded(&out, ARCH)?;
    Ok(audit_rules::ruleset(name, ARCH, &rules)?)
}

/// `augenrules` lists the folder with `ls` in a shell, which skips some names and changes others, so only
/// a plain name is taken. It joins the files with nothing between them. After a file with no line feed at
/// its end, the first line of the next file is lost, so more than one file with such a one is refused. A
/// folder that is missing holds no rule.
pub(super) fn audit_ruleset_persisted(host: &dyn Host, name: &str) -> Result<String, Cannot> {
    let mut names = match host.list_config(Path::new(RULES_D)) {
        Ok(names) => names,
        Err(e) if e.is_missing() => Vec::new(),
        Err(_) => return Err(Cannot(format!("{RULES_D} cannot be read"))),
    };
    // `ls` prints a name with a line feed as two names.
    let broken = names.iter().any(|name| name.contains('\n'));
    names.retain(|name| name.ends_with(".rules"));
    if names.len() > MAX_LISTED_FILES {
        return Err(Cannot(format!("{RULES_D} has too many files")));
    }
    let plain = |name: &String| {
        name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };
    if broken || !names.iter().all(plain) {
        return Err(Cannot::new(
            "a file of audit rules has a name that is not known",
        ));
    }
    let mut budget = Budget {
        left: MAX_RULES_BYTES,
        over: "the files of audit rules are too large",
    };
    let joined = names.len() > 1;
    let mut rules = String::new();
    for name in names {
        let text = budget
            .read(host, &Path::new(RULES_D).join(name))?
            .map_err(|_| Cannot::new("a file of audit rules cannot be read"))?;
        if joined && !text.is_empty() && !text.ends_with('\n') {
            return Err(Cannot::new(
                "a file of audit rules does not end in a line feed",
            ));
        }
        rules.push_str(&text);
    }
    let rules = audit_rules::rules(&rules, ARCH)?;
    Ok(audit_rules::ruleset(name, ARCH, &rules)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    const FACTS: [Fact; 2] = [Fact::AuditRuleset, Fact::AuditRulesetPersisted];

    fn rules_file(name: &str) -> String {
        format!("{RULES_D}/{name}")
    }

    /// A server whose loaded and persisted rules are the text.
    fn with_rules(text: &str) -> Fake {
        Fake::new()
            .program("auditctl -l", 0, text)
            .folder(RULES_D, &["a.rules"])
            .file(&rules_file("a.rules"), text)
    }

    #[test]
    fn the_rules_that_are_loaded_and_the_rules_of_a_boot() {
        // The watches, which are the same for both architectures.
        let listing = fixture("audit_rules", "debian-13.auditctl-l");
        let watches: Vec<&str> = listing.lines().filter(|l| l.starts_with("-w ")).collect();
        let listing = watches.join("\n") + "\n";
        for fact in FACTS {
            for (name, want) in [
                ("identity", "complete"),
                ("logins", "missing 1"),
                ("cron", "missing 2"),
            ] {
                assert_eq!(
                    with_rules(&listing).read(fact, Some(name)).as_deref(),
                    Ok(want),
                    "{fact:?} {name}"
                );
            }
        }
        // Each fact reads its own source.
        let loaded = Fake::new().program("auditctl -l", 0, &listing);
        assert_eq!(
            loaded
                .read(Fact::AuditRulesetPersisted, Some("sudoers"))
                .as_deref(),
            Ok("missing 2")
        );
        let persisted = with_rules(&listing).program("auditctl -l", 0, "No rules\n");
        assert_eq!(
            persisted
                .read(Fact::AuditRuleset, Some("sudoers"))
                .as_deref(),
            Ok("missing 2")
        );
    }

    #[test]
    fn audit_status_reads_the_flags() {
        let path = Program::Auditctl.path().debian;
        let status = fixture("audit_rules", "debian-13.auditctl-s");
        let fake = Fake::new()
            .file(path, "")
            .program("auditctl -s", 0, &status);
        assert_eq!(
            fake.read(Fact::AuditStatus, None).as_deref(),
            Ok("1 1 8192")
        );
        let absent = Fake::new();
        assert_eq!(
            absent.read(Fact::AuditStatus, None).as_deref(),
            Ok("not-installed")
        );
        assert!(absent.ran.borrow().is_empty());
        let closed = Fake::new().denied(path);
        assert_eq!(
            closed.read(Fact::AuditStatus, None).unwrap_err(),
            "/sbin/auditctl cannot be read"
        );
        for (fake, reason) in [
            (Fake::new(), "auditctl -s failed"),
            (
                Fake::new().program("auditctl -s", 1, &status),
                "auditctl -s failed",
            ),
            (Fake::new().signal("auditctl -s"), "auditctl -s failed"),
            (
                Fake::new().program("auditctl -s", 0, "enabled 1\n"),
                "auditctl -s printed an unexpected form",
            ),
        ] {
            let fake = fake.file(path, "");
            assert_eq!(fake.read(Fact::AuditStatus, None).unwrap_err(), reason);
        }
    }

    #[test]
    fn a_listing_that_fails_gives_no_value() {
        for (fake, reason) in [
            (Fake::new(), "auditctl -l failed"),
            (
                Fake::new().program("auditctl -l", 4, "No rules\n"),
                "auditctl -l failed",
            ),
            (Fake::new().signal("auditctl -l"), "auditctl -l failed"),
            (
                Fake::new().program("auditctl -l", 0, ""),
                "auditctl -l printed nothing",
            ),
            (
                Fake::new().program("auditctl -l", 0, "-w /etc/sudoers -p\n"),
                "an audit rule has a form that is not known",
            ),
        ] {
            assert_eq!(
                fake.read(Fact::AuditRuleset, Some("sudoers")).unwrap_err(),
                reason
            );
        }
    }

    #[test]
    fn the_files_that_augenrules_takes() {
        let read = |fake: &Fake| fake.read(Fact::AuditRulesetPersisted, Some("sudoers"));
        let [first, second] = ["-w /etc/sudoers -p wa\n", "-w /etc/sudoers.d -p wa\n"];
        let unfinished = first.trim_end();
        let folder = |files: &[(&str, &str)]| {
            let mut names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
            names.extend(["README", "x.rules.bak"]);
            files
                .iter()
                .fold(Fake::new().folder(RULES_D, &names), |fake, (name, text)| {
                    fake.file(&rules_file(name), text)
                })
        };
        for (files, want) in [
            (
                &[("b.rules", first), ("c.rules", ""), ("a.rules", second)][..],
                "complete",
            ),
            // One file is loaded, so nothing joins its last line.
            (&[("a.rules", unfinished)], "missing 1"),
        ] {
            assert_eq!(read(&folder(files)).as_deref(), Ok(want), "{files:?}");
        }
        // The first line of the next file becomes a part of the rule or of the comment.
        for text in [unfinished, "# end"] {
            let next = format!("{first}{second}");
            assert_eq!(
                read(&folder(&[("a.rules", text), ("b.rules", &next)])),
                Err("a file of audit rules does not end in a line feed".to_string()),
                "{text}"
            );
        }
        // The shell of `augenrules` skips the first name, and takes the others for other files.
        for name in [
            ".b.rules",
            "b c.rules",
            "[a].rules",
            "a*.rules",
            "a?.rules",
            "a.rules\nx",
        ] {
            assert_eq!(
                read(&folder(&[("a.rules", first), (name, second)])),
                Err("a file of audit rules has a name that is not known".to_string()),
                "{name}"
            );
        }
        // The rules of all files are loaded one after the other.
        assert_eq!(
            read(&folder(&[("a.rules", first), ("b.rules", first)])),
            Err("an audit rule is there twice".to_string())
        );
        assert_eq!(read(&Fake::new()).as_deref(), Ok("missing 2"));

        let unreadable = "a file of audit rules cannot be read";
        let listed = || Fake::new().folder(RULES_D, &["a.rules"]);
        let path = rules_file("a.rules");
        for (fake, reason) in [
            (
                Fake::new().denied(RULES_D),
                "/etc/audit/rules.d cannot be read",
            ),
            (listed().denied(&path), unreadable),
            // The file is gone since the listing.
            (listed(), unreadable),
            (listed().folder(&path, &[]), unreadable),
            (listed().pipe(&path), unreadable),
            (
                listed().file(&path, &"#".repeat(MAX_RULES_BYTES + 1)),
                "the files of audit rules are too large",
            ),
            (
                listed().file(&path, "-W /etc/sudoers -p wa\n"),
                "an audit rule has a form that is not known",
            ),
        ] {
            assert_eq!(read(&fake).unwrap_err(), reason);
        }
        let names: Vec<String> = (0..=MAX_LISTED_FILES)
            .map(|i| format!("{i}.rules"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(
            read(&Fake::new().folder(RULES_D, &names)).unwrap_err(),
            "/etc/audit/rules.d has too many files"
        );
    }
}
