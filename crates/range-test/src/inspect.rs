//! The check cases: `full-check`, `clean-target`, `host-key`, `helper-checksum` and `helper-fails`.
//! They run the checks of the gateway, read-only, against the planted and clean machines, and
//! check the JSON of `seawall --json check`. The assertions are portable functions over the JSON,
//! with unit tests. The cases are Linux only, as the range is.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::tools::{Distribution, Machine};

/// The checks of the library. A full check must give a line for each of them, no more.
pub const CHECKS: [&str; 4] = [
    "default-account-unlocked",
    "management-port-public",
    "package-below-fixed",
    "ssh-password-login",
];

/// Whether the text is a fingerprint: 64 lower-case hexadecimal digits.
fn fingerprint(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// A response that names the first 300 bytes of the JSON.
fn short(out: &Value) -> String {
    let text = out.to_string();
    text.chars().take(300).collect()
}

/// The response has a fingerprint.
pub fn has_fingerprint(out: &Value) -> Result<(), String> {
    if fingerprint(out.get("fingerprint")) {
        Ok(())
    } else {
        Err(format!("the response has no fingerprint: {}", short(out)))
    }
}

/// The response is `ok` and has a fingerprint.
pub fn response_ok(out: &Value) -> Result<(), String> {
    if out.get("ok") != Some(&Value::Bool(true)) {
        return Err(format!("ok is not true: {}", short(out)));
    }
    has_fingerprint(out)
}

/// The `lines` array of the response.
pub fn lines(out: &Value) -> Result<&Vec<Value>, String> {
    out.get("lines")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("the response has no lines array: {}", short(out)))
}

fn text<'a>(line: &'a Value, key: &str) -> Option<&'a str> {
    line.get(key).and_then(Value::as_str)
}

/// The check ids of the lines of the target.
pub fn check_ids(out: &Value, target: &str) -> Result<BTreeSet<String>, String> {
    Ok(lines(out)?
        .iter()
        .filter(|l| text(l, "target") == Some(target))
        .filter_map(|l| text(l, "check"))
        .map(str::to_string)
        .collect())
}

/// What a line must hold: its state and its reason, or none.
pub type Want = (&'static str, Option<&'static str>);

/// One line for each check of `checks` on each target of `targets`, and no other line, each with
/// a fingerprint and the state and reason that `want(target, check)` gives. Returns the lines by
/// (target, check).
pub fn check_lines(
    out: &Value,
    targets: &[&str],
    checks: &BTreeSet<String>,
    want: &dyn Fn(&str, &str) -> Want,
) -> Result<BTreeMap<(String, String), Value>, String> {
    let lines = lines(out)?;
    if lines.len() != checks.len() * targets.len() {
        return Err(format!(
            "{} lines, not {}",
            lines.len(),
            checks.len() * targets.len()
        ));
    }
    let mut seen = BTreeMap::new();
    for line in lines {
        let (Some(target), Some(check)) = (text(line, "target"), text(line, "check")) else {
            return Err(format!("an unexpected line: {line}"));
        };
        if !targets.contains(&target) || !checks.contains(check) {
            return Err(format!("an unexpected line: {line}"));
        }
        let key = (target.to_string(), check.to_string());
        if seen.contains_key(&key) {
            return Err(format!("a second line for {target} {check}"));
        }
        if !fingerprint(line.get("fingerprint")) {
            return Err(format!("no fingerprint: {line}"));
        }
        let (state, reason) = want(target, check);
        let got_state = line.get("state").and_then(Value::as_str);
        if got_state != Some(state) {
            return Err(format!("{target} {check} is {got_state:?}, not {state}"));
        }
        let got_reason = line.get("reason").and_then(Value::as_str);
        if got_reason != reason
            || (reason.is_none() && !line.get("reason").is_none_or(Value::is_null))
        {
            return Err(format!(
                "{target} {check} has reason {:?}, not {reason:?}",
                line.get("reason")
            ));
        }
        seen.insert(key, line.clone());
    }
    Ok(seen)
}

/// The check ids of the library from the lines of a clean target, which must be [`CHECKS`].
pub fn library_checks(out: &Value, clean: &str) -> Result<BTreeSet<String>, String> {
    let ids = check_ids(out, clean)?;
    let want: BTreeSet<String> = CHECKS.iter().map(|c| c.to_string()).collect();
    if ids != want {
        return Err(format!("the checks of {clean} are {ids:?}, not {want:?}"));
    }
    Ok(ids)
}

/// `full-check`: every check is `finding` on each planted machine and `clean` on each clean one.
pub fn full_check(out: &Value, planted: &[&str], clean: &[&str]) -> Result<(), String> {
    response_ok(out)?;
    let first = clean.first().ok_or("no clean machine")?;
    let checks = library_checks(out, first)?;
    let targets: Vec<&str> = planted.iter().chain(clean).copied().collect();
    check_lines(out, &targets, &checks, &|t, _| {
        if planted.contains(&t) {
            ("finding", None)
        } else {
            ("clean", None)
        }
    })?;
    Ok(())
}

/// `clean-target`: every check is `clean` on the clean machine.
pub fn clean_target(out: &Value, clean: &str) -> Result<(), String> {
    response_ok(out)?;
    let checks = library_checks(out, clean)?;
    check_lines(out, &[clean], &checks, &|_, _| ("clean", None))?;
    Ok(())
}

/// One `refused` line for the target, with no check and the reason.
pub fn refused(out: &Value, target: &str, reason: &str) -> Result<(), String> {
    response_ok(out)?;
    let lines = lines(out)?;
    let [line] = lines.as_slice() else {
        return Err(format!("not one line: {}", short(out)));
    };
    if text(line, "target") != Some(target) {
        return Err(format!(
            "the line is for {:?}, not {target}",
            line.get("target")
        ));
    }
    if !line.get("check").is_some_and(Value::is_null) {
        return Err(format!("the check is {:?}, not null", line.get("check")));
    }
    if text(line, "state") != Some("refused") {
        return Err(format!("the state is {:?}, not refused", line.get("state")));
    }
    if text(line, "reason") != Some(reason) {
        return Err(format!(
            "the reason is {:?}, not {reason}",
            line.get("reason")
        ));
    }
    Ok(())
}

/// The package that `helper-fails` names in the changed copy of `packages.toml`.
pub const BROKEN_PACKAGE: &str = "seawall-range-broken";

/// `helper-fails`: on the machine, `package-below-fixed` is `check_failed` with `read_failed`, its one
/// result for [`BROKEN_PACKAGE`] has `read_reason` `cannot_read`, and every other check is
/// `finding`.
pub fn helper_fails(out: &Value, machine: &str) -> Result<(), String> {
    response_ok(out)?;
    let checks: BTreeSet<String> = CHECKS.iter().map(|c| c.to_string()).collect();
    let lines = check_lines(out, &[machine], &checks, &|_, c| {
        if c == "package-below-fixed" {
            ("check_failed", Some("read_failed"))
        } else {
            ("finding", None)
        }
    })?;
    let line = &lines[&(machine.to_string(), "package-below-fixed".to_string())];
    let results = line
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let broken: Vec<&Value> = results
        .iter()
        .filter(|r| text(r, "argument") == Some(BROKEN_PACKAGE))
        .collect();
    let [one] = broken.as_slice() else {
        return Err(format!(
            "no single result for {BROKEN_PACKAGE}: {}",
            Value::from(results.clone())
        ));
    };
    if text(one, "read_reason") != Some("cannot_read") {
        return Err(format!(
            "read_reason is {:?}, not cannot_read",
            one.get("read_reason")
        ));
    }
    Ok(())
}

/// The machine where `range/provision.sh` leaves `seawall-range-broken` half-installed.
pub const BROKEN_MACHINE: &str = "debian-planted";

/// Whether `helper-fails` runs. It is skipped only when Debian 13 is not one of the chosen
/// distributions. With Debian 13 chosen, a machines file without its [`BROKEN_MACHINE`] is an error.
pub fn runs_helper_fails(machines: &[Machine], chosen: &[Distribution]) -> Result<bool, String> {
    let debian = Distribution::Debian13;
    if !chosen.contains(&debian) {
        return Ok(false);
    }
    if machines
        .iter()
        .any(|m| m.name == BROKEN_MACHINE && m.distribution == debian)
    {
        Ok(true)
    } else {
        Err(format!(
            "the machines file has no machine {BROKEN_MACHINE} of {}",
            debian.flag()
        ))
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! The check cases on the range.

    use super::BROKEN_MACHINE;
    use crate::tools::{Ctx, GatewaySpec, Outcome, Record, Role, swap_host_key};

    /// `full-check`: `seawall check` of the planted and clean machines of the chosen
    /// distributions exits 1, with `finding` on each planted and `clean` on each clean machine.
    pub fn full_check(ctx: &mut Ctx) -> Result<Outcome, String> {
        let planted: Vec<String> = ctx
            .of(&[Role::Planted])
            .iter()
            .map(|m| m.name.clone())
            .collect();
        let clean: Vec<String> = ctx
            .of(&[Role::Clean])
            .iter()
            .map(|m| m.name.clone())
            .collect();
        let host = ctx.target_host.clone();
        let picks: Vec<(&str, &str)> = planted
            .iter()
            .chain(&clean)
            .map(|n| (n.as_str(), host.as_str()))
            .collect();
        let scope = ctx.write_scope("full-check", &picks)?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check"])?;
        out.expect_exit(&[1])?;
        let planted: Vec<&str> = planted.iter().map(String::as_str).collect();
        let clean: Vec<&str> = clean.iter().map(String::as_str).collect();
        super::full_check(&out.json, &planted, &clean)?;
        Ok(Outcome::Done)
    }

    /// `clean-target`: `seawall check --target` of the clean machine of the first chosen
    /// distribution exits 0 with every check `clean`.
    pub fn clean_target(ctx: &mut Ctx) -> Result<Outcome, String> {
        let clean = ctx.first(Role::Clean)?.name.clone();
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("clean-target", &[(&clean, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", &clean])?;
        out.expect_exit(&[0])?;
        super::clean_target(&out.json, &clean)?;
        Ok(Outcome::Done)
    }

    /// `host-key`: a scope file that pins the clean machine's host key for the planted machine
    /// of the first chosen distribution: `refused` with `host_key_mismatch`.
    pub fn host_key(ctx: &mut Ctx) -> Result<Outcome, String> {
        let planted = ctx.first(Role::Planted)?.name.clone();
        let clean = ctx.first(Role::Clean)?.name.clone();
        let host = ctx.target_host.clone();
        let text =
            crate::tools::scratch_scope(&ctx.scope_text, &[(&planted, &host), (&clean, &host)])?;
        let text = swap_host_key(&text, &planted, &clean)?;
        let scope = ctx.write_scope_text("host-key", &text)?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-main",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", &planted])?;
        out.expect_exit(&[1])?;
        super::refused(&out.json, &planted, "host_key_mismatch")?;
        Ok(Outcome::Done)
    }

    /// `helper-checksum`: the gateway whose `helper/SHA256SUMS` has 64 zeros as its x86_64 line
    /// refuses the clean machine of the first chosen distribution with `helper_checksum_mismatch`.
    pub fn helper_checksum(ctx: &mut Ctx) -> Result<Outcome, String> {
        let clean = ctx.first(Role::Clean)?.name.clone();
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("helper-checksum", &[(&clean, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-helper",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", &clean])?;
        out.expect_exit(&[1])?;
        super::refused(&out.json, &clean, "helper_checksum_mismatch")?;
        Ok(Outcome::Done)
    }

    /// `helper-fails`: the gateway whose package check names `seawall-range-broken` gets
    /// `check_failed` on [`BROKEN_MACHINE`].
    pub fn helper_fails(ctx: &mut Ctx) -> Result<Outcome, String> {
        if !super::runs_helper_fails(&ctx.machines, &ctx.chosen)? {
            return Ok(ctx.skip(BROKEN_MACHINE));
        }
        let host = ctx.target_host.clone();
        let scope = ctx.write_scope("helper-fails", &[(BROKEN_MACHINE, &host)])?;
        ctx.gateway(GatewaySpec {
            gateway: "gateway-broken",
            scope,
            record: Record::Inspect,
        })?;
        let out = ctx.seawall(&["check", "--target", BROKEN_MACHINE])?;
        out.expect_exit(&[1])?;
        super::helper_fails(&out.json, BROKEN_MACHINE)?;
        Ok(Outcome::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Role;
    use serde_json::json;

    const FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn line(target: &str, check: &str, state: &str, reason: Option<&str>) -> Value {
        json!({"target": target, "check": check, "state": state, "reason": reason, "results": [], "fingerprint": FP})
    }

    fn response(lines: Vec<Value>) -> Value {
        json!({"ok": true, "corr": "r1", "state": "complete", "exit": 1, "lines": lines, "fingerprint": FP})
    }

    fn full(planted: &[&str], clean: &[&str]) -> Vec<Value> {
        let mut out = Vec::new();
        for t in planted {
            for c in CHECKS {
                out.push(line(t, c, "finding", None));
            }
        }
        for t in clean {
            for c in CHECKS {
                out.push(line(t, c, "clean", None));
            }
        }
        out
    }

    #[test]
    fn a_full_check() {
        let p = ["debian-planted", "ubuntu-planted"];
        let c = ["debian-clean", "ubuntu-clean"];
        assert!(full_check(&response(full(&p, &c)), &p, &c).is_ok());
        let mut lines = full(&p, &c);
        lines.pop();
        assert!(
            full_check(&response(lines), &p, &c)
                .unwrap_err()
                .contains("15 lines, not 16")
        );
        let mut lines = full(&p, &c);
        lines[0]["state"] = json!("clean");
        assert!(full_check(&response(lines), &p, &c).is_err());
        let mut lines = full(&p, &c);
        lines[0]["reason"] = json!("x");
        assert!(full_check(&response(lines), &p, &c).is_err());
        let mut lines = full(&p, &c);
        lines[1] = lines[0].clone();
        assert!(
            full_check(&response(lines), &p, &c)
                .unwrap_err()
                .contains("a second line")
        );
        let mut lines = full(&p, &c);
        lines[0]["fingerprint"] = json!("x");
        assert!(full_check(&response(lines), &p, &c).is_err());
        let mut lines = full(&p, &c);
        lines[15]["check"] = json!("other-check");
        assert!(full_check(&response(lines), &p, &c).is_err());
        let mut out = response(full(&p, &c));
        out["ok"] = json!(false);
        assert!(full_check(&out, &p, &c).is_err());
        let mut out = response(full(&p, &c));
        out.as_object_mut().unwrap().remove("fingerprint");
        assert!(full_check(&out, &p, &c).is_err());
    }

    #[test]
    fn helper_fails_is_skipped_only_without_debian() {
        let machine = |name: &str, distribution| Machine {
            name: name.to_string(),
            role: Role::Planted,
            distribution,
            address: None,
        };
        let (debian, ubuntu) = (Distribution::Debian13, Distribution::Ubuntu2404);
        let both = [
            machine(BROKEN_MACHINE, debian),
            machine("ubuntu-planted", ubuntu),
        ];
        assert_eq!(runs_helper_fails(&both, &Distribution::ALL), Ok(true));
        assert_eq!(runs_helper_fails(&both, &[debian]), Ok(true));
        assert_eq!(runs_helper_fails(&both, &[ubuntu]), Ok(false));
        assert_eq!(runs_helper_fails(&[], &[ubuntu]), Ok(false));
        // Debian is chosen, and its machine is missing or has another distribution.
        for machines in [
            vec![machine("ubuntu-planted", ubuntu)],
            vec![machine(BROKEN_MACHINE, ubuntu)],
        ] {
            let err = runs_helper_fails(&machines, &Distribution::ALL).unwrap_err();
            assert!(
                err.contains("machines file") && err.contains(BROKEN_MACHINE),
                "{err}"
            );
        }
    }

    #[test]
    fn the_check_set_comes_from_the_clean_target() {
        let mut lines = full(&["p"], &["c"]);
        for l in &mut lines {
            if l["check"] == "package-below-fixed" {
                l["check"] = json!("new-check");
            }
        }
        let err = full_check(&response(lines), &["p"], &["c"]).unwrap_err();
        assert!(err.contains("the checks of c are"), "{err}");
        let three: Vec<Value> = full(&["p"], &["c"])
            .into_iter()
            .filter(|l| l["check"] != "ssh-password-login")
            .collect();
        assert!(full_check(&response(three), &["p"], &["c"]).is_err());
    }

    #[test]
    fn a_clean_target() {
        assert!(clean_target(&response(full(&[], &["debian-clean"])), "debian-clean").is_ok());
        assert!(clean_target(&response(full(&["debian-clean"], &[])), "debian-clean").is_err());
        assert!(clean_target(&response(full(&[], &["ubuntu-clean"])), "debian-clean").is_err());
    }

    #[test]
    fn a_refused_target() {
        let refusal = |target: &str, check: Value, state: &str, reason: &str| {
            response(vec![
                json!({"target": target, "check": check, "state": state, "reason": reason, "results": [], "fingerprint": FP}),
            ])
        };
        let ok = refusal(
            "debian-planted",
            Value::Null,
            "refused",
            "host_key_mismatch",
        );
        assert!(refused(&ok, "debian-planted", "host_key_mismatch").is_ok());
        assert!(refused(&ok, "debian-clean", "host_key_mismatch").is_err());
        assert!(refused(&ok, "debian-planted", "helper_checksum_mismatch").is_err());
        let with_check = refusal(
            "debian-planted",
            json!("ssh-password-login"),
            "refused",
            "host_key_mismatch",
        );
        assert!(refused(&with_check, "debian-planted", "host_key_mismatch").is_err());
        let other_state = refusal(
            "debian-planted",
            Value::Null,
            "check_failed",
            "host_key_mismatch",
        );
        assert!(refused(&other_state, "debian-planted", "host_key_mismatch").is_err());
        let two = response(vec![ok["lines"][0].clone(), ok["lines"][0].clone()]);
        assert!(refused(&two, "debian-planted", "host_key_mismatch").is_err());
    }

    fn broken(results: Value) -> Value {
        let mut lines = Vec::new();
        for c in CHECKS {
            if c == "package-below-fixed" {
                lines.push(json!({"target": "debian-planted", "check": c, "state": "check_failed", "reason": "read_failed", "results": results, "fingerprint": FP}));
            } else {
                lines.push(line("debian-planted", c, "finding", None));
            }
        }
        response(lines)
    }

    #[test]
    fn a_failing_helper_command() {
        let good = json!([{"argument": "libde265-0"}, {"argument": BROKEN_PACKAGE, "read_reason": "cannot_read"}]);
        assert!(helper_fails(&broken(good), "debian-planted").is_ok());
        let other_reason = json!([{"argument": BROKEN_PACKAGE, "read_reason": "timeout"}]);
        assert!(helper_fails(&broken(other_reason), "debian-planted").is_err());
        let none = json!([{"argument": "libde265-0"}]);
        assert!(helper_fails(&broken(none), "debian-planted").is_err());
        let two = json!([{"argument": BROKEN_PACKAGE, "read_reason": "cannot_read"}, {"argument": BROKEN_PACKAGE, "read_reason": "cannot_read"}]);
        assert!(helper_fails(&broken(two), "debian-planted").is_err());
        let all_finding = response(full(&["debian-planted"], &[]));
        assert!(helper_fails(&all_finding, "debian-planted").is_err());
    }
}
