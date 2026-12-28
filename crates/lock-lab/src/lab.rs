//! What the lab does with a machine: the states in which each service must be clean, the cases that
//! the inventory must name, and the free run beside the run with a lock.

use std::fmt::{self, Write as _};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::inventory::list::List;
use crate::inventory::{CLEAN, LIMIT, NOT_CLEAN, NOT_COMPLETE, commands_outside};
use crate::machine::{Machine, PROGRAM, hex};
use crate::services::{Release, Service};
use crate::transcript::{self, Comparison, Ran, Run, commands, compare, programs_inside};

const SHORT: Duration = Duration::from_secs(60);

/// How many looks each service gets while many short requests run.
const LOOKS: usize = 20;

/// The path of the test copy of the list in the container.
const LIST: &str = "/etc/seawall-lock-lab.list";

/// How long one command of a transcript may take. A failed reload of haproxy can hang.
const STEP: u32 = 40;

struct Look {
    code: Option<i32>,
    report: String,
}

impl Look {
    /// The result and what is not on the list, without the whole inventory.
    fn result(&self) -> &str {
        let at = self.report.rfind("\nRESULT ").map_or(0, |at| at + 1);
        self.report[at..].trim_end()
    }
}

impl fmt::Display for Look {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.result())
    }
}

fn look(machine: &Machine, service: Service, list: Option<&str>) -> Result<Look, String> {
    let mut words = vec![PROGRAM, "inventory", service.key(), machine.release.name];
    if let Some(list) = list {
        words.extend(["--list", list]);
    }
    let ended = machine
        .exec(&words, LIMIT + Duration::from_secs(10))
        .map_err(|e| format!("the inventory of {}: {e}", service.key()))?;
    Ok(Look {
        code: ended.code,
        report: ended.text() + &ended.errors(),
    })
}

/// Counts the results of a command of the lab, and prints each one.
#[derive(Default)]
struct Results {
    good: usize,
    bad: usize,
}

impl Results {
    fn add(&mut self, name: &str, problem: Option<String>) {
        if let Some(problem) = problem {
            self.bad += 1;
            println!("FAIL {name}\n{problem}");
        } else {
            self.good += 1;
            println!("ok   {name}");
        }
    }

    fn clean(&mut self, name: &str, look: &Look) {
        self.add(name, (look.code != Some(CLEAN)).then(|| look.to_string()));
    }

    fn end(self) -> Result<(), String> {
        println!("{} ok, {} failed", self.good, self.bad);
        match self.bad {
            0 => Ok(()),
            n => Err(format!("{n} failed")),
        }
    }
}

fn locked_services(release: &Release, only: Option<Service>) -> Vec<Service> {
    match only {
        Some(service) => vec![service],
        None => {
            let mut all = Service::ALL.to_vec();
            all.retain(|s| s.has_lock_on(release));
            all
        }
    }
}

fn lock_all(machine: &Machine, services: &[Service]) -> Result<(), String> {
    for service in Service::ALL {
        if services.contains(&service) {
            machine.lock(service, Some(service.lock_text()))?;
        }
    }
    for service in Service::ALL {
        machine.restart(service)?;
    }
    Ok(())
}

/// Accounts for the clients of the databases, and a name server that does not answer.
const PREPARE: &str = "
runuser -u postgres -- psql -qc \"create role lab login superuser password 'lab'\"
mariadb -e 'create database lab'
echo nameserver 127.0.0.1 >/etc/resolv.conf
";

/// Requests that stay open for some minutes.
const WORK: &str = "
curl -s -o /dev/null --limit-rate 50k http://127.0.0.1/large.bin &
curl -s -o /dev/null --limit-rate 20k -H Expect: --data-binary @/var/www/html/upload.bin http://127.0.0.1/answer.php &
curl -s -o /dev/null http://127.0.0.1/session.php &
curl -s -o /dev/null http://127.0.0.1/lookup.php &
curl -s -o /dev/null --limit-rate 50k http://127.0.0.1:8080/large.bin &
PGPASSWORD=lab psql -q -h 127.0.0.1 -U lab postgres -c 'create temporary table t as select generate_series(1, 200000) as n' -c 'select pg_sleep(240)' >/dev/null 2>&1 &
mariadb lab -e 'create temporary table t (n int); insert into t values (1); select sleep(240)' >/dev/null 2>&1 &
wait
";

/// Waits until each request of [`WORK`] has reached its service. nginx deletes the file of an upload
/// at once and keeps it open.
const WORK_IS_OPEN: &str = "
timeout 40 sh -c '
until ls -l /proc/[0-9]*/fd 2>/dev/null | grep -q /var/lib/nginx/body/ &&
    [ -n \"$(find /var/lib/php/sessions -type f)\" ] &&
    [ \"$(pgrep -c curl)\" -ge 5 ] &&
    runuser -u postgres -- psql -Atc \"select query from pg_stat_activity\" | grep -q \"^select pg_sleep\" &&
    mariadb -e \"show processlist\" | grep -q \"select sleep\"
do sleep 0.2; done'
";

/// What a reload does to the open work of a service: the name of the state, a script that waits
/// before the look, and a script that fails after the look when the work is not as the name says.
fn after_reload(service: Service) -> (&'static str, &'static str, &'static str) {
    // Only `curl` itself counts, because the shell of [`WORK`] has the same addresses in its text.
    const OPEN: &str = "after a reload with work open";
    match service {
        Service::Nginx => (
            OPEN,
            "true",
            "pgrep -ax curl | grep 'http://127.0.0.1/large.bin' &&
             pgrep -ax curl | grep upload.bin &&
             ls -l /proc/[0-9]*/fd 2>/dev/null | grep /var/lib/nginx/body/",
        ),
        Service::Haproxy => (
            OPEN,
            "true",
            "pgrep -ax curl | grep 'http://127.0.0.1:8080/large.bin'",
        ),
        // PHP-FPM ends its workers at once, and with them the page that is open.
        Service::Php => (
            "after a reload that ended its open page",
            "timeout 20 sh -c 'while pgrep -ax curl | grep session.php; do sleep 0.2; done'",
            "true",
        ),
        Service::Postgresql => (
            OPEN,
            "true",
            "runuser -u postgres -- psql -Atc 'select query from pg_stat_activity' | grep '^select pg_sleep'",
        ),
        Service::Mariadb => (
            "after a restart, because it has no reload",
            "true",
            "test \"$(systemctl show mariadb -p CanReload --value)\" = no",
        ),
    }
}

const SHORT_REQUESTS: &str = "
while :; do
    curl -s -o /dev/null http://127.0.0.1/page.html
    curl -s -o /dev/null http://127.0.0.1/answer.php &
    curl -s -o /dev/null http://127.0.0.1:8080/page.html &
    PGPASSWORD=lab psql -q -h 127.0.0.1 -U lab postgres -c 'select 1' >/dev/null 2>&1 &
    mariadb -e 'select 1' >/dev/null 2>&1 &
    wait
done
";

const STOP_WORK: &str = "pkill -x curl || true; pkill -x psql || true; pkill -x mariadb || true";

/// Each service must be clean when it is idle, at work, after a reload that comes during the work,
/// and while many short requests start and end processes.
pub fn clean(release: Release, only: Option<Service>) -> Result<(), String> {
    let machine = Machine::start(release)?;
    let services = locked_services(&release, only);
    lock_all(&machine, &services)?;
    machine.shell(PREPARE, SHORT)?;
    let mut results = Results::default();
    let name =
        |service: Service, state: &str| format!("{} {} {state}", release.name, service.key());

    for service in &services {
        results.clean(&name(*service, "idle"), &look(&machine, *service, None)?);
    }
    machine.plant("start", "port:127.0.0.1:53", "none")?;
    machine.background(WORK)?;
    machine.shell(WORK_IS_OPEN, SHORT)?;
    for service in &services {
        results.clean(&name(*service, "at work"), &look(&machine, *service, None)?);
    }
    for service in &services {
        let unit = service.unit(&release);
        machine.shell(
            &format!("timeout 40 systemctl reload-or-restart '{unit}'"),
            SHORT,
        )?;
        let (state, before, after) = after_reload(*service);
        machine.shell(before, SHORT)?;
        let look = look(&machine, *service, None)?;
        // Work that is open after the look was open during it.
        let problem = match machine.shell(after, SHORT) {
            _ if look.code != Some(CLEAN) => Some(look.to_string()),
            result => result.err(),
        };
        results.add(&name(*service, state), problem);
    }
    machine.shell(STOP_WORK, SHORT)?;
    machine.background(SHORT_REQUESTS)?;
    for service in &services {
        for n in 1..=LOOKS {
            let state = format!("with short requests, look {n} of {LOOKS}");
            results.clean(&name(*service, &state), &look(&machine, *service, None)?);
        }
    }
    results.end()
}

/// One case of `tests/cases.toml`, which says what each field means.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub service: String,
    before: Option<String>,
    after: Option<String>,
    plant: Option<String>,
    #[serde(default)]
    without: Vec<String>,
    #[serde(default)]
    with: Vec<String>,
    #[serde(default)]
    new_ports: bool,
    #[serde(default = "yes")]
    complete: bool,
    names: Vec<String>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct Cases {
    case: Vec<Case>,
}

pub fn cases_of_the_file() -> Result<Vec<Case>, String> {
    let cases: Cases =
        toml::from_str(include_str!("../tests/cases.toml")).map_err(|e| e.to_string())?;
    Ok(cases.case)
}

impl Case {
    /// The lock text of the service with the lines of this case. The text itself is not changed.
    pub fn lock(&self, text: &str) -> Result<String, String> {
        change(text, &self.without, &self.with)
    }

    fn apply(&self, machine: &Machine, service: Service) -> Result<(), String> {
        if !self.without.is_empty() || !self.with.is_empty() {
            machine.lock(service, Some(&self.lock(service.lock_text())?))?;
            machine.restart(service)?;
        }
        if let Some(script) = &self.before {
            machine.shell(&machine.release.fill(script, ""), SHORT)?;
        }
        if let Some(kind) = &self.plant {
            machine.plant("start", kind, &service.unit(&machine.release))?;
        }
        Ok(())
    }

    fn take_away(&self, machine: &Machine, service: Service) -> Result<(), String> {
        if self.plant.is_some() {
            machine.plant("stop", "any", "none")?;
        }
        if let Some(script) = &self.after {
            machine.shell(&machine.release.fill(script, ""), SHORT)?;
        }
        if !self.without.is_empty() || !self.with.is_empty() {
            machine.lock(service, Some(service.lock_text()))?;
            machine.restart(service)?;
        }
        Ok(())
    }

    /// What is wrong with a look at the service with this case.
    fn problem(&self, machine: &Machine, look: &Look) -> Option<String> {
        let code = if self.complete {
            NOT_CLEAN
        } else {
            NOT_COMPLETE
        };
        let machine_type = machine.machine_type();
        let missing: Vec<String> = self
            .names
            .iter()
            .map(|name| machine.release.fill(name, machine_type))
            .filter(|name| !look.result().lines().any(|l| l.ends_with(name.as_str())))
            .collect();
        if look.code == Some(code) && missing.is_empty() {
            return None;
        }
        Some(format!("not named: {}\n{look}", missing.join(", ")))
    }
}

/// A lock text without some of its lines and with others.
fn change(text: &str, without: &[String], with: &[String]) -> Result<String, String> {
    let mut lines: Vec<&str> = text.lines().collect();
    for line in without {
        let at = lines.iter().position(|l| l == line);
        lines.remove(at.ok_or_else(|| format!("the lock has no line {line:?}"))?);
    }
    lines.extend(with.iter().map(String::as_str));
    Ok(lines.join("\n") + "\n")
}

/// The ports that a report names, as the list compares them.
fn ports_of(report: &str) -> Vec<&str> {
    let mut lines = report.lines();
    let ports = lines.find_map(|l| l.strip_prefix("ports in reach: "));
    ports.map_or(Vec::new(), |p| {
        p.split(" | ").filter(|p| *p != "none").collect()
    })
}

/// Each case must be named, and the service must be clean without it.
pub fn cases(release: Release, only: Option<&str>) -> Result<(), String> {
    let mut cases = cases_of_the_file()?;
    cases.retain(|case| only.is_none_or(|name| case.name == name));
    if cases.is_empty() {
        return Err("no such case".to_string());
    }
    let machine = Machine::start(release)?;
    lock_all(&machine, &locked_services(&release, None))?;
    let mut results = Results::default();
    for case in &cases {
        let service = Service::named(&case.service)?;
        let name = format!("{} {}", release.name, case.name);
        let mut list = None;
        if case.new_ports {
            let before = look(&machine, service, None)?;
            let copy = List::tracked()?.with_ports_only(&ports_of(&before.report));
            machine.write(LIST, &copy)?;
            list = Some(LIST);
            results.clean(&format!("{name}, before"), &look(&machine, service, list)?);
        }
        case.apply(&machine, service)?;
        let with = look(&machine, service, list)?;
        results.add(&name, case.problem(&machine, &with));
        case.take_away(&machine, service)?;
        results.clean(
            &format!("{name}, taken away"),
            &look(&machine, service, list)?,
        );
    }
    results.end()
}

/// How the lab asks a service for one answer. The status goes to the error output.
fn question(service: Service) -> &'static str {
    match service {
        Service::Nginx => "curl -s -m 20 -w '%{stderr}%{http_code}' http://127.0.0.1/page.html",
        Service::Haproxy => {
            "curl -s -m 20 -w '%{stderr}%{http_code}' http://127.0.0.1:8080/page.html"
        }
        Service::Php => "curl -s -m 20 -w '%{stderr}%{http_code}' http://127.0.0.1/answer.php",
        Service::Postgresql => {
            "PGPASSWORD=lab psql -h 127.0.0.1 -U lab postgres -Atc 'select generate_series(1, 1000)'"
        }
        Service::Mariadb => "mariadb -Ne \"select repeat('a', 1000)\"",
    }
}

fn exit_code(code: Option<i32>) -> String {
    code.map_or("none".to_string(), |code| code.to_string())
}

/// The commands of a unit, with their results so far.
fn commands_of(machine: &Machine, unit: &str) -> Result<Vec<Ran>, String> {
    let settings = [
        "StartPre",
        "Start",
        "StartPost",
        "Reload",
        "Stop",
        "StopPost",
    ];
    let settings: Vec<String> = settings.iter().map(|s| format!("-p Exec{s}")).collect();
    let script = format!("systemctl show '{unit}' {}", settings.join(" "));
    commands(&machine.shell(&script, SHORT)?)
}

/// The programs of the unit that cannot start inside the lock of the running service. Systemd 255
/// passes over such a command without a word when the command has a `-`, and gives the status 0.
/// This asks for the right only and starts nothing.
fn refused_programs(machine: &Machine, unit: &str) -> Result<Vec<(String, String)>, String> {
    let text = machine.shell(&format!("systemctl cat '{unit}'"), SHORT)?;
    let programs = programs_inside(&commands_of(machine, unit)?, &commands_outside(&text));
    // The links of a path are followed first, because an absolute one would lead out of the view.
    let mut script = format!("main=$(systemctl show '{unit}' -p MainPID --value)\n");
    for program in &programs {
        let _ = writeln!(
            script,
            "test -x \"/proc/$main/root$(readlink -f '{program}')\" || echo '{program}'"
        );
    }
    let refused = machine.shell(&script, SHORT)?;
    let part = |program: &str| (format!("program {program}"), "cannot start".to_string());
    Ok(refused.lines().map(part).collect())
}

/// Runs a service through its life and writes down what it did.
fn record(
    machine: &Machine,
    service: Service,
    name: &str,
    before_reload: Option<&str>,
) -> Result<Run, String> {
    let unit = service.unit(&machine.release);
    let mut run = Run {
        name: name.to_string(),
        ..Run::default()
    };
    let cursor = machine.shell(
        "journalctl --sync; journalctl -q -n 1 -o cat --show-cursor",
        SHORT,
    )?;
    let cursor = cursor
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("-- cursor: "))
        .ok_or("journalctl gave no cursor")?;
    // The three runs follow each other fast, and the limit of systemd on the number of starts is no
    // part of the comparison.
    machine.shell(&format!("systemctl reset-failed '{unit}' || true"), SHORT)?;
    for step in ["start", "reload", "stop"] {
        if let Some(script) = before_reload.filter(|_| step == "reload") {
            machine.shell(script, SHORT)?;
        }
        let script = format!("timeout {STEP} systemctl {step} '{unit}'");
        let ended = machine
            .exec(&["sh", "-c", &script], SHORT)
            .map_err(|e| format!("{script}: {e}"))?;
        let code = match ended.code {
            Some(124) => format!("no answer in {STEP} seconds"),
            code => exit_code(code),
        };
        run.parts.push((format!("{step}, exit code"), code));
        let state = format!("systemctl show '{unit}' -p ActiveState -p SubState -p Result");
        let state = machine
            .shell(&state, SHORT)?
            .lines()
            .collect::<Vec<_>>()
            .join(" ");
        run.parts.push((format!("{step}, state"), state));
        if step == "start" {
            run.parts.extend(refused_programs(machine, &unit)?);
        }
        if step == "stop" {
            break;
        }
        let answer = machine
            .exec(&["sh", "-c", question(service)], SHORT)
            .map_err(|e| format!("the answer of {}: {e}", service.key()))?;
        for (part, value) in [
            ("exit code", exit_code(answer.code)),
            ("status", answer.errors()),
            ("length", answer.stdout.len().to_string()),
            ("SHA-256", hex(Sha256::digest(&answer.stdout))),
        ] {
            run.parts
                .push((format!("answer after {step}, {part}"), value));
        }
    }
    run.commands = commands_of(machine, &unit)?;
    let script =
        format!("journalctl --sync; journalctl -q -u '{unit}' -o cat --after-cursor='{cursor}'");
    let journal = machine.shell(&script, SHORT)?;
    run.journal = journal.lines().map(str::to_string).collect();
    Ok(run)
}

#[derive(Serialize)]
struct Transcript<'a> {
    release: &'a str,
    unit: &'a str,
    runs: [&'a Run; 3],
    #[serde(flatten)]
    comparison: &'a Comparison,
}

/// Prepares a machine for transcripts: the clients of the databases, and a unit that refers to the
/// tested one, because systemd forgets the results of the commands of a unit that nobody needs.
fn prepare(machine: &Machine, service: Service) -> Result<(), String> {
    for each in Service::ALL {
        machine.restart(each)?;
    }
    machine.shell(PREPARE, SHORT)?;
    let unit = service.unit(&machine.release);
    let holder = format!(
        "[Unit]\nWants={unit}\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n"
    );
    machine.write(
        "/etc/systemd/system/seawall-lock-lab-holder.service",
        &holder,
    )?;
    let script = "systemctl daemon-reload; systemctl start seawall-lock-lab-holder.service";
    machine.shell(script, SHORT)?;
    machine
        .shell(&format!("systemctl stop '{unit}'"), SHORT)
        .map(|_| ())
}

/// Two free runs and one with a lock.
fn free_and_locked(
    machine: &Machine,
    service: Service,
    lock: &str,
    before_reload: Option<&str>,
) -> Result<([Run; 3], Comparison), String> {
    machine.lock(service, None)?;
    let one = record(machine, service, "free, first", before_reload)?;
    let two = record(machine, service, "free, second", before_reload)?;
    for run in [&one, &two] {
        // Beside a service that does not start by itself, a lock with a fault can look good.
        let started = ("start, exit code".to_string(), exit_code(Some(0)));
        if !run.parts.contains(&started) {
            return Err(format!("{}: the service does not start", run.name));
        }
    }
    machine.lock(service, Some(lock))?;
    let with = record(machine, service, "with the lock", before_reload)?;
    machine.lock(service, None)?;
    let comparison = compare([&one, &two], &with);
    Ok(([one, two, with], comparison))
}

/// Runs a service free and with a drop-in file, prints the differences and writes the transcript.
pub fn free_beside_lock(
    release: Release,
    service: Service,
    lock: Option<&str>,
    out: &Path,
) -> Result<(), String> {
    let machine = Machine::start(release)?;
    prepare(&machine, service)?;
    let lock = lock.unwrap_or(service.lock_text());
    let (runs, comparison) = free_and_locked(&machine, service, lock, None)?;
    let [one, two, with] = &runs;
    let transcript = Transcript {
        release: release.name,
        unit: &service.unit(&release),
        runs: [one, two, with],
        comparison: &comparison,
    };
    for (name, texts) in [
        ("not compared", &comparison.not_compared),
        ("expected", &comparison.expected),
        ("difference", &comparison.differences),
    ] {
        for text in texts {
            println!("{name}: {text}");
        }
    }
    // Written last, so that an error here does not hide the result.
    transcript::write(out, &transcript).map_err(|e| format!("{}: {e}", out.display()))?;
    match comparison.differences.len() {
        0 => Ok(()),
        n => Err(format!("{n} differences")),
    }
}

/// A fault of a lock that systemd does not report by itself.
struct Fault {
    name: &'static str,
    service: Service,
    /// Changes the lock text.
    lock: fn(&str) -> String,
    before_reload: Option<&'static str>,
    /// The start of the difference that must be found.
    difference: &'static str,
}

const FAULTS: [Fault; 3] = [
    Fault {
        name: "nginx without sendfile",
        service: Service::Nginx,
        lock: |text| format!("{text}SystemCallFilter=~sendfile\n"),
        before_reload: None,
        difference: "answer after start, exit code: 0 free, 18 with the lock",
    },
    Fault {
        name: "nginx without start-stop-daemon",
        service: Service::Nginx,
        lock: |text| text.replace(" /usr/sbin/start-stop-daemon", ""),
        before_reload: None,
        difference: "program /sbin/start-stop-daemon: nothing free, cannot start with the lock",
    },
    Fault {
        name: "haproxy with its file in place of the folder",
        service: Service::Haproxy,
        lock: |text| text.replace("Paths=/usr/sbin ", "Paths=/usr/sbin/haproxy "),
        before_reload: Some("dpkg --unpack /var/cache/seawall-lock-lab/haproxy.deb"),
        // `systemctl reload` mostly gives no answer, but it can also return 0. The state shows the
        // fault each time.
        difference: "reload, state: Result=success ActiveState=active SubState=running free, Result=success ActiveState=reloading",
    },
];

/// Each fault must be a named difference, and the whole lock must have none.
pub fn faults(release: Release) -> Result<(), String> {
    let machine = Machine::start(release)?;
    let mut results = Results::default();
    prepare(&machine, Service::Nginx)?;
    for fault in &FAULTS {
        let service = fault.service;
        if service != Service::Nginx {
            // The first service runs again, because this one gets its answers from it.
            machine.restart(Service::Nginx)?;
            hold(&machine, service)?;
        }
        let text = service.lock_text();
        let (_, whole) = free_and_locked(&machine, service, text, fault.before_reload)?;
        let problem = (!whole.differences.is_empty() || whole.expected.len() != 1)
            .then(|| format!("{whole:?}"));
        results.add(
            &format!("{} {} with its whole lock", release.name, service.key()),
            problem,
        );
        let lock = (fault.lock)(text);
        if lock == text {
            return Err(format!("{}: the lock has nothing to change", fault.name));
        }
        let (_, found) = free_and_locked(&machine, service, &lock, fault.before_reload)?;
        let mut differences = found.differences.iter();
        let named = differences.any(|d| d.starts_with(fault.difference));
        let problem = (!named).then(|| format!("{found:?}"));
        for difference in &found.differences {
            println!("     {difference}");
        }
        results.add(&format!("{} {}", release.name, fault.name), problem);
    }
    results.end()
}

/// Makes the holder refer to another service, and stops that service for its first run.
fn hold(machine: &Machine, service: Service) -> Result<(), String> {
    let unit = service.unit(&machine.release);
    let script = format!(
        "sed -i 's/^Wants=.*/Wants={unit}/' /etc/systemd/system/seawall-lock-lab-holder.service\n\
         systemctl daemon-reload; systemctl restart seawall-lock-lab-holder.service\n\
         systemctl stop '{unit}'"
    );
    machine.shell(&script, SHORT).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::RELEASES;

    #[test]
    fn each_case_fits_its_lock() {
        let cases = cases_of_the_file().unwrap();
        for case in &cases {
            let service = Service::named(&case.service).unwrap();
            case.lock(service.lock_text())
                .unwrap_or_else(|e| panic!("{}: {e}", case.name));
            assert!(!case.names.is_empty(), "{}", case.name);
        }
    }

    #[test]
    fn a_text_has_no_placeholder_left() {
        for release in &RELEASES {
            for service in Service::ALL {
                let text = release.fill(service.lock_text(), "aarch64");
                assert!(!text.contains(['<', '>']), "{} {service:?}", release.name);
            }
        }
    }

    #[test]
    fn the_ports_of_a_report_come_back() {
        let report = "a\nports in reach: tcp 80 | udp 53\nports in reach: none\n";
        assert_eq!(ports_of(report), ["tcp 80", "udp 53"]);
        assert!(ports_of("ports in reach: none\n").is_empty());
    }
}
