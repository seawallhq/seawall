//! `seawall-lock-lab`: the commands of the lab. README.md says what each one does.

use std::path::Path;
use std::process::ExitCode;

use lock_lab::inventory::list::List;
use lock_lab::inventory::{Inventory, LIMIT, NOT_COMPLETE, Sources, end_of, supervise};
use lock_lab::lab;
use lock_lab::machine::Docker;
use lock_lab::services::{Release, Service};

const USAGE: &str = "usage:
  seawall-lock-lab clean <release> [<service>]
  seawall-lock-lab cases <release> [<case>]
  seawall-lock-lab faults <release>
  seawall-lock-lab compare <release> <service> <transcript> [<drop-in file>]
  seawall-lock-lab remove <release>
in the container of the lab:
  seawall-lock-lab inventory <service> <release> [--list <file>]
  seawall-lock-lab calls <service> <release>";

/// The exit code of a wrong command line. The codes of the inventory have other meanings.
const WRONG_USE: u8 = 64;

fn list(path: Option<&str>) -> Result<List, String> {
    match path {
        None => List::tracked(),
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            List::parse(&text)
        }
    }
}

fn inventory(
    service: &str,
    release: &str,
    list: &List,
    work: impl Fn(&Inventory) -> Result<i32, String>,
) -> Result<i32, String> {
    work(&Inventory {
        sources: Sources::default(),
        service: Service::named(service)?,
        release: &Release::named(release)?,
        list,
        end: end_of(LIMIT),
    })
}

/// Starts the inventory as a child, which this process stops at the time limit.
fn supervised(arguments: &[&str]) -> Result<i32, String> {
    let program = std::env::current_exe().map_err(|e| format!("this program: {e}"))?;
    let mut command = std::process::Command::new(program);
    command.arg("take").args(arguments);
    let (report, code) = supervise(&mut command, LIMIT);
    print!("{report}");
    Ok(code)
}

#[cfg(target_os = "linux")]
fn look() -> Result<i32, String> {
    let question = std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?;
    let question = serde_json::from_str(&question).map_err(|e| format!("the question: {e}"))?;
    let view = lock_lab::inventory::look::look(&question)?;
    let answer = serde_json::to_string(&view).map_err(|e| e.to_string())?;
    print!("{answer}");
    Ok(0)
}

#[cfg(target_os = "linux")]
fn plant(value: &str, step: &str, kind: &str, unit: &str) -> Result<i32, String> {
    use lock_lab::machine::{MARK, in_the_lab};
    use lock_lab::plant;

    in_the_lab(Path::new(MARK), value)?;
    match step {
        "start" => plant::start(value, kind, unit)?,
        "hold" => plant::hold(kind, unit)?,
        "stop" => plant::stop()?,
        _ => return Err(format!("{step}: no such step")),
    }
    Ok(0)
}

fn command(words: &[&str]) -> Option<Result<i32, String>> {
    let done = |result: Result<(), String>| result.map(|()| 0);
    let release = Release::named;
    Some(match words {
        ["clean", r] => release(r).and_then(|r| done(lab::clean(r, None))),
        ["clean", r, s] => release(r).and_then(|r| done(lab::clean(r, Some(Service::named(s)?)))),
        ["cases", r] => release(r).and_then(|r| done(lab::cases(r, None))),
        ["cases", r, name] => release(r).and_then(|r| done(lab::cases(r, Some(name)))),
        ["faults", r] => release(r).and_then(|r| done(lab::faults(r))),
        ["compare", r, s, out, lock @ ..] if lock.len() < 2 => release(r).and_then(|r| {
            let read =
                |path: &&str| std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
            let lock = lock.first().map(read).transpose()?;
            let out = Path::new(out);
            done(lab::free_beside_lock(
                r,
                Service::named(s)?,
                lock.as_deref(),
                out,
            ))
        }),
        ["remove", r] => release(r).and_then(|r| {
            for tag in Docker::default().remove_images(&r)? {
                println!("removed {tag}");
            }
            Ok(0)
        }),
        ["inventory", _, _] | ["inventory", _, _, "--list", _] => supervised(&words[1..]),
        ["take", s, r, more @ ..] => list(more.get(1).copied()).and_then(|list| {
            inventory(s, r, &list, |i| {
                let (report, code) = i.take();
                print!("{report}");
                Ok(code)
            })
        }),
        ["calls", s, r] => list(None).and_then(|list| {
            inventory(s, r, &list, |i| {
                i.wanted_calls()?.iter().for_each(|call| println!("{call}"));
                Ok(0)
            })
        }),
        #[cfg(target_os = "linux")]
        ["look"] => look(),
        #[cfg(target_os = "linux")]
        ["plant", value, step, kind, unit] => plant(value, step, kind, unit),
        _ => return None,
    })
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let code = match command(&words) {
        Some(Ok(code)) => u8::try_from(code).unwrap_or(1),
        Some(Err(e)) => {
            eprintln!("seawall-lock-lab: {e}");
            // An inventory that could not start is not complete.
            if ["take", "inventory"].contains(&words[0]) {
                NOT_COMPLETE as u8
            } else {
                1
            }
        }
        None => {
            eprintln!("{USAGE}");
            WRONG_USE
        }
    };
    ExitCode::from(code)
}
