//! Tests of seawall-library plants: the script of each machine of range/machines.toml, and of
//! each variant on each planted machine, is the committed file of tests/expected/. With
//! SEAWALL_BLESS=1, the test writes the files instead.

use std::collections::BTreeSet;
use std::fs;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use checks::Library;
use checks::plants::Plants;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(args: &[&str], machines: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_seawall-library"));
    command.args(args).env_remove("SEAWALL_RANGE_MACHINES");
    if let Some(path) = machines {
        command.env("SEAWALL_RANGE_MACHINES", path);
    }
    command.output().unwrap()
}

/// Exit 1 or 2, no standard output and one line on standard error.
fn assert_refused(output: &Output, code: i32, what: &str) {
    assert_eq!(output.status.code(), Some(code), "{what}");
    assert!(output.stdout.is_empty(), "{what}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.lines().count(), 1, "{what}: {stderr}");
    assert!(stderr.ends_with('\n'), "{what}: {stderr}");
}

/// The name, the role and the distribution of each machine of range/machines.toml.
fn machines() -> Vec<(String, String, String)> {
    let text = fs::read_to_string(root().join("range/machines.toml")).unwrap();
    let table: toml::Table = toml::from_str(&text).unwrap();
    table["machine"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["name"].as_str().unwrap().to_string(),
                m["role"].as_str().unwrap().to_string(),
                m["distribution"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn scripts_match_expected() {
    let library = Library::built_in().unwrap();
    let text = fs::read_to_string(root().join("range/plants.toml")).unwrap();
    let plants = Plants::parse(&text, &library).unwrap();
    let expected = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/expected");
    let bless = std::env::var_os("SEAWALL_BLESS").is_some_and(|v| v == "1");
    let mut written = BTreeSet::new();
    for (name, role, distribution) in machines() {
        let mut runs: Vec<Option<String>> = vec![None];
        if role == "planted" {
            let variants: BTreeSet<&str> = plants
                .plants()
                .iter()
                .filter(|p| p.distributions().contains(&distribution))
                .filter_map(|p| p.variant())
                .collect();
            runs.extend(variants.into_iter().map(|v| Some(v.to_string())));
        }
        for variant in runs {
            let mut args = vec!["plants", name.as_str()];
            let file = match &variant {
                Some(v) => {
                    args.push(v);
                    format!("{name}.{v}.sh")
                }
                None => format!("{name}.sh"),
            };
            let output = run(&args, None);
            assert_eq!(
                output.status.code(),
                Some(0),
                "{file}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty(), "{file}");
            let script = String::from_utf8(output.stdout).unwrap();
            assert!(script.starts_with("#!/bin/sh\n"), "{file}");
            // A command follows the comment of each plant.
            for plant in script.split("\n\n# ").skip(1) {
                let next = plant.lines().nth(1).unwrap_or("");
                assert!(
                    !next.is_empty() && !next.starts_with('#'),
                    "{file}: {plant}"
                );
            }
            let path = expected.join(&file);
            if bless {
                fs::create_dir_all(&expected).unwrap();
                fs::write(&path, &script).unwrap();
            } else {
                let committed = fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("{file}: {e}; SEAWALL_BLESS=1 writes it"));
                assert_eq!(script, committed, "{file}: SEAWALL_BLESS=1 rewrites it");
            }
            written.insert(file);
        }
    }
    let present: BTreeSet<String> = fs::read_dir(&expected)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        present, written,
        "tests/expected/ holds a file that no run writes"
    );
}

#[test]
fn the_same_input_gives_the_same_script() {
    let first = run(&["plants", "debian-planted"], None);
    let second = run(&["plants", "debian-planted"], None);
    assert_eq!(first.status.code(), Some(0));
    assert_eq!(first.stdout, second.stdout);
}

#[test]
fn a_closed_standard_output_is_one_line_and_exit_1() {
    // Not a pipe with a dropped reader: a process that another test starts at that moment can
    // hold a copy of the reader, and the write then succeeds. The shutdown belongs to the socket
    // and not to one descriptor, so a copy changes nothing.
    let (stdout, _peer) = UnixStream::pair().unwrap();
    stdout.shutdown(Shutdown::Write).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_seawall-library"))
        .args(["plants", "debian-planted"])
        .env_remove("SEAWALL_RANGE_MACHINES")
        .stdout(OwnedFd::from(stdout))
        .output()
        .unwrap();
    assert_refused(&output, 1, "closed standard output");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("seawall-library: standard output: "),
        "{stderr}"
    );
}

#[test]
fn refusals() {
    for args in [
        &[][..],
        &["plants"],
        &["other", "debian-planted"],
        &["plants", "debian-planted", "dpkg-unreadable", "extra"],
    ] {
        assert_refused(&run(args, None), 2, &format!("{args:?}"));
    }
    for args in [
        &["plants", "no-such-machine"][..],
        &["plants", "Debian-planted"],
        &["plants", "debian-planted", "no-such-variant"],
        &["plants", "debian-clean", "dpkg-unreadable"],
    ] {
        assert_refused(&run(args, None), 1, &format!("{args:?}"));
        let stderr = String::from_utf8(run(args, None).stderr).unwrap();
        assert!(
            stderr.starts_with("seawall-library: "),
            "{args:?}: {stderr}"
        );
    }
}

/// A machines file in a fresh temporary folder, removed when dropped.
struct TempMachines(PathBuf);

impl TempMachines {
    fn new(name: &str, text: &str) -> TempMachines {
        let dir =
            std::env::temp_dir().join(format!("seawall-library-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("machines.toml"), text).unwrap();
        TempMachines(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("machines.toml")
    }
}

impl Drop for TempMachines {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn default_machine_runs_nothing() {
    let file = TempMachines::new(
        "default",
        "[[machine]]\nname = \"debian-default\"\nimage = \"debian\"\ndistribution = \"debian 13\"\nrole = \"default\"\nssh_port = 2205\n",
    );
    let output = run(&["plants", "debian-default"], Some(&file.path()));
    assert_eq!(output.status.code(), Some(0));
    let script = String::from_utf8(output.stdout).unwrap();
    let (_, after) = script.split_once("set -eu\n").unwrap();
    assert_eq!(after, "", "{script}");
    // A variant needs a planted machine.
    let output = run(
        &["plants", "debian-default", "dpkg-unreadable"],
        Some(&file.path()),
    );
    assert_refused(&output, 1, "variant on a default machine");
}

#[test]
fn default_machine_of_a_distribution_without_plants_runs_nothing() {
    let file = TempMachines::new(
        "default-unplanted",
        "[[machine]]\nname = \"ubuntu-default\"\ndistribution = \"ubuntu 26.04\"\nrole = \"default\"\n",
    );
    let output = run(&["plants", "ubuntu-default"], Some(&file.path()));
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let script = String::from_utf8(output.stdout).unwrap();
    let (_, after) = script.split_once("set -eu\n").unwrap();
    assert_eq!(after, "", "{script}");
}

#[test]
fn machines_without_a_valid_role_are_refused() {
    let file = TempMachines::new(
        "roles",
        "[[machine]]\nname = \"a\"\ndistribution = \"debian 13\"\nrole = \"clean\"\n\n\
         [[machine]]\nname = \"b\"\ndistribution = \"debian 13\"\n\n\
         [[machine]]\nname = \"c\"\ndistribution = \"debian 13\"\nplanted = true\n\n\
         [[machine]]\nname = \"d\"\ndistribution = \"debian 13\"\nrole = \"other\"\n\n\
         [[machine]]\nname = \"e\"\nrole = \"planted\"\n\n\
         [[machine]]\nname = \"f\"\ndistribution = \"debian 10\"\nrole = \"planted\"\n",
    );
    let output = run(&["plants", "a"], Some(&file.path()));
    assert_eq!(output.status.code(), Some(0));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("role clean")
    );
    for machine in ["b", "c", "d", "e", "f"] {
        assert_refused(&run(&["plants", machine], Some(&file.path())), 1, machine);
    }
}

#[test]
fn only_a_planted_machine_holds_its_package() {
    for (machine, held) in [
        ("debian-planted", true),
        ("ubuntu-planted", true),
        ("debian12-planted", true),
        ("ubuntu2204-planted", true),
        ("debian-clean", false),
        ("ubuntu-clean", false),
        ("debian12-clean", false),
        ("ubuntu2204-clean", false),
    ] {
        let output = run(&["plants", machine], None);
        assert_eq!(output.status.code(), Some(0), "{machine}");
        let script = String::from_utf8(output.stdout).unwrap();
        assert!(
            script.contains(" install 'libde265-0="),
            "{machine}: {script}"
        );
        assert_eq!(
            script.contains("apt-mark hold 'libde265-0'"),
            held,
            "{machine}: {script}"
        );
        assert_eq!(script.contains("apt-mark hold "), held, "{machine}");
    }
}
