//! The search and the shelf, against a stand-in for the archives. Most tests compare every request
//! that was sent.

use crate::support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use copy_fetch::request::Moment;
use copy_fetch::sandbox;
use copy_fetch::shelf::Shelves;
use support::{Archives, Folder, Reply, TIME, deb, known, pool, request, sha256, unknown};

/// The requests for the lists of the suites of trixie in a state, whose first suite has packages. The
/// two others have the same empty list, which is loaded once in a run.
fn trixie(moment: &str, first: bool) -> Vec<String> {
    let of = |archive: &str, suite: &str, file: &str| {
        format!("/archive/{archive}/{moment}/dists/{suite}/{file}")
    };
    let list = "main/binary-amd64/Packages.xz";
    let mut requests = vec![
        of("debian", "trixie", "InRelease"),
        of("debian", "trixie", list),
        of("debian", "trixie-updates", "InRelease"),
    ];
    if first {
        requests.push(of("debian", "trixie-updates", list));
    }
    requests.push(of("debian-security", "trixie-security", "InRelease"));
    requests
}

/// The requests for the suites of a state that the archive does not have.
fn nothing(moment: &str) -> Vec<String> {
    trixie(moment, false)
        .into_iter()
        .filter(|path| path.ends_with("InRelease"))
        .collect()
}

fn question(name: &str) -> String {
    format!("/mr/binary/{name}/")
}

fn time_question(name: &str, version: &str) -> String {
    format!("/mr/binary/{name}/{version}/binfiles?fileinfo=1")
}

fn package(archive: &str, moment: &str, name: &str, version: &str) -> String {
    let base = match archive {
        "ubuntu" => "/ubuntu".to_owned(),
        _ => format!("/archive/{archive}"),
    };
    format!("{base}/{moment}/{}", pool(name, version))
}

/// The end of the line of a package that is on the shelf.
fn on_shelf(archive: &str, moment: &str, name: &str, version: &str) -> String {
    let deb = deb(name, version);
    let path = pool(name, version);
    format!("{archive}/{moment}/{path} {} {}", sha256(&deb), deb.len())
}

/// The line of a package in a report, without its first words.
fn line<'a>(report: &'a str, name: &str, version: &str) -> &'a str {
    let start = format!("package {name} amd64 {version} ");
    let line = report.lines().find_map(|line| line.strip_prefix(&start));
    line.unwrap_or_else(|| panic!("{name} is not in {report}"))
}

/// The first days of the 24 months up to December 2026, from the newest.
fn months() -> Vec<String> {
    let months = [2026, 2025].into_iter();
    months
        .flat_map(|year| (1..=12).rev().map(move |month| (year, month)))
        .map(|(year, month)| format!("{year}{month:02}01T000000Z"))
        .collect()
}

#[test]
fn an_in_house_name_or_version_is_never_sent() {
    let (archives, root) = (Archives::default(), Folder::new());
    archives.trixie(TIME, &[("bash", "5.2-2"), ("curl", "8.0-1")]);
    archives.knows("bash", &[("5.2-2", TIME)]);
    let packages = [
        "curl amd64 8.0-1 20260301",
        "bash amd64 5.2-1+acme 20260301",
        "acme-tool amd64 1.0 20260301",
        "acme/tool amd64 1.0 -",
    ];
    let report = archives.run(&root.0, &request("debian 13", &packages));
    let report = report.unwrap();

    let mut expected = trixie(TIME, true);
    expected.push(question("bash"));
    expected.extend(months().iter().flat_map(|month| nothing(month)));
    expected.push(package("debian", TIME, "curl", "8.0-1"));
    expected.push(package("debian", TIME, "bash", "5.2-2"));
    assert_eq!(archives.requests(), expected);

    let curl = on_shelf("debian", TIME, "curl", "8.0-1");
    assert_eq!(line(&report, "curl", "8.0-1"), format!("exact {curl}"));
    // The next higher version of the release takes its place, and the report says so.
    let bash = on_shelf("debian", TIME, "bash", "5.2-2");
    let later = format!("later 5.2-2 {bash}");
    assert_eq!(line(&report, "bash", "5.2-1+acme"), later);
    assert_eq!(line(&report, "acme-tool", "1.0"), "gap unknown_name");
    assert!(report.contains("\nline 9 gap malformed\n"), "{report}");
    assert!(!report.contains("acme/tool"), "{report}");
}

#[test]
fn one_old_state_serves_many_old_versions() {
    let (archives, root) = (Archives::default(), Folder::new());
    let (old, newest) = ("20250801T000000Z", "20250901T060000Z");
    archives.trixie(TIME, &[("one", "2"), ("two", "2"), ("three", "2")]);
    archives.trixie(newest, &[("one", "1"), ("two", "1"), ("three", "1")]);
    archives.knows("one", &[("1", "20250701T000000Z")]);
    archives.knows("two", &[("1", newest)]);
    archives.knows("three", &[("1", old)]);
    let packages = ["one amd64 1 -", "two amd64 1 -", "three amd64 1 -"];
    let report = archives.run(&root.0, &request("debian 13", &packages));

    let mut expected = trixie(TIME, true);
    for name in ["one", "two", "three"] {
        expected.extend([question(name), time_question(name, "1")]);
    }
    expected.extend(trixie(newest, false));
    for name in ["one", "two", "three"] {
        expected.push(package("debian", newest, name, "1"));
    }
    assert_eq!(archives.requests(), expected);
    assert_eq!(report.unwrap().matches(" exact ").count(), 3);
}

#[test]
fn an_old_state_without_the_release_still_gives_sid() {
    let old = "20201210T153902Z";
    for (stranger, why) in [(false, "not_found"), (true, "unknown_signer")] {
        let (archives, root) = (Archives::default(), Folder::new());
        archives.trixie(TIME, &[("jq", "1.7")]);
        archives.knows("jq", &[("1.6", old)]);
        if stranger {
            archives.suite(unknown(), "debian", old, "trixie", &[("jq", "1.6")]);
        }
        archives.suite(
            known(),
            "debian",
            old,
            "sid",
            &[("jq", "1.6"), ("fish", "4")],
        );
        // One that was in the proposed updates only.
        archives.suite(
            known(),
            "debian",
            TIME,
            "trixie-updates",
            &[("tar", "1.36")],
        );
        archives.knows("tar", &[("1.35", old)]);
        let proposed = "trixie-proposed-updates";
        archives.suite(known(), "debian", old, proposed, &[("tar", "1.35")]);
        let packages = ["jq amd64 1.6 -", "tar amd64 1.35 -"];
        let report = archives.run(&root.0, &request("debian 13", &packages));
        let report = report.unwrap();
        let exact = on_shelf("debian", old, "jq", "1.6");
        assert_eq!(line(&report, "jq", "1.6"), format!("exact {exact}"));
        let exact = on_shelf("debian", old, "tar", "1.35");
        assert_eq!(line(&report, "tar", "1.35"), format!("exact {exact}"));
        let skipped = format!("\nsuite debian {old} trixie skipped {why}\n");
        assert!(report.contains(&skipped), "{report}");
        assert!(report.contains(&format!("\nsuite debian {old} sid used\n")));
    }
}

#[test]
fn a_month_can_bring_the_name_of_an_old_kernel() {
    let (archives, root) = (Archives::default(), Folder::new());
    let (month, old) = ("20261101T000000Z", "20260310T000000Z");
    archives.trixie(TIME, &[]);
    archives.trixie(month, &[("linux-9", "9.2")]);
    archives.trixie(old, &[("linux-9", "9.1")]);
    archives.knows("linux-9", &[("9.2", month), ("9.1", old)]);
    let packages = ["linux-9 amd64 9.1 20260315"];
    let report = archives.run(&root.0, &request("debian 13", &packages));

    let empty = |moment: &str| trixie(moment, false);
    let mut expected = empty(TIME);
    // All three lists of the first state are empty, so only the first one is loaded.
    expected.extend(nothing("20261201T000000Z"));
    expected.extend(empty(month));
    expected.extend([question("linux-9"), time_question("linux-9", "9.1")]);
    expected.extend(empty(old));
    expected.push(package("debian", old, "linux-9", "9.1"));
    assert_eq!(archives.requests(), expected);
    let exact = on_shelf("debian", old, "linux-9", "9.1");
    let report = report.unwrap();
    assert_eq!(line(&report, "linux-9", "9.1"), format!("exact {exact}"));
}

/// The moments of the states that were asked for, in their order.
fn moments(requests: &[String]) -> Vec<&str> {
    let lists = requests.iter().filter(|path| path.contains("/dists/"));
    let mut moments: Vec<&str> = lists
        .map(|path| path.split("/dists/").next().unwrap())
        .map(|path| path.rsplit('/').next().unwrap())
        .collect();
    moments.dedup();
    moments
}

#[test]
fn ubuntu_goes_by_the_install_days_and_then_by_months() {
    let (archives, root) = (Archives::default(), Folder::new());
    let (day, month) = ("20261001T235959Z", "20260701T000000Z");
    let (morning, today) = ("20261001T000000Z", "20261216T000000Z");
    archives.noble(
        TIME,
        &[
            ("one", "3"),
            ("two", "4"),
            ("two", "3"),
            ("three", "2"),
            ("five", "2"),
            ("six", "2"),
        ],
    );
    archives.noble(day, &[("one", "2"), ("five", "2")]);
    archives.noble(month, &[("three", "1")]);
    archives.noble(morning, &[("five", "1")]);
    archives.noble(today, &[("six", "1")]);
    let packages = [
        "one amd64 2 20261001",
        // No state of its day, and a smaller version than the two others.
        "two amd64 2 20260820",
        "three amd64 1 -",
        "four amd64 1 20261216",
        // A newer version took their place later on the day of their installation.
        "five amd64 1 20261001",
        "six amd64 1 20261216",
    ];
    let report = archives.run(&root.0, &request("ubuntu 24.04", &packages));
    let report = report.unwrap();
    let requests = archives.requests();
    let expected = [
        TIME,
        day,
        "20260820T235959Z",
        "20260801T000000Z",
        month,
        today,
        morning,
        "20260820T000000Z",
    ];
    assert_eq!(moments(&requests), expected);
    let names = ["one", "two", "three", "four", "five", "six"];
    let asks = |path: &String| names.iter().any(|name| path.contains(name));
    let packages: Vec<_> = requests.into_iter().filter(asks).collect();
    let expected = [
        package("ubuntu", day, "one", "2"),
        package("ubuntu", TIME, "two", "3"),
        package("ubuntu", month, "three", "1"),
        package("ubuntu", morning, "five", "1"),
        package("ubuntu", today, "six", "1"),
    ];
    assert_eq!(packages, expected);
    assert!(line(&report, "one", "2").starts_with("exact "));
    assert!(line(&report, "two", "2").starts_with("later 3 "));
    assert!(line(&report, "three", "1").starts_with("exact "));
    assert_eq!(line(&report, "four", "1"), "gap unknown_name");
    assert!(line(&report, "five", "1").starts_with("exact "));
    assert!(line(&report, "six", "1").starts_with("exact "));
}

#[test]
fn the_months_and_the_states_have_a_limit() {
    let (archives, root) = (Archives::default(), Folder::new());
    archives.noble(TIME, &[]);
    let run = |packages: &[&str]| {
        let report = archives.run(&root.0, &request("ubuntu 24.04", packages));
        let requests = archives.requests();
        let moments = moments(&requests).into_iter().map(str::to_owned);
        (report.unwrap(), moments.collect::<Vec<_>>())
    };
    let (report, asked) = run(&["one amd64 1 -"]);
    let mut expected = months();
    expected.insert(0, TIME.to_owned());
    assert_eq!(asked, expected);
    assert_eq!(line(&report, "one", "1"), "gap unknown_name");

    let days: Vec<String> = (0..70)
        .map(|n| format!("p{n} amd64 1 2026{:02}{:02}", n / 28 + 1, n % 28 + 1))
        .collect();
    let days: Vec<&str> = days.iter().map(String::as_str).collect();
    let (report, asked) = run(&days);
    assert_eq!(asked.len(), 64);
    assert_eq!(report.matches(" gap search_limit\n").count(), 70);
}

#[test]
fn a_version_of_sid_never_takes_the_place_of_another() {
    let (archives, root) = (Archives::default(), Folder::new());
    let old = "20260101T000000Z";
    archives.trixie(TIME, &[("jq", "1.5")]);
    archives.trixie(old, &[]);
    archives.suite(
        known(),
        "debian",
        old,
        "trixie-proposed-updates",
        &[("jq", "1.7")],
    );
    archives.suite(known(), "debian", old, "sid", &[("jq", "1.8")]);
    archives.knows("jq", &[("1.6", old)]);
    let packages = ["jq amd64 1.6 -"];
    let report = archives.run(&root.0, &request("debian 13", &packages));
    assert_eq!(line(&report.unwrap(), "jq", "1.6"), "gap no_version");
}

#[test]
fn a_package_that_the_archive_lost_is_a_gap_and_others_stay() {
    let both = [("bash", "5"), ("curl", "8")];
    for (archive, release) in [("debian", "debian 13"), ("ubuntu", "ubuntu 24.04")] {
        let (archives, root) = (Archives::default(), Folder::new());
        if archive == "debian" {
            archives.trixie(TIME, &both);
            // Only this archive can say when it first had a package.
            archives.knows("bash", &[("5", "20260301T000000Z")]);
        } else {
            archives.noble(TIME, &both);
        }
        archives.remove(&package(archive, TIME, "bash", "5"));
        let packages = ["bash amd64 5 -", "curl amd64 8 -"];
        let report = archives.run(&root.0, &request(release, &packages));
        let report = report.unwrap();
        assert_eq!(line(&report, "bash", "5"), "gap not_in_archive");
        assert!(line(&report, "curl", "8").starts_with("exact "));
    }
}

#[test]
fn a_suite_that_is_not_served_yet_comes_from_an_earlier_state() {
    let (archives, root) = (Archives::default(), Folder::new());
    let (hours, day) = ("20261216T060000Z", "20261215T120000Z");
    archives.trixie(TIME, &[("bash", "6")]);
    archives.remove(&trixie(TIME, true)[1]);
    archives.suite(known(), "debian", hours, "trixie", &[("bash", "5")]);
    let security = "trixie-security";
    archives.remove(&nothing(TIME)[2]);
    archives.suite(known(), "debian-security", day, security, &[("curl", "8")]);
    let packages = ["bash amd64 5 -", "curl amd64 8 -"];
    let report = archives.run(&root.0, &request("debian 13", &packages));
    let report = report.unwrap();
    let suites: Vec<&str> = report
        .lines()
        .filter_map(|line| line.strip_prefix("suite "))
        .collect();
    let expected = [
        format!("debian {TIME} trixie skipped not_found"),
        format!("debian {hours} trixie used"),
        format!("debian {TIME} trixie-updates used"),
        format!("debian-security {TIME} {security} skipped not_found"),
        format!("debian-security {hours} {security} skipped not_found"),
        format!("debian-security {day} {security} used"),
    ];
    assert_eq!(suites, expected);
    let bash = on_shelf("debian", hours, "bash", "5");
    assert_eq!(line(&report, "bash", "5"), format!("exact {bash}"));
    let curl = on_shelf("debian-security", day, "curl", "8");
    assert_eq!(line(&report, "curl", "8"), format!("exact {curl}"));
}

#[test]
fn a_new_file_that_is_not_served_yet_is_no_lasting_gap() {
    let new = "20261216T113000Z";
    let list = format!("/archive/debian/{new}/dists/trixie/InRelease");
    // The package itself, and the list of the state that first had it.
    for (version, missing, later) in [
        (
            "5",
            package("debian", TIME, "bash", "5"),
            "gap not_in_archive",
        ),
        ("4", list, "later 5 "),
    ] {
        let (archives, root) = (Archives::default(), Folder::new());
        archives.trixie(new, &[("bash", "4")]);
        archives.trixie(TIME, &[("bash", "5")]);
        archives.knows("bash", &[(version, new)]);
        let reply = archives.replies.borrow_mut().remove(&missing).unwrap();
        let request = request("debian 13", &[&format!("bash amd64 {version} -")]);
        let error = archives.run(&root.0, &request).unwrap_err();
        assert!(error.contains("does not serve it yet"), "{error}");

        // A day later, a file that is still missing is lost.
        let old = Folder::new();
        archives.now.set(Moment::parse("20261217T113000Z").unwrap());
        let report = archives.run(&old.0, &request).unwrap();
        assert!(
            line(&report, "bash", version).starts_with(later),
            "{report}"
        );

        archives.replies.borrow_mut().insert(missing, reply);
        let report = archives.run(&root.0, &request).unwrap();
        assert!(line(&report, "bash", version).starts_with("exact "));
    }
}

#[test]
fn every_part_and_architecture_of_a_suite_is_searched() {
    let (archives, root) = (Archives::default(), Folder::new());
    let of = |suite: &str, i386: &[(&str, &str)], universe: &[(&str, &str)]| {
        let parts = [
            ("main", "amd64", &[][..]),
            ("main", "i386", i386),
            ("universe", "amd64", universe),
        ];
        archives.suite_of_parts(known(), "ubuntu", TIME, suite, &parts);
    };
    of("noble", &[("libc6", "2")], &[("redis", "7")]);
    of("noble-updates", &[], &[]);
    of("noble-security", &[], &[]);
    let packages = ["libc6 i386 2 -", "redis amd64 7 -"];
    let report = archives.run(&root.0, &request("ubuntu 24.04", &packages));
    let report = report.unwrap();
    assert!(report.contains("package libc6 i386 2 exact "), "{report}");
    assert!(line(&report, "redis", "7").starts_with("exact "));
}

#[test]
fn a_request_that_breaks_twice_is_sent_again() {
    let (archives, root) = (Archives::default(), Folder::new());
    archives.trixie(TIME, &[("bash", "5")]);
    for path in [
        format!("/archive/debian/{TIME}/dists/trixie/InRelease"),
        package("debian", TIME, "bash", "5"),
    ] {
        let mut replies = archives.replies.borrow_mut();
        let Some(Reply::Body(body)) = replies.remove(&path) else {
            panic!("{path}");
        };
        replies.insert(path, Reply::Later(2, body));
    }
    let report = archives.run(&root.0, &request("debian 13", &["bash amd64 5 -"]));
    assert!(line(&report.unwrap(), "bash", "5").starts_with("exact "));
}

/// The files of a shelf below `folder`, by their path.
fn files(folder: &Path) -> Vec<String> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            let below = files(&entry.path());
            paths.extend(below.iter().map(|path| format!("{name}/{path}")));
        } else {
            paths.push(name);
        }
    }
    paths.sort();
    paths
}

/// What a test does to the archives before the run.
type Change<'a> = &'a dyn Fn(&Archives);

#[test]
fn a_wrong_answer_ends_the_run_without_a_report() {
    let inrelease = |suite: &str| format!("/archive/debian/{TIME}/dists/{suite}/InRelease");
    let text = |archives: &Archives, path: &str| match &archives.replies.borrow()[path] {
        Reply::Body(body) => String::from_utf8(body.clone()).unwrap(),
        Reply::Cut(_) | Reply::Later(..) => unreachable!(),
    };
    let bash = package("debian", TIME, "bash", "5");
    let changes: [(&str, Change); 6] = [
        ("not the signed one", &|a| a.set(&bash, deb("bash", "6"))),
        ("does not have it", &|a| a.remove(&inrelease("trixie"))),
        ("no built-in key", &|a| {
            a.suite(unknown(), "debian", TIME, "trixie", &[("bash", "5")]);
        }),
        ("signature", &|a| {
            let list = text(a, &inrelease("trixie")).replace("Test", "Best");
            a.set(&inrelease("trixie"), list);
        }),
        ("another suite", &|a| {
            let list = text(a, &inrelease("trixie-updates"));
            a.set(&inrelease("trixie"), list);
        }),
        ("not the signed one", &|a| {
            let path = inrelease("trixie").replace("InRelease", "main/binary-amd64/Packages.xz");
            a.set(&path, "another list");
        }),
    ];
    for (why, change) in changes {
        let (archives, root) = (Archives::default(), Folder::new());
        archives.trixie(TIME, &[("bash", "5")]);
        change(&archives);
        // The shelf was whole for another request before.
        archives.set("/mr/binary/bash/", r#"{"result":[]}"#);
        fs::create_dir(root.0.join("c-1")).unwrap();
        fs::write(root.0.join("c-1/request"), "old").unwrap();
        fs::write(root.0.join("c-1/report"), "old").unwrap();
        let packages = ["bash amd64 5 -"];
        let error = archives.run(&root.0, &request("debian 13", &packages));
        let error = error.unwrap_err();
        assert!(error.contains(why), "{error}");
        let files = files(&root.0.join("c-1"));
        let bad =
            |path: &String| path == "report" || path.ends_with(".part") || path.ends_with(".deb");
        assert!(!files.iter().any(bad), "{files:?}");
    }
}

#[test]
fn a_second_run_goes_on_from_the_files_of_the_first() {
    let (archives, root) = (Archives::default(), Folder::new());
    archives.trixie(TIME, &[("bash", "5"), ("curl", "8")]);
    let (bash, curl) = (
        package("debian", TIME, "bash", "5"),
        package("debian", TIME, "curl", "8"),
    );
    let whole = deb("curl", "8");
    let cut = Reply::Cut(whole.clone());
    archives.replies.borrow_mut().insert(curl.clone(), cut);
    let request = request("debian 13", &["bash amd64 5 -", "curl amd64 8 -"]);
    assert!(archives.run(&root.0, &request).unwrap_err().contains("cut"));
    let shelf = root.0.join("c-1");
    assert!(!shelf.join("report").exists());
    assert_eq!(archives.requests().last(), Some(&curl));

    // A killed run leaves a file without its name, and one can be damaged.
    let file = |name: &str, version: &str| {
        let path = pool(name, version);
        shelf.join(format!("debian/{TIME}/{path}"))
    };
    fs::write(format!("{}.part", file("curl", "8").display()), "x").unwrap();
    // The security suite has the list of another suite, as a second name of the file.
    let all = files(&shelf);
    let linked = all
        .iter()
        .find(|path| path.starts_with("debian-security/") && path.contains("/by-hash/"));
    let linked = shelf.join(format!("{}.part", linked.unwrap()));
    fs::write(linked, "x").unwrap();
    let damaged = vec![b'x'; deb("bash", "5").len()];
    fs::write(file("bash", "5"), damaged).unwrap();
    archives.set(&curl, whole.clone());
    let report = archives.run(&root.0, &request).unwrap();
    let mut expected = nothing(TIME);
    expected.extend([bash, curl]);
    assert_eq!(archives.requests(), expected);
    assert_eq!(fs::read(file("curl", "8")).unwrap(), whole);
    assert_eq!(fs::read(file("bash", "5")).unwrap(), deb("bash", "5"));
    assert!(!files(&shelf).iter().any(|path| path.ends_with(".part")));

    // The shelf is whole now, so the same request asks nobody.
    assert_eq!(archives.run(&root.0, &request), Ok(report.clone()));
    assert!(archives.requests().is_empty());
    assert_eq!(fs::read_to_string(shelf.join("report")).unwrap(), report);
}

#[test]
fn no_file_of_another_request_stays() {
    let first = request("debian 13", &["bash amd64 5 -"]);
    let second = request("debian 13", &["curl amd64 8 -"]);
    let (archives, fresh) = (Archives::default(), Folder::new());
    archives.trixie(TIME, &[("bash", "5"), ("curl", "8")]);
    archives.run(&fresh.0, &second).unwrap();
    let expected = files(&fresh.0.join("c-1"));

    // Where a run for the second request can be cut short: after the report is gone, while the files
    // go, after they are gone, and while the new request is written.
    let list = format!("debian/{TIME}/dists");
    let states: [&dyn Fn(&Path); 5] = [
        &|_| {},
        &|shelf| fs::remove_file(shelf.join("report")).unwrap(),
        &|shelf| {
            fs::remove_file(shelf.join("report")).unwrap();
            fs::remove_dir_all(shelf.join(&list)).unwrap();
        },
        &|shelf| {
            fs::remove_dir_all(shelf).unwrap();
            fs::create_dir(shelf).unwrap();
        },
        &|shelf| {
            fs::remove_dir_all(shelf).unwrap();
            fs::create_dir(shelf).unwrap();
            fs::write(shelf.join("request.part"), &second[..30]).unwrap();
        },
    ];
    for (n, state) in states.iter().enumerate() {
        let root = Folder::new();
        archives.run(&root.0, &first).unwrap();
        state(&root.0.join("c-1"));
        let report = archives.run(&root.0, &second).unwrap();
        assert!(line(&report, "curl", "8").starts_with("exact "));
        assert_eq!(files(&root.0.join("c-1")), expected, "state {n}");
    }
}

#[test]
fn an_emptying_that_is_cut_short_leaves_the_request_and_no_report() {
    let (archives, root) = (Archives::default(), Folder::new());
    let shelf = root.0.join("c-1");
    let set_mode = |mode: u32| {
        for n in 0..8 {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(shelf.join(format!("old-{n}")), mode).unwrap();
        }
    };
    for next in [
        request("debian 13", &[]),
        "seawall-copy-fetch 1\nremove c-1\nend\n".to_owned(),
    ] {
        // A folder that nobody can empty ends the run. There are many, so that one of them comes
        // before the report in any order.
        for n in 0..8 {
            fs::create_dir_all(shelf.join(format!("old-{n}/file"))).unwrap();
        }
        fs::write(shelf.join("request"), "old").unwrap();
        fs::write(shelf.join("report"), "old").unwrap();
        set_mode(0o500);
        let error = archives.run(&root.0, &next);
        set_mode(0o700);
        assert!(error.unwrap_err().contains("an old file"));
        assert!(!shelf.join("report").exists());
        assert_eq!(fs::read_to_string(shelf.join("request")).unwrap(), "old");
    }
}

#[test]
fn a_removal_takes_one_shelf_and_can_be_repeated() {
    let (archives, root) = (Archives::default(), Folder::new());
    archives.trixie(TIME, &[("bash", "5")]);
    let first = request("debian 13", &["bash amd64 5 -"]);
    let second = first.replace("c-1", "c-2");
    archives.run(&root.0, &first).unwrap();
    archives.run(&root.0, &second).unwrap();
    let kept = files(&root.0.join("c-2"));
    archives.requests();
    for _ in 0..2 {
        let answer = archives.run(&root.0, "seawall-copy-fetch 1\nremove c-1\nend\n");
        let expected = "seawall-copy-fetch 1\ncopy c-1\nremoved\nend\n";
        assert_eq!(answer.as_deref(), Ok(expected));
        assert!(!root.0.join("c-1").exists());
    }
    assert_eq!(files(&root.0.join("c-2")), kept);
    assert!(archives.requests().is_empty());
}

#[test]
fn a_second_run_at_the_same_time_is_refused() {
    let (archives, root) = (Archives::default(), Folder::new());
    let request = request("debian 13", &[]);
    let held = Shelves::open(&root.0).unwrap();
    assert_eq!(archives.run(&root.0, &request), Err("busy".to_owned()));
    assert_eq!(files(&root.0), ["lock"]);
    drop(held);
    assert!(archives.run(&root.0, &request).is_ok());
}

#[test]
fn a_run_folder_with_another_socket_stops_the_start() {
    let run = Folder::new();
    let has = |name: &str| fs::create_dir_all(run.0.join(name)).unwrap();
    assert_eq!(sandbox::check(&run.0), Ok(()));
    has("systemd/incoming");
    assert_eq!(sandbox::check(&run.0), Ok(()));
    has("systemd/private");
    assert!(sandbox::check(&run.0).is_err());
    fs::remove_dir(run.0.join("systemd/private")).unwrap();
    has("dbus");
    assert!(sandbox::check(&run.0).is_err());
    assert!(sandbox::check(&run.0.join("missing")).is_err());
}
