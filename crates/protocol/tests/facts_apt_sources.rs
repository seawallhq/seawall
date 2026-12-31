//! The argument of `apt_sources`, and the parsers of the facts on
//! recorded outputs and on inline cases.

use crate::common;

use protocol::facts::Fact;
use protocol::parse::ParseError;
use protocol::parse::apt_sources::{Format, apt_sources, apt_sources_unsigned, source_format};

use common::{
    TOKEN, cuts, fixture, fixture_names, holds_no_secret, takes_no_argument, value_or_error,
};

#[test]
fn arguments() {
    takes_no_argument(Fact::AptSources);
    takes_no_argument(Fact::AptSourcesUnsigned);
}

fn one_line(text: &str) -> Result<String, ParseError> {
    apt_sources(&[(Format::OneLine, text.to_string())])
}

fn deb822(text: &str) -> Result<String, ParseError> {
    apt_sources(&[(Format::Deb822, text.to_string())])
}

fn unsigned(format: Format, text: &str) -> Result<String, ParseError> {
    apt_sources_unsigned(&[(format, text.to_string())])
}

/// The value of a recorded or made file, by the ending of its name.
fn source_file(name: &str) -> (Format, String) {
    (source_format(name).unwrap(), fixture("apt_sources", name))
}

#[test]
fn apt_sources_of_the_releases() {
    let jammy: Vec<String> = [
        "jammy main,restricted",
        "jammy-updates main,restricted",
        "jammy universe",
        "jammy-updates universe",
        "jammy multiverse",
        "jammy-updates multiverse",
        "jammy-backports main,restricted,universe,multiverse",
        "jammy-security main,restricted",
        "jammy-security universe",
        "jammy-security multiverse",
    ]
    .iter()
    .map(|rest| format!("deb http://ports.ubuntu.com/ubuntu-ports/ {rest}"))
    .collect();
    let noble: Vec<String> = [
        "noble",
        "noble-updates",
        "noble-backports",
        "noble-security",
    ]
    .iter()
    .map(|suite| {
        format!(
            "deb http://ports.ubuntu.com/ubuntu-ports/ {suite} main,universe,restricted,multiverse"
        )
    })
    .collect();
    let debian = |suite: &str| {
        vec![
            format!("deb http://deb.debian.org/debian {suite} main"),
            format!("deb http://deb.debian.org/debian {suite}-updates main"),
            format!("deb http://deb.debian.org/debian-security {suite}-security main"),
        ]
    };
    for (names, want) in [
        (&["debian-12.debian.sources"][..], debian("bookworm")),
        (&["debian-13.debian.sources"], debian("trixie")),
        (&["ubuntu-22.04.sources.list"], jammy),
        (
            &["ubuntu-24.04.sources.list", "ubuntu-24.04.ubuntu.sources"],
            noble,
        ),
    ] {
        let files: Vec<_> = names.iter().map(|name| source_file(name)).collect();
        let value = apt_sources(&files).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{names:?}");
        assert!(Fact::AptSources.can_print(&value), "{names:?}");
    }
    assert_eq!(
        one_line(&fixture("apt_sources", "ubuntu-24.04.sources.list")).unwrap(),
        "none"
    );
}

/// The files keep their order, and one source in two files gives two lines.
#[test]
fn apt_sources_keeps_the_order_of_the_files() {
    let b = (Format::OneLine, "deb http://b.example x main\n".to_string());
    let a = (Format::OneLine, "deb http://a.example x main\n".to_string());
    let value = apt_sources(&[b.clone(), a, b]).unwrap();
    assert_eq!(
        value,
        "deb http://b.example x main\ndeb http://a.example x main\ndeb http://b.example x main"
    );
    assert!(Fact::AptSources.can_print(&value));
    assert_eq!(apt_sources(&[]).unwrap(), "none");
}

/// The made files, each with the sources that `apt-get indextargets` printed for it, without their
/// secrets.
#[test]
fn apt_sources_of_the_made_files() {
    for (name, want) in [
        (
            "made.options.list",
            &[
                "deb http://deb.debian.org/options trixie main",
                "deb http://deb.debian.org/tabs trixie main,contrib",
                r"deb-src http://deb.debian.org/a\040path trixie main",
                r"deb cdrom:[Debian\040GNU/Linux\04012\040_Bookworm_]/ bookworm main",
                "deb http://deb.debian.org/flat ./ -",
                "deb http://deb.debian.org/$(ARCH) $(ARCH)/ -",
                r"deb http://deb.debian.org/comma trixie a\054b,main",
            ][..],
        ),
        (
            "made.crlf.list",
            &[
                "deb http://deb.debian.org/crlf trixie main,contrib",
                "deb http://deb.debian.org/crlf-flat ./ -",
            ],
        ),
        (
            "made.credentials.list",
            &[
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://*** trixie main",
                "deb mirror+http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
            ],
        ),
        (
            "made.credentials.sources",
            &[
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
                "deb http://***@deb.example.org/*** trixie main",
            ],
        ),
        (
            "made.entries.sources",
            &[
                "deb http://deb.debian.org/a trixie main,contrib",
                "deb http://deb.debian.org/a trixie-updates main,contrib",
                "deb http://deb.debian.org/b trixie main,contrib",
                "deb http://deb.debian.org/b trixie-updates main,contrib",
                "deb-src http://deb.debian.org/a trixie main,contrib",
                "deb-src http://deb.debian.org/a trixie-updates main,contrib",
                "deb-src http://deb.debian.org/b trixie main,contrib",
                "deb-src http://deb.debian.org/b trixie-updates main,contrib",
                "deb http://deb.debian.org/last ./ -",
                r"deb http://deb.debian.org/after-cr trixie a\054b,main",
            ],
        ),
    ] {
        let value = apt_sources(&[source_file(name)]).unwrap();
        assert_eq!(value.split('\n').collect::<Vec<_>>(), want, "{name}");
        assert!(Fact::AptSources.can_print(&value), "{name}");
    }
}

const SOURCE_FORM: ParseError = ParseError("an apt source has an unexpected form");

const SOURCE_TYPE: ParseError = ParseError("an apt source has an unknown type");

const SOURCE_CREDENTIALS: ParseError =
    ParseError("an apt source has a user or password in an unexpected place");

#[test]
fn apt_sources_one_line_rules() {
    for (line, uri) in [
        (
            "deb [] http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb [a=b]  http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        // apt refuses this value of the option, which the parser does not check.
        (
            "deb [signed-by=k] http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb [ a=b c=\"d ] e\" ] http://deb.debian.org/d x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb http://deb.debian.org/%zz%4 x main",
            "http://deb.debian.org/%zz%4",
        ),
        (
            "deb\u{b}http://deb.debian.org/d\u{c}x main",
            "http://deb.debian.org/d",
        ),
        (
            "deb http://deb.debian.org/%C3%A9 x main",
            r"http://deb.debian.org/\303\251",
        ),
    ] {
        assert_eq!(
            one_line(line).unwrap(),
            format!("deb {uri} x main"),
            "{line}"
        );
    }
    for (line, want) in [
        ("deb", SOURCE_FORM),
        ("rpm http://h.example/d x main", SOURCE_TYPE),
        ("DEB http://h.example/d x main", SOURCE_TYPE),
        ("Types: deb", SOURCE_TYPE),
        ("deb h.example/d x main", SOURCE_FORM),
        ("deb http://h.example/d", SOURCE_FORM),
        ("deb http://h.example/d#x x main", SOURCE_FORM),
        ("deb http://h.example/d x", SOURCE_FORM),
        ("deb http://h.example/d ./ main", SOURCE_FORM),
        ("deb \"http://h.example/d x main", SOURCE_FORM),
        ("deb [a=b http://h.example/d x main", SOURCE_FORM),
        ("deb [a=b]http://h.example/d x main", SOURCE_FORM),
        ("deb [arch] http://h.example/d x main", SOURCE_FORM),
        ("deb [a=] http://h.example/d x main", SOURCE_FORM),
        ("deb [=abc] http://h.example/d x main", SOURCE_FORM),
        ("deb [a=b%5D http://h.example/d x main]", SOURCE_FORM),
        // Stricter than apt.
        ("deb :x x main", SOURCE_FORM),
        ("deb http:h.example/d x main", SOURCE_FORM),
        ("deb http:/h.example/d x main", SOURCE_FORM),
        ("deb mirror+http:h.example/d x main", SOURCE_FORM),
        ("deb File:/srv/repo x main", SOURCE_FORM),
        ("deb a_b://h.example/d x main", SOURCE_FORM),
        ("deb a!b://h.example/d x main", SOURCE_FORM),
        ("deb http://h.example/d \"\" main", SOURCE_FORM),
        ("deb http://h.example/d x \"\"", SOURCE_FORM),
        ("deb http://h.example/d x main \"y", SOURCE_FORM),
        ("deb http://h.example/d x main [y", SOURCE_FORM),
        ("deb http://h.example/d x main\0", SOURCE_FORM),
    ] {
        assert_eq!(one_line(line), Err(want), "{line:?}");
    }
}

#[test]
fn apt_sources_deb822_rules() {
    let entry = |first: &str| {
        format!("{first}\nTypes: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n")
    };
    let one = "deb http://h.example/*** x main";
    for off in [
        "no",
        "No",
        "FALSE",
        "off",
        "without",
        "disable",
        "0",
        "00",
        "+0",
        "-0",
        "0x0",
        "+0x0",
        "-0X00",
        "0000000000000000000000000000000000000000",
    ] {
        assert_eq!(
            deb822(&entry(&format!("Enabled: {off}"))).unwrap(),
            "none",
            "{off}"
        );
    }
    for on in [
        "yes", "maybe", "1", "+1", "-1", "no no", "", "+", "-", "++0", "-no", "0b0 0b0", "2 2",
    ] {
        assert_eq!(
            deb822(&entry(&format!("Enabled: {on}"))).unwrap(),
            one,
            "{on}"
        );
    }
    // Stricter than apt, which turns the entry off for some of these words, on all releases or on
    // some, and leaves it on for the others, such as `2`.
    for refused in [
        "2",
        "01",
        "1x",
        "0a",
        "0x",
        "0x1",
        "0b",
        "0b1",
        "0b00x",
        "0b0",
        "0B0",
        "-0b00",
        "+0b0",
        "0b100000000000000000000000000000000",
        "4294967296",
        "-4294967296",
        "0x100000000",
        "040000000000",
        "-99999999999999999999",
        "99999999999999999999",
    ] {
        assert_eq!(
            deb822(&entry(&format!("Enabled: {refused}"))),
            Err(SOURCE_FORM),
            "{refused}"
        );
    }
    for (text, want) in [
        ("", Ok("none")),
        ("# only\n\n# comments\n", Ok("none")),
        ("Types: deb\nEnabled: no\n", Ok("none")),
        ("Types:\nSuites: x\n", Ok("none")),
        ("Types: rpm\nEnabled: no\n", Err(SOURCE_TYPE)),
        (
            "Types: deb rpm\nURIs: http://h.example/d\nSuites: ./\n",
            Err(SOURCE_TYPE),
        ),
        (
            "URIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: ./ x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: h.example/d\nSuites: ./\n",
            Err(SOURCE_FORM),
        ),
        ("Types: deb\nEnabled: no\nx\n", Err(SOURCE_FORM)),
        // apt refuses this value of the option, which the parser does not check.
        (
            "Types: deb\nSigned-By: k\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Ok(one),
        ),
        // A line of carriage returns ends an entry.
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n\r\r\nEnabled: no\nTypes: deb\n",
            Ok(one),
        ),
        // Stricter than apt. In the first entry apt reads `\rEnabled` as an unknown field and uses the
        // source. In the second it reads `Enabled`, and in the third one more component.
        (
            "\rEnabled: no\nTypes: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\n\rEnabled: no\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n\rcontrib\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n\r \nTypes: deb\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: :x\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        // Stricter than apt, which joins the line with the next field and uses the source. In the
        // second entry that field is `Enabled: no`.
        (
            "Types: deb\nnote\nX-Foo: y\nURIs: http://h.example/d\nSuites: x\nComponents: main\n",
            Err(SOURCE_FORM),
        ),
        (
            "Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\nnote\nEnabled: no\n",
            Err(SOURCE_FORM),
        ),
        ("Types: deb\0\n", Err(SOURCE_FORM)),
        // A one-line entry in a file of the other form.
        ("deb http://h.example/d x main\nx\n", Err(SOURCE_FORM)),
    ] {
        assert_eq!(deb822(text), want.map(str::to_string), "{text:?}");
    }
}

const SOURCE_OPTION: ParseError = ParseError("an option of an apt source is no plain yes or no");

/// What apt 2.4 to 3.0 do with an unsigned repository decides each row but those of `Allow-Insecure`,
/// which apt ignores in this form, and those with an error, which apt takes for a yes or a no.
#[test]
fn the_options_that_turn_signatures_off() {
    let source = "deb http://h.example/*** x main";
    let trusted = format!("trusted {source}");
    let insecure = format!("allow-insecure {source}");
    let both = format!("{trusted}\n{insecure}");
    let none = "none".to_string();
    for (options, want) in [
        ("", Ok(&none)),
        ("[trusted=yes]", Ok(&trusted)),
        ("[allow-insecure=yes]", Ok(&insecure)),
        ("[ allow-insecure=1 arch=amd64 trusted=ON ]", Ok(&both)),
        ("[\"trusted\"=%79es]", Ok(&trusted)),
        ("[trusted=no allow-insecure=0]", Ok(&none)),
        // The last one counts.
        ("[trusted=no trusted=yes]", Ok(&trusted)),
        ("[trusted=yes trusted=no]", Ok(&none)),
        // apt knows the names in lower case only.
        ("[Trusted=yes Allow-Insecure=yes]", Ok(&none)),
        ("[trusted=01]", Err(SOURCE_OPTION)),
        ("[trusted=maybe]", Err(SOURCE_OPTION)),
        ("[allow-insecure=2]", Err(SOURCE_OPTION)),
        ("[trusted=\"yes no\"]", Err(SOURCE_OPTION)),
    ] {
        let line = format!("deb {options} http://h.example/d x main");
        let got = unsigned(Format::OneLine, &line);
        assert_eq!(got.as_ref(), want.as_ref().copied(), "{line}");
        assert_eq!(one_line(&line).as_deref(), Ok(source), "{line}");
        let off = unsigned(Format::OneLine, &format!("# {line}"));
        assert_eq!(off.as_ref(), Ok(&none), "{line}");
    }
    for (fields, want) in [
        ("", Ok(&none)),
        ("Trusted: yes\n", Ok(&trusted)),
        ("trusted: YES\n", Ok(&trusted)),
        ("Trusted:\n yes\n", Ok(&trusted)),
        ("Allow-Insecure: yes\nTrusted: 1\n", Ok(&both)),
        ("Trusted: no\nAllow-Insecure: off\n", Ok(&none)),
        ("Trusted:\n", Ok(&none)),
        ("Trusted: no\nTrusted: yes\n", Ok(&trusted)),
        ("Trusted: yes\nTrusted: no\n", Ok(&none)),
        ("Trusted: 01\n", Err(SOURCE_OPTION)),
        ("Trusted: yes no\n", Err(SOURCE_OPTION)),
        ("Allow-Insecure: maybe\n", Err(SOURCE_OPTION)),
    ] {
        let entry =
            format!("{fields}Types: deb\nURIs: http://h.example/d\nSuites: x\nComponents: main\n");
        let got = unsigned(Format::Deb822, &entry);
        assert_eq!(got.as_ref(), want.as_ref().copied(), "{entry}");
        assert_eq!(deb822(&entry).as_deref(), Ok(source), "{entry}");
        let off = unsigned(Format::Deb822, &format!("Enabled: no\n{entry}"));
        assert_eq!(off.as_ref(), Ok(&none), "{entry}");
    }
    // One line per type, URI and suite, with the option on each.
    let entry = "Trusted: yes\nTypes: deb deb-src\nURIs: file:/srv/repo\nSuites: ./\n";
    let value = unsigned(Format::Deb822, entry).unwrap();
    assert_eq!(
        value,
        "trusted deb file:/srv/repo ./ -\ntrusted deb-src file:/srv/repo ./ -"
    );
    for value in [value, both] {
        assert!(Fact::AptSourcesUnsigned.can_print(&value), "{value}");
    }
}

#[test]
fn apt_sources_prints_no_credentials() {
    let secret = "s3cret";
    for (uri, want) in [
        ("http://u:s3cret@h.example/d", "http://***@h.example/***"),
        ("http://u:s3cret%40h.example/d", "http://***@h.example/***"),
        ("http://s3cret@h.example", "http://***@h.example"),
        (
            "http://u:s3cret@deb.debian.org/debian",
            "http://***@deb.debian.org/debian",
        ),
        // An `@` after the first `/`, `?` or `#` is in a password or in a path.
        ("http://u:a/s3cret@h.example/d", "http://***"),
        ("http://u:a?s3cret@h.example/d", "http://***"),
        ("http://u:s3cret@h.example/@d", "http://***"),
        ("http://u:s3cret@h.example/%40d", "http://***"),
        ("https://h.example/a@s3cret/d", "https://***"),
        ("https://deb.debian.org/a@s3cret/d", "https://***"),
        ("https://h.example?a@s3cret", "https://***"),
        ("https://u@h.example/a%40s3cret", "https://***"),
        // A token in the path or the query.
        ("https://h.example/s3cret/d", "https://h.example/***"),
        ("https://h.example/d/s3cret/", "https://h.example/***"),
        ("https://h.example/d?t=s3cret", "https://h.example/***"),
        ("https://h.example?t=s3cret", "https://h.example"),
        ("https://h.example/?t=s3cret", "https://h.example/***"),
        (
            "https://deb.debian.org/debian?t=s3cret",
            "https://deb.debian.org/debian",
        ),
        ("https://deb.debian.org?/s3cret", "https://deb.debian.org"),
        (
            "mirror+https://h.example/s3cret",
            "mirror+https://h.example/***",
        ),
        // A text that is no plain host.
        ("https:///s3cret", "https://***"),
        ("https://s3cret!/d", "https://***"),
        ("https://[s3cret]/d", "https://***"),
        ("https://u@h:s3cret/d", "https://***"),
        ("https://$(ARCH)/d", "https://***"),
        ("http://h.example/", "http://h.example/***"),
        ("http://h.example", "http://h.example"),
        ("http://h.example:8080/d", "http://h.example:8080/***"),
        ("http://h.example:/d", "http://h.example:/***"),
        ("http://[::1]:80/d", "http://[::1]:80/***"),
        ("http://h.example/a:b", "http://h.example/***"),
        ("file:/srv/repo", "file:/srv/repo"),
        ("file:///srv/repo", "file:///srv/repo"),
        ("copy:/srv/repo", "copy:/srv/repo"),
        ("store:/srv/repo", "store:/srv/repo"),
        ("mirror+file:/srv/list", "mirror+file:/srv/list"),
        ("mirror+copy:/srv/list", "mirror+copy:/srv/list"),
        ("cdrom:[x]/", "cdrom:[x]/"),
    ] {
        let line = one_line(&format!("deb {uri} x main")).unwrap();
        assert_eq!(line, format!("deb {want} x main"), "{uri}");
        let entry = deb822(&format!("Types: deb\nURIs: {uri}\nSuites: ./\n")).unwrap();
        assert_eq!(entry, format!("deb {want} ./ -"), "{uri}");
        assert!(valid_uri(want), "{want}");
        if uri != want {
            assert!(!valid_uri(uri), "{uri}");
        }
    }
    // A password with a blank splits, and apt itself decodes one in a one-line entry.
    let decoded = one_line("deb http://u:a%20s3cret%2F@h.example/d x main").unwrap();
    assert_eq!(decoded, "deb http://*** x main");
    for text in [
        "deb http://u:s3cret x@h.example/d main",
        "deb http://u:1 s3cret@h.example/d main",
        "deb http://u:1 x s3cret%2540h.example/d",
        "deb http://[s3cret x main",
        "deb u:s3cret@h.example x@y main",
        "deb http:u:s3cret@h.example/d x main",
        "deb http:s3cret x main",
    ] {
        let error = one_line(text).unwrap_err();
        assert!(!format!("{error:?} {error}").contains(secret), "{text}");
    }
    for uris in [
        "http://u:first s3cret:rest@h.example/",
        "http://u:s3cret rest@h.example/",
        "u@s3cret:x",
        // The first part looks like a host with a port, and the rest like one more URI.
        "http://s3cret:1234 ab:cd@h.example/",
        "http://s3cret:1234 ab://cd@h.example/",
        "http://s3cret:1234 ab://cd%40h.example/",
        "http://s3cret file:/x@h.example/",
        "http://a.example/ http://u:s3cret@b.example/",
    ] {
        let error = deb822(&format!("Types: deb\nURIs: {uris}\nSuites: ./\n")).unwrap_err();
        assert!(!format!("{error:?} {error}").contains(secret), "{uris}");
    }
    for (suites, components) in [("s3cret@h x", "main"), ("x", "main s3cret%40h")] {
        let text = format!(
            "Types: deb\nURIs: http://h.example/d\nSuites: {suites}\nComponents: {components}\n"
        );
        assert_eq!(deb822(&text), Err(SOURCE_CREDENTIALS), "{text}");
    }
}

/// The path of a public archive prints, and that of any other host does not.
#[test]
fn apt_sources_prints_the_paths_of_public_archives() {
    for (host, public) in [
        ("deb.debian.org", true),
        ("security.debian.org", true),
        ("archive.debian.org", true),
        ("archive.ubuntu.com", true),
        ("security.ubuntu.com", true),
        ("ports.ubuntu.com", true),
        ("old-releases.ubuntu.com", true),
        ("esm.ubuntu.com", true),
        ("ppa.launchpadcontent.net", true),
        ("pt.archive.ubuntu.com", true),
        ("ftp.pt.debian.org", true),
        ("Deb.Debian.ORG", true),
        ("deb.debian.org:80", true),
        ("private-ppa.launchpadcontent.net", false),
        ("ftp.debian.org", false),
        ("abc.archive.ubuntu.com", false),
        ("1a.archive.ubuntu.com", false),
        (".archive.ubuntu.com", false),
        ("x.pt.archive.ubuntu.com", false),
        ("ftp.x.pt.debian.org", false),
        ("deb.debian.org.example", false),
        ("x-deb.debian.org", false),
        ("deb.debian.org.", false),
        ("ubuntu.com", false),
    ] {
        let path = if public { "/debian/" } else { "/***" };
        assert_eq!(
            one_line(&format!("deb http://{host}/debian/ x main")).unwrap(),
            format!("deb http://{host}{path} x main")
        );
        let field = format!("http://{host}/debian/");
        assert_eq!(valid_uri(&field), public, "{host}");
    }
}

/// apt puts the suite and the components into the path, so they hide what the path hides. A comment
/// can hold the rest of a password.
#[test]
fn apt_sources_prints_no_token_of_a_suite_or_component() {
    let other = "https://h.example";
    let public = "http://deb.debian.org/debian";
    for (uri, words, want) in [
        (other, "s3cret/debian/", "***/ -"),
        (other, "/s3cret/", "***/ -"),
        (other, "$(ARCH)/", "***/ -"),
        (other, "/", "/ -"),
        (other, "./", "./ -"),
        (other, "s3cret/debian main", "*** main"),
        (other, "x?t=s3cret main", "*** main"),
        (other, "x%2Fs3cret main", "*** main"),
        (other, "x s3cret/main main", "x ***,main"),
        (other, "x main?s3cret", "x ***"),
        (other, "a-1_b.c+d~e main", "a-1_b.c+d~e main"),
        (public, "a/b/ ", "a/b/ -"),
        (public, "x/updates main/debug", "x/updates main/debug"),
        (public, "x?t=s3cret main", "*** main"),
        (public, "x?t=s3cret/", "***/ -"),
        (public, "x main?t=s3cret", "x ***"),
        ("file:/srv/repo", "a/b?c/ ", "a/b?c/ -"),
    ] {
        let (suite, components) = words.split_once(' ').unwrap_or((words, ""));
        let line = one_line(&format!("deb {uri} {suite} {components}")).unwrap();
        let line = line.split_once(' ').unwrap().1;
        assert_eq!(line, format!("{uri} {want}"), "{words}");
        let entry = deb822(&format!(
            "Types: deb\nURIs: {uri}\nSuites: {suite}\nComponents: {components}\n"
        ))
        .unwrap();
        assert_eq!(entry, format!("deb {uri} {want}"), "{words}");
        assert!(Fact::AptSources.can_print(&entry), "{entry}");
    }
    for (uri, suite, components, valid) in [
        (other, "a/b", "main", false),
        (other, "a/", "-", false),
        (other, "x", "a/b", false),
        (other, "x", "main,a/b", false),
        ("https://***", "a/", "-", false),
        ("https://***@h.example", "a/", "-", false),
        (public, "x?a", "main", false),
        (public, "x", "main#a", false),
        ("http://***@deb.debian.org", "a/", "-", true),
        ("file:/srv", "a/", "-", true),
        (other, "x", "-", true),
        (public, "x@T0KEN", "main", false),
        (public, "x", "a%40b", false),
        ("file:/srv", "s3cret@h", "main", false),
        ("file:/srv", "x", "main,s@h", false),
        (other, "./", "main", false),
        (other, "***/", "main", false),
        (public, "x/", "main", false),
    ] {
        let line = format!("deb {uri} {suite} {components}");
        assert_eq!(Fact::AptSources.can_print(&line), valid, "{line}");
    }
    // The URIs of one entry have their own rules.
    assert_eq!(
        deb822(&format!(
            "Types: deb\nURIs: {other} {public}\nSuites: a/b/\n"
        ))
        .unwrap(),
        format!("deb {other} ***/ -\ndeb {public} a/b/ -")
    );
    for line in [
        "deb https://u:12 x two#s3cret@h.example/d x main",
        "deb https://u:12 x two #s3cret@h.example/d x main",
        "deb https://u:12 x two # s3cret%40h.example/d x main",
        "deb https://h.example x two#s3cret@h.example/d x main",
        "deb https://h.example/d x two#s3cret@h.example/d x main",
        "deb https://u!v:12 x two #s3cret@h.example/d x main",
        "deb https://u:12?a/b x two #s3cret@h.example/d x main",
        "deb https://u:p@h.example x two #s3cret@h.example/d x main",
    ] {
        assert_eq!(one_line(line), Err(SOURCE_CREDENTIALS), "{line}");
    }
    for line in [
        format!("deb {public} x main # ask a@h.example"),
        format!("deb {public} x main#ask a@h.example"),
        "deb file:/srv/repo x main#ask a@h.example".to_string(),
        format!("deb {other} x main # ask a@h.example"),
        format!("deb {other} x main\t#ask a%40h.example"),
        format!("deb {other}/debian x main # ask a@h.example"),
        format!("deb {other}:8080/debian x main # ask a@h.example"),
        "deb https://[::1] x main # ask a@h.example".to_string(),
        format!("deb {other} x main # a comment"),
        format!("deb {other}:8080 x main# a comment"),
        "# deb https://u:s3cret@h.example x main".to_string(),
    ] {
        assert!(!one_line(&line).unwrap().contains('@'), "{line}");
    }
}

/// The bytes of a printed word: each `\ooo` is one byte, and any other text stands for itself.
fn unescaped(word: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = word;
    while let Some(c) = rest.chars().next() {
        let octal = rest.get(1..4).filter(|_| c == '\\');
        let (byte, read) = match octal.and_then(|digits| u8::from_str_radix(digits, 8).ok()) {
            Some(byte) => (byte, 4),
            None => (u8::try_from(c).unwrap(), 1),
        };
        bytes.push(byte);
        rest = &rest[read..];
    }
    bytes
}

/// A one-line entry whose words are these bytes: apt decodes each `%xx`, and `""` is an empty word.
fn encoded_entry(uri: &str, suite: &str, components: &str) -> String {
    let encoded = |word: &str| -> String {
        let bytes = unescaped(word);
        let encoded: String = bytes.iter().map(|byte| format!("%{byte:02x}")).collect();
        format!(" \"\"{encoded}")
    };
    let mut entry = format!("deb{}{}", encoded(uri), encoded(suite));
    // Behind a suite that is a path, `-` says that there is no component.
    if !(components == "-" && suite.ends_with('/')) {
        entry.extend(components.split(',').map(encoded));
    }
    entry
}

/// The form of the fact accepts exactly the lines that the parser prints. The entry of the words of
/// a line gives that line when the line is valid, and an error or another line when it is not.
#[test]
fn apt_sources_form_is_what_the_parser_prints() {
    let uris = [
        "https://h.example",
        "https://h.example/",
        "https://h.example/***",
        "https://h.example/a",
        "https://h.example:80",
        "https://h.example:s3cret",
        "https://[::1]:80/***",
        "https://***",
        "https://***/***",
        "https://a!b",
        "https://***@h.example",
        "https://***@h.example/***",
        "https://u@h.example",
        "https://u:p%40h.example/***",
        "https://h.example/***?a",
        "https:h.example",
        "https:///",
        "http://deb.debian.org",
        "http://deb.debian.org/debian",
        "http://***@deb.debian.org/a\\040b",
        "http://deb.debian.org/a b",
        "http://deb.debian.org/a\\141",
        "http://deb.debian.org/a@b",
        "http://deb.debian.org/a?b",
        "http://deb.debian.org:x/a",
        "file:/srv",
        "file:///srv?a#b",
        "file:***@h/d",
        "file:u@h/d",
        "file:u:p",
        "cdrom:[a\\040b]/",
        "store:",
        "a_b://h.example",
        ":x",
        "x",
        "",
    ];
    let words = [
        "x",
        "-",
        "/",
        "./",
        "a/",
        "/a/",
        "***",
        "***/",
        "****",
        "***/a",
        "a/b",
        "a?b",
        "a#b/",
        "a%2fb",
        "a@b",
        "@",
        "a@b/",
        "a%40b",
        "%40/",
        "%4",
        "a~b+c_d.e-1",
        "$(ARCH)/",
        "a\\040b",
        "a\\054b",
        "a\\054b/",
        "a\\100b",
        "a\\141",
        "a\\04",
        "a\\",
        "\\000",
        "\\377/",
        "a b",
        ",",
        "a,b",
        "a,",
        "a,b/",
        "a,***",
        "a,a@b",
        "-,-",
        "a!b",
        "",
    ];
    let (mut valid, mut refused, mut changed) = (0, 0, 0);
    let mut check = |uri: &str, suite: &str, components: &str| {
        let line = format!("deb {uri} {suite} {components}");
        let printed = one_line(&encoded_entry(uri, suite, components));
        let same = printed.as_ref() == Ok(&line);
        assert_eq!(
            Fact::AptSources.can_print(&line),
            same,
            "{line:?}: {printed:?}"
        );
        match printed {
            Ok(_) if same => valid += 1,
            Ok(printed) => {
                assert!(
                    Fact::AptSources.can_print(&printed),
                    "{line:?}: {printed:?}"
                );
                changed += 1;
            }
            Err(_) => refused += 1,
        }
    };
    for uri in uris {
        for suite in words {
            for components in words {
                check(uri, suite, components);
            }
        }
    }
    // Each byte in each field, as itself and as an escape.
    for uri in ["https://h.example", "http://deb.debian.org/d", "file:/srv"] {
        for byte in 0..=u8::MAX {
            let plain = byte.is_ascii().then(|| char::from(byte).to_string());
            for text in [Some(format!("\\{byte:03o}")), plain].into_iter().flatten() {
                check(&format!("{uri}{text}"), "x", "main");
                check(uri, &format!("x{text}"), "main");
                check(uri, &format!("x{text}/"), "-");
                check(uri, "x", &format!("main{text}"));
            }
        }
    }
    assert!(
        valid > 1000 && refused > 1000 && changed > 1000,
        "{valid} {refused} {changed}"
    );
}

#[test]
fn apt_sources_file_names() {
    for (name, want) in [
        ("a.list", Some(Format::OneLine)),
        ("e:f.list", Some(Format::OneLine)),
        ("l_m-n.o.list", Some(Format::OneLine)),
        ("debian.sources", Some(Format::Deb822)),
        ("b.list.save", None),
        (".h.list", None),
        (".list", None),
        ("c d.list", None),
        ("g~.list", None),
        ("h.LIST", None),
        ("i.list.", None),
        ("j+k.list", None),
        ("\u{e9}.sources", None),
        ("list", None),
        ("", None),
    ] {
        assert_eq!(source_format(name), want, "{name:?}");
    }
}

/// An entry of 1 MiB whose types, URIs and suites give over 10^14 lines is refused at the output
/// limit, before the lines are built.
#[test]
fn apt_sources_stops_at_the_output_limit() {
    let third = 1024 * 1024 / 3;
    let types = "deb ".repeat(third / 4);
    let uris = "file: ".repeat(third / 6);
    let suites = "/ ".repeat(third / 2);
    let text = format!("Types: {types}\nURIs: {uris}\nSuites: {suites}\n");
    assert!(types.len() / 4 * (uris.len() / 6) * (suites.len() / 2) > 1_000_000_000);
    assert_eq!(
        deb822(&text),
        Err(ParseError("the value has an unexpected form"))
    );
    // Without an option, not one of these lines is built.
    assert_eq!(unsigned(Format::Deb822, &text).as_deref(), Ok("none"));
}

/// Whether the field of the URI can have this value.
fn valid_uri(uri: &str) -> bool {
    Fact::AptSources.value_form().check_field(2, uri)
}

/// The made files with credentials hold a fake secret.
#[test]
fn no_secret_in_any_output() {
    let outputs = |text: &str| {
        vec![
            format!("{:?}", one_line(text)),
            format!("{:?}", deb822(text)),
            format!("{:?}", unsigned(Format::OneLine, text)),
            format!("{:?}", unsigned(Format::Deb822, text)),
        ]
    };
    holds_no_secret(outputs);
    let names = fixture_names("apt_sources", "");
    assert!(names.iter().any(|n| n.starts_with("made.credentials.")));
    for name in names {
        let text = fixture("apt_sources", &name);
        if name.starts_with("made.credentials.") {
            assert!(text.contains(TOKEN), "apt_sources/{name} holds no {TOKEN}");
        }
        for out in outputs(&text) {
            assert!(!out.contains(TOKEN), "apt_sources/{name}: {out}");
        }
    }
}

#[test]
fn apt_sources_never_panics_on_a_cut_file() {
    for name in fixture_names("apt_sources", "") {
        for cut in cuts(&fixture("apt_sources", &name)) {
            value_or_error(Fact::AptSources, one_line(&cut));
            value_or_error(Fact::AptSources, deb822(&cut));
            for format in [Format::OneLine, Format::Deb822] {
                value_or_error(Fact::AptSourcesUnsigned, unsigned(format, &cut));
            }
        }
    }
}
