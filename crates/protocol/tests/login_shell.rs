//! `shell_settings` on inline login files and on the files that Debian and Ubuntu ship.

use crate::common;

use std::collections::BTreeMap;

use protocol::facts::Fact;
use protocol::parse::login_shell::{Stop, shell_settings};

use common::{fixture, fixture_names};

type Files = BTreeMap<String, String>;

const PROFILE: &str = "/etc/profile";
const BASHRC: &str = "/root/.bashrc";

/// The commands of `/etc/profile` on Ubuntu 24.04 and on Debian 13 for `/etc/profile.d`.
const GLOB: &str = "if [ -d /etc/profile.d ]; then\nfor i in /etc/profile.d/*.sh; do\nif [ -r $i ]; then\n. $i\nfi\ndone\nunset i\nfi";
const RUN_PARTS: &str = "if [ -d /etc/profile.d ]; then\nfor i in $(run-parts --list --regex '^[a-zA-Z0-9_][a-zA-Z0-9._-]*\\.sh$' /etc/profile.d); do\nif [ -r $i ]; then\n. $i\nfi\ndone\nunset i\nfi";
const GAWK: &str = "gawklibpath_append () {\n[ -z \"$AWKLIBPATH\" ] && \\\nAWKLIBPATH=`gawk 'BEGIN {print ENVIRON[\"AWKLIBPATH\"]}'`\nexport AWKLIBPATH=\"$AWKLIBPATH:$*\"\n}";
const HOOK: &str = "case \"$TERM\" in\nxterm*|vte*|gnome*)\nfor _hook in /etc/profile.d/vte*.sh; do : ; done\nif [ -r $_hook ]; then\n. $_hook\nfi\nunset _hook\n;;\nxterm*|rxvt*)\n;;\n*)\n;;\nesac";
const COMPLETION: &str = "if ! shopt -oq posix; then\nif [ -f /usr/share/bash-completion/bash_completion ]; then\n. /usr/share/bash-completion/bash_completion\nelif [ -f /etc/bash_completion ]; then\n. /etc/bash_completion\nfi\nfi";

/// The umask of the system, the umask of root and the `TMOUT` words, such as `022 027 900 readonly`,
/// or the place of the line that is not on the list.
fn settings(files: &[(&str, &str)]) -> String {
    let own = |(path, text): &(&str, &str)| (path.to_string(), text.to_string());
    settings_of(files.iter().map(own).collect())
}

fn settings_of(mut files: Files) -> String {
    match shell_settings(&mut files) {
        Ok(value) => {
            assert!(Fact::ShellSettings.can_print(&value), "{value:?}");
            let words: Vec<&str> = value.split([' ', '\n']).collect();
            [words[1], words[4], words[7], words[8]].join(" ")
        }
        Err(Stop::CannotTell(place)) => place,
    }
}

/// Lines that the reader understands. The words are the umask and the `TMOUT` words.
#[test]
fn plain_lines() {
    for (text, want) in [
        ("", "unset unset not-readonly"),
        ("umask 0027 # umask 022", "027 unset not-readonly"),
        ("umask 7\numask;umask -S", "007 unset not-readonly"),
        ("umask 022; \t umask '027' ;", "027 unset not-readonly"),
        (" \t# umask 022\n\n\"echo\" ", "/etc/profile line 3"),
        ("TMOUT=900", "unset 900 not-readonly"),
        ("export TMOUT=\"0900\"", "unset 900 not-readonly"),
        (
            "TMOUT=900; readonly TMOUT; export TMOUT",
            "unset 900 readonly",
        ),
        ("readonly TMOUT=900\numask 027", "027 900 readonly"),
        ("typeset -xr TMOUT=0", "unset 0 readonly"),
        ("declare -x -r TMOUT=1", "unset 1 readonly"),
        ("readonly TMOUT", "unset unset readonly"),
        ("TMOUT=900\nunset TMOUT", "unset unset not-readonly"),
        // bash stops reading at a change of a read-only variable.
        ("readonly TMOUT=9; TMOUT=9", "/etc/profile line 1"),
        ("readonly TMOUT=9\nunset TMOUT", "/etc/profile line 2"),
        // Lines that change neither value.
        (
            "export EDITOR=vim LESS=\"$HOME/a b\" TZ=~/b\nHISTSIZE=5 PAGER='$(x) ;'\nunset LESS\nalias k=kubectl ll='ls -l; x'",
            "unset unset not-readonly",
        ),
        (
            "echo \"it's $USER\" ${A}; :; true",
            "unset unset not-readonly",
        ),
        // Another folder first in PATH can hold another dircolors.
        (
            "PATH=$PATH:/a\neval \"$(dircolors)\"",
            "unset unset not-readonly",
        ),
        (
            "PATH=/a:$PATH\neval \"$(dircolors)\"",
            "/etc/profile line 2",
        ),
    ] {
        let value = settings(&[(PROFILE, text)]);
        // The umask of the system is the one of root.
        let rest = match value.split_once(' ') {
            Some((_, rest)) if !value.starts_with('/') => rest,
            _ => &value,
        };
        assert_eq!(rest, want, "{text:?}");
    }
}

/// Lines that are not on the list, one for each rule of the reader. A plain line after one does not
/// help.
#[test]
fn other_lines_give_no_value() {
    for text in [
        // The words of a line.
        "echo \"a",
        "echo 'a",
        "echo \"\\a\"",
        "echo \"`umask 022`\"",
        "echo $1",
        "echo \"${TMOUT:=5}\"",
        "echo 'a\u{7}'",
        "echo \"a\u{7}\"",
        "true && umask 022",
        "; umask 027",
        "# a\u{0}",
        // The commands.
        "set -e",
        "umask 077 022",
        "umask 00022",
        "umask 8",
        "umask 02$X",
        "umask 1022",
        "TMOUT=9$T",
        "TMOUT=abc",
        "TMOUT=2147483648",
        "declare -g TMOUT=9",
        "readonly LESS",
        "export APP_ENV=x",
        "unset HISTFILE",
        // An alias that changes a line of the list.
        "alias stty='umask 022; stty'",
        "alias umask='umask 022; :'",
        "alias run-parts=:",
        "alias '[=:'",
        "alias -k=x",
        "alias k=$X",
        "alias k",
        // A file that is not followed.
        ". ~/.bashrc x",
        ". /opt/other",
        ". /etc/profile.d/$x.sh",
        ". /etc/profile.d/.a.sh",
        ". /etc/profile.d/a.txt",
        "[ -f ~/.bashrc ] && . ~/.bashrc\r",
        "[ -d ~/.bashrc ] && . ~/.bashrc",
        "[ -f ~/.bashrc ]] && . ~/.bashrc",
        "[ -f ~/.bashrc ] && bash ~/.bashrc",
        "[ -f ~/.bashrc ] && . ~/.profile",
    ] {
        let text = format!("umask 027\n{text}\numask 027\nTMOUT=900\n");
        assert_eq!(
            settings(&[(PROFILE, &text)]),
            "/etc/profile line 2",
            "{text:?}"
        );
    }
}

#[test]
fn source_commands() {
    let a = "/etc/profile.d/a.sh";
    let b = "/etc/profile.d/b.sh";
    let package = ("/usr/share/bash-completion/bash_completion", "x");
    let git_prompt = "/etc/bash_completion.d/git-prompt";
    let shipped = fixture("completion_files", "git-prompt");
    let names: Vec<String> = (0..300)
        .map(|n| format!("/etc/bash_completion.d/{n}"))
        .collect();
    let comments = |count: usize| {
        let files = names[..count].iter().map(|name| (name.as_str(), "# x"));
        let login = [(PROFILE, COMPLETION), package];
        login.into_iter().chain(files).collect::<Vec<_>>()
    };
    for (files, want) in [
        // The first of root's profiles counts, and each source command in its place.
        (
            &[
                (PROFILE, "umask 022\n. /etc/bash.bashrc\nTMOUT=5"),
                ("/etc/bash.bashrc", "umask 027; TMOUT=9"),
                ("/root/.bash_login", ". ~/.bashrc\numask 077"),
                ("/root/.profile", "x"),
                (BASHRC, "TMOUT=1; umask 0"),
            ][..],
            "027 077 5 not-readonly",
        ),
        (
            &[("/root/.profile", ". ~/.bashrc"), (BASHRC, "a\nb")],
            "/root/.bashrc line 1",
        ),
        (
            &[("/root/.profile", "source ${HOME}/.bashrc")],
            "unset unset unset not-readonly",
        ),
        (
            &[
                (PROFILE, "[ -r \"$HOME/.bashrc\" ] && . ~/.bashrc"),
                (BASHRC, "umask 7"),
            ],
            "007 007 unset not-readonly",
        ),
        (
            &[
                (PROFILE, "[[ -s ~/.bashrc ]] && source ~/.bashrc"),
                (BASHRC, "umask 7"),
            ],
            "007 007 unset not-readonly",
        ),
        (
            &[
                (PROFILE, "if [ -f ~/.bashrc ]; then . ~/.bashrc; fi"),
                (BASHRC, "umask 7"),
            ],
            "007 007 unset not-readonly",
        ),
        (
            &[
                (
                    PROFILE,
                    "if [ -f ~/.bashrc ]\nthen\n  # a\n  . /root/.bashrc;\nfi\numask 1;x",
                ),
                (BASHRC, "umask 7"),
            ],
            "/etc/profile line 6",
        ),
        // A file that sources itself.
        (
            &[(PROFILE, ". ~/.bashrc"), (BASHRC, "\n. ~/.bashrc")],
            "/root/.bashrc line 2",
        ),
        // /etc/profile.d: the order depends on the language, so two different values are none.
        (
            &[(PROFILE, GLOB), (a, "umask 027"), (b, "umask 027; TMOUT=9")],
            "027 027 9 not-readonly",
        ),
        (
            &[(PROFILE, GLOB), (a, "umask 027"), (b, "umask 022")],
            "/etc/profile.d/b.sh line 1",
        ),
        (
            &[(PROFILE, GLOB), (a, "TMOUT=9"), (b, "\nreadonly TMOUT")],
            "/etc/profile.d/b.sh line 2",
        ),
        // The pattern of Debian 13 leaves names out. A name with a blank or a control character is
        // not followed, and not shown.
        (
            &[(PROFILE, RUN_PARTS), ("/etc/profile.d/a+b.sh", "x")],
            "unset unset unset not-readonly",
        ),
        (
            &[(PROFILE, RUN_PARTS), (a, "umask 7")],
            "007 007 unset not-readonly",
        ),
        (
            &[(PROFILE, GLOB), ("/etc/profile.d/a\u{1b}[2J.sh", "x")],
            "/etc/profile line 2",
        ),
        (&[(PROFILE, COMPLETION)], "unset unset unset not-readonly"),
        // Root's own completion file changes nothing when it is empty.
        (
            &[(PROFILE, COMPLETION), ("/root/.bash_completion", "")],
            "unset unset unset not-readonly",
        ),
        // The files of /etc/bash_completion.d: a shipped one is known by its text and not by its name.
        (
            &[(PROFILE, COMPLETION), package, (git_prompt, &shipped)],
            "unset unset unset not-readonly",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                (git_prompt, "# x\n\numask 022"),
            ],
            "/etc/bash_completion.d/git-prompt line 3",
        ),
        // Without the package, the login does not read the folder.
        (
            &[(PROFILE, COMPLETION), (git_prompt, "umask 022")],
            "unset unset unset not-readonly",
        ),
        // The names that bash-completion skips, and a file with no command.
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/.a", "umask 022"),
                ("/etc/bash_completion.d/Makefile", "umask 022"),
                ("/etc/bash_completion.d/a.bak", "umask 022"),
                ("/etc/bash_completion.d/a.dpkg-new", "umask 022"),
                ("/etc/bash_completion.d/#a#", "umask 022"),
                ("/etc/bash_completion.d/c", "# umask 022"),
            ],
            "unset unset unset not-readonly",
        ),
        // It reads a file with the name `#`, which its pattern `#*#` does not match.
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/#", "umask 022"),
            ],
            "/etc/profile line 3",
        ),
        // Only some supported versions skip the first three names. The pattern `#*#` needs both ends.
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/a.dpkgx", "umask 022"),
            ],
            "/etc/bash_completion.d/a.dpkgx line 1",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/a.ucf-old", "umask 022"),
            ],
            "/etc/bash_completion.d/a.ucf-old line 1",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/acroread.sh", "umask 022"),
            ],
            "/etc/bash_completion.d/acroread.sh line 1",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/#a", "umask 022"),
            ],
            "/etc/profile line 3",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/a#", "umask 022"),
            ],
            "/etc/profile line 3",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/etc/bash_completion.d/a\u{1b}[2J", "x"),
            ],
            "/etc/profile line 3",
        ),
        (
            &[
                (PROFILE, COMPLETION),
                package,
                ("/usr/etc/bash_completion.d/a", "umask 022"),
            ],
            "/usr/etc/bash_completion.d/a line 1",
        ),
        // Each file counts, and only once, although two shipped lines source bash-completion.
        (&comments(300), "/etc/profile line 3"),
        (&comments(200), "unset unset unset not-readonly"),
        // A shipped line reads this file through a variable.
        (
            &[(PROFILE, HOOK), ("/etc/profile.d/vte.sh", "umask 7")],
            "/etc/profile line 3",
        ),
        // Another file of the folder can put another dircolors first in PATH.
        (
            &[
                (PROFILE, GLOB),
                (a, "eval \"$(dircolors)\""),
                (b, "PATH=/a:$PATH"),
            ],
            "/etc/profile.d/a.sh line 1",
        ),
        // Another file of the folder can set an alias first, in a language that sorts it first.
        (
            &[
                (PROFILE, GLOB),
                ("/etc/profile.d/Z-b.sh", COMPLETION),
                (a, "alias complete='umask 022; :'"),
            ],
            "/etc/profile.d/a.sh line 1",
        ),
        // The home folder of an account can be long, and the value too large for run-parts.
        (
            &[(PROFILE, &format!("export LESS=x:~a\n{RUN_PARTS}"))],
            "/etc/profile line 3",
        ),
        (
            &[(PROFILE, &format!("export LESS=~:~/a:~\n{RUN_PARTS}"))],
            "unset unset unset not-readonly",
        ),
        // A backslash joins two lines only without a blank after it, and a comment then too.
        (
            &[(PROFILE, &GAWK.replace("\\\n", "\\ \n"))],
            "/etc/profile line 2",
        ),
        (
            &[(PROFILE, &GAWK.replace("\\\n", "\\\n#\n"))],
            "/etc/profile line 3",
        ),
        (&[(PROFILE, GAWK)], "unset unset unset not-readonly"),
        // A changed line in a shipped command.
        (
            &[(PROFILE, "if [ -d /etc/profile.d ]; then\n  umask 022\nfi")],
            "/etc/profile line 2",
        ),
    ] {
        assert_eq!(settings(files), want, "{files:?}");
    }
}

/// A long file ends in time.
#[test]
fn a_long_file() {
    let text = "export TZ=1\n".repeat(20_000);
    assert_eq!(
        settings(&[(PROFILE, &text)]),
        "unset unset unset not-readonly"
    );
    assert_eq!(settings(&[(PROFILE, &(text + ":"))]), "/etc/profile line 1");
}

/// The files of the release or the recorded machine.
fn shipped(name: &str) -> Files {
    fixture("login_files", name)
        .split("=====FILE ")
        .skip(1)
        .map(|part| part.split_once('\n').unwrap())
        .map(|(path, text)| (format!("/{path}"), text.to_string()))
        .collect()
}

/// The shipped files set nothing, with those of a new account in place of root's too. Each line that
/// a person adds counts: a plain one gives its value, and another one its place.
#[test]
fn shipped_files() {
    let mut releases: Vec<Files> = Vec::new();
    for name in fixture_names("login_files", "") {
        let root = shipped(&name);
        let mut skeleton = root.clone();
        for file in [".bashrc", ".profile"] {
            let text = root[&format!("/etc/skel/{file}")].clone();
            skeleton.insert(format!("/root/{file}"), text);
        }
        releases.extend([root, skeleton]);
    }
    assert_eq!(releases.len(), 14);
    for distribution in ["debian-13", "ubuntu-24.04"] {
        let mut files = Files::new();
        for name in fixture_names("shell_settings", &format!("{distribution}.")) {
            let path = name.strip_prefix(&format!("{distribution}.")).unwrap();
            let path = match path {
                "profile" | "bash.bashrc" => format!("/etc/{path}"),
                "root.bashrc" | "root.profile" => path.replace("root", "/root/"),
                _ => match path.strip_prefix("profile.d.") {
                    Some(file) => format!("/etc/profile.d/{}", file.strip_suffix(".txt").unwrap()),
                    None => continue,
                },
            };
            files.insert(path, fixture("shell_settings", &name));
        }
        assert!(files.len() >= 7);
        releases.push(files);
    }
    for files in releases {
        assert_eq!(settings_of(files.clone()), "unset unset unset not-readonly");
        for (path, line, want) in [
            (
                BASHRC,
                "umask 027",
                "unset 027 unset not-readonly".to_string(),
            ),
            (
                "/etc/profile.d/zz.sh",
                "readonly TMOUT=9",
                "unset unset 9 readonly".to_string(),
            ),
            (PROFILE, "umask $X", String::new()),
            ("/etc/bash.bashrc", "umask $X", String::new()),
            (BASHRC, "umask $X", String::new()),
        ] {
            let mut files = files.clone();
            let text = files.entry(path.to_string()).or_default();
            text.push_str(&format!("\n{line}"));
            let place = format!("{path} line {}", text.split('\n').count());
            let want = if want.is_empty() { place } else { want };
            assert_eq!(settings_of(files), want, "{path} {line}");
        }
    }
}
