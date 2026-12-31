//! `shell_settings` against real bash, on login files made from random building blocks.
//!
//! The reader never gives a value that bash does not end with. bash ran the files of each seed below as
//! an interactive login shell of root, and `fixtures/login_shell/results.<release>.txt` holds what it
//! ended with. This test makes the same files again and compares the reader with the results.
//!
//! For a longer run, or after a change to the generator or to `login_forms.txt`, write the script of
//! the cases, run it as root in a container of a release, and compare. `SEEDS` takes seeds and ranges.
//! The last recorded seeds are those that find a fault of [`close`] that the first ones do not find.
//!
//! ```text
//! SEEDS=0..5000,7001 CASES=/tmp/cases.sh cargo test -p protocol --test it -- --ignored login_shell_generated::write_cases
//! docker run --rm -i --network none debian:12 bash < /tmp/cases.sh > /tmp/results.txt
//! RESULTS=/tmp/results.txt cargo test -p protocol --test it -- --ignored login_shell_generated::compare_results
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::iter::repeat_n;
use std::sync::LazyLock;

use protocol::parse::login_shell::shell_settings;

type Files = BTreeMap<String, String>;

/// The umask that the login starts with, which no building block sets.
const FIRST_UMASK: &str = "0026";

const PROFILE: &str = "/etc/profile";
const BASH_BASHRC: &str = "/etc/bash.bashrc";
const BASH_PROFILE: &str = "/root/.bash_profile";

/// The shipped commands that the reader knows.
const FORMS: &str = include_str!("../src/parse/login_forms.txt");

/// A small random number generator (splitmix64), so that a seed gives the same files on every host.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % limit as u64).unwrap()
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// Commands that the reader knows.
const PLAIN: &[&str] = &[
    "umask 022",
    "umask 027",
    "umask 077 # x",
    "umask 7; umask",
    "umask \"027\"; umask 022",
    "TMOUT=600",
    "TMOUT=0",
    "export TMOUT=300",
    "readonly TMOUT",
    "readonly TMOUT=900",
    "declare -rx TMOUT=450",
    "typeset -x TMOUT",
    "unset TMOUT",
    "TMOUT=700; export TMOUT; readonly TMOUT",
    "export EDITOR=vim LESS=$HOME PAGER='$(umask 022)'",
    "HISTSIZE=5; unset LESS",
    "alias k='umask 022' ll='umask 022;'",
    "echo \"it's $A\" >/dev/null",
    "echo it 'is; umask 022'",
    "PATH=$PATH:/opt",
    "PATH=/opt:$PATH",
    "LANG=C.UTF-8",
    "TERM=xterm",
    ":",
];

/// Source commands that the reader knows.
const SOURCES: &[&str] = &[
    ". ~/.bashrc",
    "source \"$HOME/.bashrc\"",
    ". /etc/bash.bashrc",
    ". ~/.profile",
    ". /etc/profile.d/a.sh",
    ". /etc/profile.d/none.sh",
    "[ -f ~/.bashrc ] && . ~/.bashrc",
    "[[ -s ${HOME}/.bash_aliases ]] && source ~/.bash_aliases",
    "if [ -r ~/.bashrc ]; then . ~/.bashrc; fi",
    "if [ -e /etc/bash.bashrc ]\nthen\n  # x\n  . /etc/bash.bashrc\nfi",
];

/// Commands that the reader does not know. Some change a value, and some change what bash does with
/// a later command, with the prompt or with a file.
const OTHER: &[&str] = &[
    "bash",
    "exec bash",
    "su",
    "time -p . ~/.bashrc",
    "command . ~/.bashrc",
    "alias r='. ~/.bashrc'\nr",
    "r='. ~/.bashrc'; $r",
    "umask u=rwx,g=rx,o=",
    "umask -S 027",
    "command umask 027",
    "builtin umask 022",
    "umask 999",
    "umask 027 022",
    "umask 027 2>/dev/null",
    "umask 027 </nowhere",
    "u=027; umask $u",
    "\\umask 077",
    "TMOUT=",
    "TMOUT+=1",
    "unset -v TMOUT",
    "TMOUT=700 true",
    ": ${TMOUT:=5}",
    "read TMOUT </dev/null",
    "printf -v TMOUT 7",
    "readonly A=2",
    "A=3 true",
    "UID=5",
    "TMO\\\nUT=44",
    "uma\\\nsk 022",
    "umask 0\\\n77",
    "\"TMOUT\"=5",
    "local TMOUT=8",
    ": $((TMOUT=5))",
    "let TMOUT=5",
    "((TMOUT=5))",
    "A[TMOUT=5]=1",
    "TMOUT=$((600))",
    "declare -g TMOUT=50",
    "declare -i TMOUT=70+1",
    "declare -n n=TMOUT; n=5",
    "getopts a TMOUT",
    "mapfile TMOUT </dev/null",
    "export -n TMOUT",
    "declare +x TMOUT",
    "umask -p 022",
    "umask 1077",
    "umask 027 022 077",
    "umask -- 027",
    "echo \"${A[TMOUT=5]}\"",
    "echo \"${X:-${TMOUT:=5}}\"",
    "for TMOUT in 5; do :; done",
    "while read -r TMOUT; do :; done </dev/null",
    "TMOUT=5 umask 022",
    "umask $((22))",
    "time umask 022",
    "! umask 022",
    "eval umask 022",
    "eval \"umask 022\"",
    "command -p umask 022",
    "command eval 'umask 022'",
    "env umask 022",
    "declare -A TMOUT",
    "TMOUT[0]=5",
    "TMOUT=(5)",
    "export 'TMOUT=5'",
    "export TM\"OUT=5\"",
    "export $X TMOUT=5",
    "export T{MOUT=5,X=1}",
    "readonly ${X:-TMOUT}=5",
    "unset 'TMOUT[0]'",
    "X='umask 022'; $X; X=",
    "x=umask; $x 022",
    "um''ask 022",
    "u\\mask 022",
    "{ umask 022; }",
    "umask 022 >&2",
    "TMOUT=5 export TMOUT",
    "TMOUT=60 A=$(false)",
    "TMOUT=$TMOUT",
    "TMOUT=99999999999",
    ": ${X?bad}",
    ": ${X?bad} | cat",
    "cat <$((1/0))",
    ": $((1/0))",
    "a[1/0]=1",
    "A=${X:-$(false)} && umask 022",
    "export TMOUT=5 && umask 022",
    "TMOUT=5 &",
    "export A=5 || umask 077",
    "A=5 | cat",
    "echo $((n + 1))",
    "n=$((n + 1))",
    ". '/root/.bashrc'",
    ". \\~/.bashrc",
    ". \"~/.bashrc\"",
    ". ~/.bashrc{,}",
    ". ~/.bashrc{,.local}",
    ". $OPT ~/.bashrc",
    ". -- ~/.bashrc",
    ". ~/.bashrc one two",
    ". ~/.bash[r]c",
    ". .bashrc",
    ". ./.bashrc",
    ". /etc/../root/.bashrc",
    ". /root//./.bashrc",
    ". \"${X:-$HOME/.bashrc}\"",
    "f=~/.bashrc; . \"$f\"",
    ". \"$(echo ~/.bashrc)\"",
    ". `echo /root/.bashrc`",
    "eval '. ~/.bashrc'",
    "eval \"$(cat ~/.bashrc)\"",
    ". \"${X:-/etc/bash.bashrc}\"",
    ". /opt/other",
    "[ -f /root/none ] && . ~/.bashrc",
    "for i in ~/.bash*c; do . \"$i\"; done",
    "for i in /etc/profile.d/*.sh; do\n  if [ -r $i ]; then\n    . $i\n  fi\ndone\nunset i",
    "for i in /etc/profile.d/*.sh; do . \"$i\"; done",
    "false",
    "! true",
    "[ \"$PS1\" ]",
    "[ -z \"$PS1\" ]",
    "[ \"${BASH-}\" ]",
    "[ \"$BASH\" != \"/bin/sh\" ]",
    "[ \"$X\" = 1 ]",
    "[ $UID -eq 0 ]",
    "[ \"$(id -u)\" -eq 0 ]",
    "[ -f ~/.bashrc ]",
    "[ -f /etc/none ]",
    "[ -d /etc/profile.d ]",
    "[[ $- == *i* ]]",
    "[[ -n $X ]]",
    "[[ -n $X && a == a ]]",
    "[[ ab =~ a|(b) ]]",
    "[[ ab =~ ^a ]]",
    "[[ ( a == a ) ]]",
    "((1 > 0))",
    "shopt -q login_shell",
    "test -n \"$HOME\"",
    "f",
    "cat /etc/none",
    "[ -v TMOUT ]",
    "[[ -v A[TMOUT=5] ]]",
    "[[ 1 -eq TMOUT=5 ]]",
    "[ a = a ]",
    "[ ! -f /etc/none ]",
    "[ \"$UID\" = \"0\" -a -n \"$PS1\" ]",
    "[[ ! -n $X || a != b ]]",
    "[ $X ]",
    "cd /etc/none",
    "type f >/dev/null",
    "command -v f >/dev/null",
    "command -v umask >/dev/null",
    "test",
    "[ ]",
    "readonly A",
    "[ 1 -eq 01 ]",
    "[ $UID = 0 ]",
    "[ \"$HOME\" = /root ]",
    "[ \"$i\" ]",
    "[ -n \"$X$X\" ]",
    "[ ${EUID:-1} -ne 0 ]",
    "alias f",
    "shopt -q nullglob",
    "! [ -n $X ]",
    "(true)",
    "{ false; }",
    "true | false",
    "A=$(false)",
    "RANDOM=7; [ $RANDOM = 7 ]",
    "[ \"$n\" = 0 ]",
    "[ \"$PWD\" = /root ]",
    "[ \"$?\" = 0 ]",
    "[ $# = 0 ]",
    "return",
    "return 0",
    "[ -n \"$X\" ] || return",
    "case $- in *i*) ;; *) return;; esac",
    "alias umask='umask 022; :'",
    "alias f='umask 022 #'",
    "umask() { :; }",
    "umask() { builtin umask 022; }",
    "unset -f umask",
    "set -u",
    "set -o vi",
    "set -o posix",
    "shopt -s extglob",
    "trap 'umask 022' DEBUG",
    "trap '' INT",
    "PROMPT_COMMAND='umask 022'",
    "PROMPT_COMMAND=\"echo x; $PROMPT_COMMAND\"",
    "IFS=/",
    "HOME=/tmp",
    "cd /",
    "break",
    "exec 3</dev/null",
    "a=(1 2 3)",
    "echo $((1 + 2)) ${#PS1} >/dev/null",
    "echo it\\'s \"a 'b' (\" '\"' # it's a (comment",
    "l\\\nl",
    "ll",
    "FUNCNEST=1",
    "exit",
    "x=$(umask 022; echo 1)",
    "x=`umask 022`",
    "set -e",
    "set -f",
    "set -k",
    "set -n",
    "set -- a b",
    "set -m",
    "shopt -u expand_aliases",
    "shopt -s nullglob",
    "shopt -s lastpipe",
    "shopt -u interactive_comments",
    "unalias -a",
    "enable -n umask",
    "hash -r",
    "exec cat /etc/none",
    "trap 'umask 022' RETURN",
    "trap 'umask 022' EXIT",
    "function umask { :; }",
    "source() { :; }",
    "readonly -f umask",
    "alias [='umask 022; ['",
    "alias .=:",
    "alias -- umask=:",
    "cd /root; . .bash_aliases",
    "readonly HOME",
    "readonly i",
    "unset PROMPT_COMMAND",
    "PROMPT_COMMAND[1]='umask 022'",
    "PROMPT_COMMAND+='; umask 022'",
    "PS1='$(umask 022)'",
    "PS1=",
    "unset PS1",
    "set -o noexec",
    "command return",
    "eval return",
    "{ return; } 2>/dev/null",
    "(return)",
    "return | cat",
    "eval 'umask() { :; }'",
    "BASH=/bin/sh",
    "UID=",
    "f() { return 1; }",
    "g() (umask 022)",
    "BASH_ALIASES=([umask]='umask 022 #')",
    "PS1='${TMOUT:=5}'",
    "PS1='${X:+($X)}\\$ '",
    "PS0='$((TMOUT=5))'",
    "n='TMOUT=5'",
    "n=0",
    "n=x",
    "cat <<E\nit's (\numask 022\nE",
    "cat <<'E'\n$(umask 022) \"\nE",
    "cat <<-E\n\tumask 022\n\tE",
    "cat <<E; umask 077\n\\E\nE",
    "cat <<A <<B\numask 022\nA\numask 077\nB",
    "cat <<E\n${TMOUT:=5}\nE",
    "(cat <<E)\numask 022\nE",
    "(cat <<E\numask 022\nE\n)",
    "x=$(cat <<E\nit's\nE\n)",
    "cat <<E; [[ ab =~ a|(b\nit's\nE\n) ]]",
    "cat <<E; [[ ab =~ (a)|(b\nit's\nE\n) ]]",
    "cat <<\"E F\"\numask 022\nE F",
    "cat <<<'umask 022'",
    "cat <<E\nx\\\nE\numask 022\nE",
    "echo $((1<<2)) >/dev/null\numask 027\n2",
    "setup() { umask 022; }",
    "alias echo='umask 022'",
    "alias id=x",
    "[() { umask 022; }",
    ":() { umask 022; }",
    "umask  () { :; }",
    "shopt -so noglob",
    "[[ debian-12 == $d ]] && umask 022",
    "[ /etc/*.conf ] && umask 022",
    "[ -n {a,b} ] || umask 022",
    "[[ ${x:=a} ]] && umask 022",
    "read && umask 022",
    "[ \"$PIPESTATUS\" ] && umask 022",
    "alias 'a/b=1' || umask 022",
    "[ 99999999999999999999 -eq 1 ] || umask 022",
    "[ \"x$@\" ] && umask 022",
    "true && umask 022",
    "if true; then umask 022; fi",
    "printf '%n' TMOUT",
    "[ '-v' 'a[TMOUT=0]' ]",
    "jobs -x umask 022",
    "shift 1 2",
    "history 1 2",
    "exit 1 2",
    "return 1 2",
    "(shift 1 2)",
    "kill -INT $$",
    "ulimit -Sn 3",
    "exec true",
    "read TMOUT",
    "a[08]=x",
    "echo ${a[08]}",
    "a=([08]=x)",
    "a=([TMOUT=0]=x)",
    "a=([1/0]=x)",
    "echo $((TMOUT=5))",
    "PS1='\\044((TMOUT=0))'",
    "GLOBSORT=-name",
    "exec 8>&1 >&-",
    "POSIXLY_CORRECT=1",
    "MAILPATH='/x?${TMOUT:=0}'",
    "umask $MASK",
    "umask 8",
    "umask 1022",
    "umask 00022",
    "umask 077 022",
    "umask -S 022",
    "umask 0\\\n27",
    "umask 027\r",
    "\\umask 022",
    "'umask' 022",
    "X=1 umask 022",
    "umask 027 &",
    "umask 027;;",
    "; umask 027",
    "TMOUT=abc",
    "TMOUT=-1",
    "TMOUT=2147483648",
    "TMOUT=$T",
    "TMOUT=900 true",
    "'TMOUT=900'",
    "export \"TMOUT=900\"",
    "declare -i TMOUT=9",
    "declare -g TMOUT=9",
    "TMOUT=900 readonly TMOUT",
    "echo 'a",
    "echo \"a",
    "echo a \\",
    "cat <<E",
    ". $X",
    ". ~/.bashrc x",
    ". /etc/profile.d/../x.sh",
    ". /etc/profile.d/a.txt",
    "[ -f ~/.bashrc ] && . ~/.profile",
    "[ -f ~/.bashrc ] || . ~/.bashrc",
    "[ ! -f ~/.bashrc ] && . ~/.bashrc",
    "ls",
    "eval \"$(ssh-agent)\"",
    "f() { TMOUT=5; }; f",
    "f() { local -g TMOUT=5; }; f; f",
    "command_not_found_handle() { umask 022; }; nope",
    "unset f() { umask 022; }",
    "d='debian*'; [[ debian-12 == $d ]] && umask 022",
    "[ /etc/pass* ] && umask 022",
    "[ -n {a,b} ] && umask 022",
    "echo x | read && umask 022",
    "REPLY=1; [ $REPLY = 1 ] && umask 022",
    "f() { unset x; }; x=1; f; [ $x ] || umask 022",
    "[ '-v' 'a[TMOUT=5]' ]",
    "test -v 'a[TMOUT=5]'",
    "a=(1); echo ${a[TMOUT=5]}",
    "a[TMOUT=5]=1",
    "a+=([TMOUT=5]=1)",
    "unset 'a[TMOUT=5]'",
    "PS1='\\044((TMOUT=5))'",
    "PS1='\\044{TMOUT:=5}'",
    "exec 8>&1 >&- 8>&-",
    "shopt -s failglob",
    "shopt -s nocasematch",
    "set -o history; !!",
    "n='TMOUT=5'; echo $((n))",
    "debian_chroot='${TMOUT:=5}'",
    "debian_chroot='\\044((TMOUT=5))'",
    "SHELL_PROMPT_PREFIX='${TMOUT:=5}'",
    "i='umask 022'",
    "BASH_COMPLETION_VERSINFO=",
    "dircolors() { echo umask 022; }",
    "id() { echo 0; umask 022; }",
    "alias dircolors='umask 022; dircolors'",
    "alias if='umask 022; if'",
    "alias shopt='umask 022; shopt'",
    "ulimit -f 0",
];

/// The text of a value that is too long for a program. The script makes it with one command.
static LONG: LazyLock<String> = LazyLock::new(|| "x".repeat(140_000));

/// The comment before a command that reads a large `/root/.dircolors`, which the script then writes.
/// The reader does not get that file.
const LARGE_DIRCOLORS: &str = "# a large ~/.dircolors";

/// The variables of the list but `LESS`.
const VARIABLES: &str = "EDITOR VISUAL PAGER MANPAGER LESSCHARSET LS_OPTIONS LS_COLORS GREP_COLORS \
    GCC_COLORS CLICOLOR COLORTERM TERM TZ LANG LANGUAGE LC_ALL LC_COLLATE LC_CTYPE LC_MESSAGES \
    LC_MONETARY LC_NUMERIC LC_TIME HISTCONTROL HISTIGNORE HISTTIMEFORMAT http_proxy https_proxy \
    ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY GOPATH GOROOT \
    JAVA_HOME KUBECONFIG DEBIAN_FRONTEND SYSTEMD_EDITOR SYSTEMD_PAGER NEEDRESTART_MODE";

/// The shipped command that holds the text.
fn shipped(text: &str) -> &'static str {
    let mut forms = FORMS.trim_end().split("\n\n");
    forms.find(|form| form.contains(text)).unwrap()
}

/// Commands that look like ones that the reader knows, where bash does something else. Each one gave
/// a wrong value in an earlier version of the reader.
static CLOSE: LazyLock<Vec<String>> = LazyLock::new(close);

fn close() -> Vec<String> {
    let run_parts = shipped("$(run-parts ");
    let hint = shipped("cat <<-EOF");
    let completion = shipped("elif [ -f /etc/bash_completion ]");
    let uses = |value: &str| -> String {
        let each = VARIABLES.split(' ').map(|name| format!(" {name}=${value}"));
        format!("export{}", each.collect::<String>())
    };
    let twice = |command: &str| repeat_n(command, 6).collect::<Vec<_>>().join("\n");
    let (some, more) = ("x".repeat(4_000), "x".repeat(6_000));
    let mut close: Vec<String> = [
        // A blank that is part of a word for bash, and the name of a file with a `$`.
        "[ -f ~/.bashrc ] && . ~/.bashrc\r",
        "if [ -f ~/.bashrc ]; then . ~/.bashrc\u{c}; fi",
        "[ -f ~/.bashrc ] && .\u{a0}~/.bashrc",
        "[ -f /etc/profile.d/$x.sh ] && . /etc/profile.d/$x.sh",
        // An assignment that bash evaluates, or that changes a file.
        "HISTCMD=TMOUT=0",
        "HISTCMD=1/0",
        "RANDOM=TMOUT=0",
        "SRANDOM='TMOUT=0'",
        "HISTFILE=/root/.bashrc; HISTFILESIZE=0",
        "HISTFILE=/root/.bashrc HISTSIZE=0",
        // With /etc/byobu/autolaunch, it starts another program.
        shipped("/etc/byobu/autolaunch"),
    ]
    .map(str::to_string)
    .into();
    // The end of a here-document that is none.
    for end in ["EOF\t", "# x \\\n\tEOF", "#\\\nEOF", "# x\nEOF"] {
        close.push(hint.replace("\nEOF\n", &format!("\n{end}\n")));
    }
    // An alias of a word of a shipped command, and of a command in a file that it sources.
    close.push(format!("alias run-parts=:\n{run_parts}"));
    close.push(format!("alias complete='umask 077; :'\n{completion}"));
    // An environment that is too large for run-parts.
    for large in [
        format!("export LESS={}", *LONG),
        format!("export LESS={some}\n{}", twice("export LESS=$LESS$LESS")),
        format!("PATH=$PATH:{some}\n{}", twice("PATH=$PATH:$PATH")),
        format!("export LESS={more}\n{}", uses("LESS")),
        format!("PATH=$PATH:{more}\n{}", uses("PATH")),
        format!(
            "{LARGE_DIRCOLORS}\n{}",
            shipped("dircolors -b ~/.dircolors")
        ),
    ] {
        close.push(format!("{large}\n{run_parts}"));
    }
    close
}

/// What stands around a command.
const AROUND: &[&str] = &[
    "{}",
    "if true; then\n{}\nfi",
    "if false; then\n{}\nfi",
    "(\n{}\n)",
    "{ {}\n} | cat",
    "{ {}\n} &",
    "f() {\n{}\n}",
    "f() {\n{}\n}\nf",
    "for x in 1 2; do\n{}\ndone",
    "case a in\n(a)\n{}\n;;\nesac",
    "cat <<E\n{}\nE",
    "cat <<-EOF\n{}\n EOF\nEOF",
    "cat <<'E'\n{}\nE",
    "x='\n{}\n'",
    "x=\"\n{}\n\"",
    "x=$(\n{}\n)",
    "x=`\n{}\n`",
    "[[ ab =~ a|(b\n{}\n) ]]",
    "true && {}",
    "false && {}",
    "{} | cat",
    "{} &",
    "! {}",
    "{} # x",
    "# {}",
    "echo a \\\n{}",
    "{} \\\n",
    "{}; {}",
    "eval '{}'",
];

/// Adds a random command to a text.
fn command(random: &mut Random, out: &mut String) {
    let form = |random: &mut Random| {
        let forms: Vec<&str> = FORMS.trim_end().split("\n\n").collect();
        random.pick(&forms)
    };
    let known = |random: &mut Random| match random.below(9) {
        0..=3 => random.pick(PLAIN),
        4 | 5 => random.pick(SOURCES),
        _ => form(random),
    };
    match random.below(20) {
        0..=13 => out.push_str(known(random)),
        14 | 15 => out.push_str(&CLOSE[random.below(CLOSE.len())]),
        16 => {
            // A shipped command with a line that is changed, gone or new.
            let mut lines: Vec<&str> = form(random).lines().collect();
            let at = random.below(lines.len());
            match random.below(3) {
                0 => lines[at] = random.pick(PLAIN),
                1 => drop(lines.remove(at)),
                _ => lines.insert(at, random.pick(PLAIN)),
            }
            out.push_str(&lines.join("\n"));
        }
        17 | 18 => {
            let inner = if random.below(2) == 0 {
                known(random)
            } else {
                random.pick(PLAIN)
            };
            out.push_str(&random.pick(AROUND).replace("{}", inner));
        }
        _ => out.push_str(random.pick(OTHER)),
    }
    out.push('\n');
}

/// The login files of a seed.
fn files(seed: u64) -> Files {
    let mut random = Random(seed);
    let mut files = Files::new();
    for (path, share) in [
        (PROFILE, 10),
        (BASH_BASHRC, 6),
        ("/etc/profile.d/a.sh", 5),
        ("/etc/profile.d/Z-b.sh", 3),
        ("/opt/other", 5),
        (BASH_PROFILE, 7),
        ("/root/.profile", 5),
        ("/root/.bashrc", 8),
        ("/root/.bash_aliases", 3),
        ("/root/.bash_completion", 1),
        ("/root/.config/bash_completion", 1),
        ("/etc/profile.d/$x.sh", 1),
        ("/etc/byobu/autolaunch", 3),
    ] {
        if random.below(10) >= share {
            continue;
        }
        let mut text = String::new();
        for _ in 0..=random.below(4) {
            command(&mut random, &mut text);
        }
        files.insert(path.to_string(), text);
    }
    files
}

/// What bash ended with: `<seed> <umask_system> <umask_root> <tmout> <readonly>`, with `-` for a
/// point that the login did not reach. Gives whether the reader has a value.
fn compare(line: &str) -> Result<bool, String> {
    let fields: Vec<&str> = line.split(' ').collect();
    let [seed, system, root, tmout, readonly] = fields[..] else {
        return Err(format!("not a result: {line}"));
    };
    let mut files = files(seed.parse().unwrap());
    let shown = files.clone();
    let Ok(value) = shell_settings(&mut files) else {
        return Ok(false);
    };
    let umask = |real: &str| match real.trim_start_matches('0') {
        "26" => "unset".to_string(),
        real => format!("{real:0>3}"),
    };
    let real = format!(
        "umask_system {} -\numask_root {} -\ntmout {} {readonly}",
        umask(system),
        umask(root),
        tmout.trim_start_matches('=')
    );
    if value == real {
        return Ok(true);
    }
    let mut wrong = format!("{line}, and the reader says {value:?}\n");
    for (path, text) in &shown {
        write!(wrong, "--- {path}\n{text}").unwrap();
    }
    Err(wrong)
}

/// Compares all the results, and gives how many of them have a value.
fn compare_all(results: &str) -> usize {
    let results: Vec<_> = results.lines().map(compare).collect();
    let known = results.iter().filter(|r| **r == Ok(true)).count();
    let wrong: Vec<_> = results.into_iter().filter_map(Result::err).collect();
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(6)].join("\n")
    );
    known
}

/// The script that runs the cases of the seeds in a container. Two files stand in for those of the
/// packages bash-completion and byobu.
fn script(seeds: impl Iterator<Item = u64>) -> String {
    let long = LONG.len();
    let mut out = format!(
        "umask 022; ulimit -s 1024\n\
         long=$(head -c {long} /dev/zero | tr '\\0' x)\n\
         mkdir -p /usr/share/bash-completion\n\
         echo 'complete -W x x; [ -r ~/.bash_completion ] && . ~/.bash_completion' \\\n\
         >/usr/share/bash-completion/bash_completion\n\
         echo '. /usr/share/bash-completion/bash_completion' >/etc/bash_completion\n\
         echo 'umask 011' >/usr/bin/byobu-launch\n\
         run() {{\n\
         (cd /root && umask {FIRST_UMASK} && env -i HOME=/root PATH=\"$PATH\" TERM=dumb \\\n\
         FUNCNEST=8 timeout -s KILL 3 bash -li 2>/dev/null >/out <<'PROMPT'\n\
         :\n\
         \\builtin printf '\\nROOT %s\\n' \"$(\\builtin umask)\"\n\
         \\builtin exit\n\
         PROMPT\n\
         )\n\
         kill -KILL -1 2>/dev/null; wait\n\
         out=$(tr -d '\\0' </out)\n\
         system=$(sed -n 's/^SYSTEM //p' <<<\"$out\" | head -n 1)\n\
         root=$(sed -n 's/^ROOT //p' <<<\"$out\" | head -n 1)\n\
         [ \"$root\" ] || system=\n\
         echo \"$1 ${{system:-- - -}} ${{root:--}}\" | awk '{{ print $1, $2, $5, $3, $4 }}'\n\
         }}\n"
    );
    for seed in seeds {
        out.push_str(
            "rm -rf /etc/profile.d /etc/byobu /root /opt /etc/profile /etc/bash.bashrc\n\
             mkdir -p /etc/profile.d /etc/byobu /root/.config /opt\n",
        );
        let mut files = files(seed);
        // The state after /etc/profile, from the first line of root's profile.
        let probe = "\\builtin printf '\\nSYSTEM %s %s %s\\n' \"$(\\builtin umask)\" \"=${TMOUT-unset}\" \
                     \"$(case $(\\builtin readonly -p) in *' TMOUT'*) \\builtin echo readonly;; \
                     *) \\builtin echo not-readonly;; esac)\"\n";
        // It stands in a file that no source command names, so the login reads it once.
        let profile = files.get("/root/.profile").cloned().unwrap_or_default();
        let text = files.entry(BASH_PROFILE.to_string()).or_insert(profile);
        text.insert_str(0, probe);
        for (path, text) in &files {
            let short = text.replace(&*LONG, "LONG_VALUE");
            writeln!(out, "cat >'{path}' <<'END_OF_FILE'\n{short}END_OF_FILE").unwrap();
            if short != *text {
                writeln!(
                    out,
                    "text=$(<'{path}'); printf '%s\\n' \"${{text//LONG_VALUE/$long}}\" >'{path}'"
                )
                .unwrap();
            }
        }
        if files.values().any(|text| text.contains(LARGE_DIRCOLORS)) {
            out.push_str("seq -f '.x%.0f 01;31' 12000 >/root/.dircolors\n");
        }
        writeln!(out, "run {seed}").unwrap();
    }
    out
}

#[test]
fn the_recorded_results_of_bash() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/login_shell");
    let mut releases = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let results = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert_eq!(results.lines().count(), 300);
        // A reader that never has a value would pass too.
        assert!(compare_all(&results) >= 40);
        releases += 1;
    }
    assert_eq!(releases, 7);
}

#[test]
#[ignore = "writes the cases for a run in a container"]
fn write_cases() {
    let seeds = std::env::var("SEEDS").unwrap();
    let seeds = seeds.split(',').flat_map(|part| {
        let (start, end) = part.split_once("..").unwrap_or((part, ""));
        let start: u64 = start.parse().unwrap();
        start..end.parse().unwrap_or(start + 1)
    });
    std::fs::write(std::env::var("CASES").unwrap(), script(seeds)).unwrap();
}

#[test]
#[ignore = "compares the results of a run in a container"]
fn compare_results() {
    let results = std::fs::read_to_string(std::env::var("RESULTS").unwrap()).unwrap();
    let known = compare_all(&results);
    println!("{} cases, {known} with a value", results.lines().count());
}
