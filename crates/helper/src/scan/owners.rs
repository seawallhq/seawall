//! The names of the owners and the groups, from `/etc/passwd`, `/etc/group` and `getent`.
//!
//! The helper is one static file with no name service, so it asks `getent` for an id that the two files do
//! not have. `getent` exits 2 for an id that no source knows, and also when a source gives no answer. So
//! an id is unknown only when `/etc/nsswitch.conf` names no source that can be down.

use std::collections::HashMap;
use std::time::Duration;

use protocol::facts::escape;
use protocol::parse::nsswitch;
use protocol::parse::passwd_shadow::{self, Account, Group};
use protocol::tables::Program;

use super::time::{Repeated, Time};
use super::{Cannot, Programs};

/// The most ids that `getent` is asked.
const MAX_ASKED: usize = 256;
/// The most time of one question.
const ASK_TIME: Duration = Duration::from_secs(10);
/// The most time of the questions that got no answer. After it, nobody is asked.
const LOST_TIME: Duration = Duration::from_secs(30);

/// The sources that are on this machine, so an id that they do not know has no name.
const LOCAL: [&str; 3] = ["files", "compat", "systemd"];

/// The two databases of ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Database {
    Passwd,
    Group,
}

impl Database {
    fn name(self) -> &'static str {
        match self {
            Self::Passwd => "passwd",
            Self::Group => "group",
        }
    }
}

/// What is known about an id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Name {
    /// Its name, with escapes. The number stands for a name that a line cannot have.
    Known(String),
    /// Each source was asked, and none has the id.
    Unknown,
    /// Not every source gave an answer.
    NoAnswer,
}

pub(super) struct Owners<'a> {
    accounts: Vec<Account>,
    groups: Vec<Group>,
    /// Whether an id that `getent` does not know has no name, for each database.
    complete: [bool; 2],
    known: HashMap<(Database, u32), Name>,
    getent: Repeated<'a>,
    asked: usize,
    lost: Duration,
}

/// The text without the lines that start with `+` or `-`, which stand for the entries of NIS, and whether
/// it has one with a `+`.
fn without_nis(text: &str) -> (String, bool) {
    let nis = |line: &&str| line.starts_with(['+', '-']);
    let kept: Vec<&str> = text.split('\n').filter(|line| !nis(line)).collect();
    let has_plus = text.split('\n').any(|line| line.starts_with('+'));
    (kept.join("\n"), has_plus)
}

impl<'a> Owners<'a> {
    /// The owners from the texts of `/etc/passwd`, `/etc/group` and `/etc/nsswitch.conf`. The last one is
    /// `None` when it cannot be read.
    pub(super) fn new(
        passwd: &str,
        group: &str,
        nsswitch: Option<&str>,
        programs: Programs<'a>,
    ) -> Result<Self, Cannot> {
        let (passwd, passwd_nis) = without_nis(passwd);
        let (group, group_nis) = without_nis(group);
        let complete = |database: Database, nis: bool| {
            let sources = nsswitch.map(|text| nsswitch::sources(text, database.name()));
            sources.and_then(Result::ok).is_some_and(|sources| {
                let local = |s: &&str| LOCAL.contains(s) && !(nis && *s == "compat");
                sources.iter().all(local)
            })
        };
        Ok(Self {
            accounts: passwd_shadow::passwd(&passwd)?,
            groups: passwd_shadow::group(&group)?,
            complete: [
                complete(Database::Passwd, passwd_nis),
                complete(Database::Group, group_nis),
            ],
            known: HashMap::new(),
            getent: Repeated::new(programs, Program::Getent, ASK_TIME),
            asked: 0,
            lost: Duration::ZERO,
        })
    }

    /// The home folders of the accounts.
    pub(super) fn homes(&self) -> impl Iterator<Item = &str> {
        self.accounts.iter().map(Account::home)
    }

    /// What is known about the id. Each id is asked at most once.
    pub(super) fn name(&mut self, database: Database, id: u32, time: &Time) -> &Name {
        if !self.known.contains_key(&(database, id)) {
            let name = self.look_up(database, id, time);
            self.known.insert((database, id), name);
        }
        &self.known[&(database, id)]
    }

    fn look_up(&mut self, database: Database, id: u32, time: &Time) -> Name {
        let listed = match database {
            Database::Passwd => self.accounts.iter().any(|a| a.uid() == id),
            Database::Group => self.groups.iter().any(|g| g.gid() == id),
        };
        if id == 0 || listed {
            let name = match database {
                Database::Passwd => passwd_shadow::owner_name(&self.accounts, id),
                Database::Group => passwd_shadow::group_name(&self.groups, id),
            };
            return Name::Known(name);
        }
        if self.asked >= MAX_ASKED || self.lost >= LOST_TIME {
            return Name::NoAnswer;
        }
        self.asked += 1;
        let start = (time.clock)();
        let number = id.to_string();
        let output = self.getent.output(&[database.name(), &number], time);
        let answer = match output.as_ref().map(|output| (output.code, output.text())) {
            Some((Some(0), text)) => named(&text, id),
            Some((Some(2), _)) if self.complete[database as usize] => Some(Name::Unknown),
            _ => None,
        };
        answer.unwrap_or_else(|| {
            self.lost += (time.clock)().saturating_sub(start);
            Name::NoAnswer
        })
    }
}

/// The name in the line `<name>:<password>:<id>:...` of `getent`. Only id 0 has the name `root`.
fn named(line: &str, id: u32) -> Option<Name> {
    let mut fields = line.split(':');
    let (name, number) = (fields.next()?, fields.nth(1)?);
    if number.parse() != Ok(id) {
        return None;
    }
    let odd = name.is_empty() || name == "root" || name.starts_with(['+', '-']);
    let name = if odd {
        number.to_string()
    } else {
        escape(name.as_bytes())
    };
    Some(Name::Known(name))
}
