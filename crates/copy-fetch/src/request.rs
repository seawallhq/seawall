//! The request: strict text, whose values are checked before anything uses them.
//!
//! crates/copy-fetch/README.md gives the form.

use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read};

use protocol::args::valid_package_name;
use protocol::debver::valid_debian_version;
use protocol::plan_block::{format_utc, parse_utc};

/// The first line of a request and of an answer. Another version of the program has another one.
pub const FIRST_LINE: &str = "seawall-copy-fetch 1";
/// The most bytes of a request.
pub const MAX_REQUEST: usize = 1024 * 1024;
/// The most `package` lines of a request.
pub const MAX_PACKAGES: usize = 10_000;
/// The longest name and the longest version of a package. A file name has at most 255 bytes.
const MAX_WORD: usize = 200;

/// An archive with keys of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Archive {
    Debian,
    DebianSecurity,
    Ubuntu,
}

impl Archive {
    /// Its name in addresses, in the shelf and in the answers of the Debian archive.
    pub fn name(self) -> &'static str {
        match self {
            Archive::Debian => "debian",
            Archive::DebianSecurity => "debian-security",
            Archive::Ubuntu => "ubuntu",
        }
    }
}

/// A release that a request can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    Debian12,
    Debian13,
    Ubuntu2204,
    Ubuntu2404,
}

impl Release {
    fn parse(distribution: &str, version: &str) -> Option<Self> {
        Some(match (distribution, version) {
            ("debian", "12") => Release::Debian12,
            ("debian", "13") => Release::Debian13,
            ("ubuntu", "22.04") => Release::Ubuntu2204,
            ("ubuntu", "24.04") => Release::Ubuntu2404,
            _ => return None,
        })
    }

    pub fn codename(self) -> &'static str {
        match self {
            Release::Debian12 => "bookworm",
            Release::Debian13 => "trixie",
            Release::Ubuntu2204 => "jammy",
            Release::Ubuntu2404 => "noble",
        }
    }

    pub fn is_debian(self) -> bool {
        matches!(self, Release::Debian12 | Release::Debian13)
    }
}

/// The architecture of a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arch {
    All,
    Amd64,
    Arm64,
    I386,
}

impl Arch {
    fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "all" => Arch::All,
            "amd64" => Arch::Amd64,
            "arm64" => Arch::Arm64,
            "i386" => Arch::I386,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::All => "all",
            Arch::Amd64 => "amd64",
            Arch::Arm64 => "arm64",
            Arch::I386 => "i386",
        }
    }
}

/// A date of the calendar. The order is the one of time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day {
    year: u16,
    month: u8,
    day: u8,
}

impl Day {
    /// `YYYYMMDD`, a date that exists.
    fn parse(word: &str) -> Option<Self> {
        if word.len() != 8 || !word.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let day = Day {
            year: word[..4].parse().ok()?,
            month: word[4..6].parse().ok()?,
            day: word[6..].parse().ok()?,
        };
        let every = |years: u16| day.year.is_multiple_of(years);
        let leap = every(4) && (!every(100) || every(400));
        let days = match day.month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => return None,
        };
        // The archives have nothing from before 1993.
        (day.year >= 1993 && (1..=days).contains(&day.day)).then_some(day)
    }

    /// The first second of the day.
    pub fn start(self) -> Moment {
        Moment {
            day: self,
            second: [0; 3],
        }
    }

    /// The last second of the day.
    pub fn end(self) -> Moment {
        Moment {
            day: self,
            second: [23, 59, 59],
        }
    }

    /// The first day of this month, and of each month before it, at midnight.
    pub fn months_back(self) -> impl Iterator<Item = Moment> {
        let months = u32::from(self.year) * 12 + u32::from(self.month) - 1;
        (0..=months).rev().map(|months| Moment {
            day: Day {
                // Both come from a day, so they fit.
                year: (months / 12) as u16,
                month: (months % 12) as u8 + 1,
                day: 1,
            },
            second: [0; 3],
        })
    }
}

/// A second in UTC, `YYYYMMDDTHHMMSSZ`, which names a dated state of an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    pub day: Day,
    second: [u8; 3],
}

impl Moment {
    pub fn parse(word: &str) -> Option<Self> {
        let (day, second) = word.strip_suffix('Z')?.split_once('T')?;
        if second.len() != 6 || !second.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let part = |at: usize| second[at..at + 2].parse::<u8>().ok();
        let second = [part(0)?, part(2)?, part(4)?];
        (second[0] < 24 && second[1] < 60 && second[2] < 60).then_some(Moment {
            day: Day::parse(day)?,
            second,
        })
    }

    /// The moment of a Unix time. `None` before 1993 and after 9999.
    pub fn from_unix(seconds: u64) -> Option<Self> {
        let text = format_utc(seconds).ok()?;
        Moment::parse(&text.replace(['-', ':'], ""))
    }

    /// The moment so many hours earlier.
    pub fn hours_before(self, hours: u64) -> Option<Self> {
        let (Day { year, month, day }, [hour, minute, second]) = (self.day, self.second);
        let text = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
        let seconds = parse_utc(&text).ok()?;
        Moment::from_unix(seconds.checked_sub(hours * 3600)?)
    }
}

impl std::fmt::Display for Moment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Day { year, month, day }, [hour, minute, second]) = (self.day, self.second);
        write!(
            f,
            "{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"
        )
    }
}

/// A package that the server has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub name: String,
    pub arch: Arch,
    pub version: String,
    /// The day of its installation, when the server knows it.
    pub day: Option<Day>,
}

/// One `package` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Package(Wanted),
    /// The number of a line with a value in a wrong form.
    Malformed(usize),
}

/// A request for packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    pub release: Release,
    /// `amd64` or `arm64`.
    pub arch: Arch,
    pub time: Moment,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Fetch(Fetch),
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The id of the copy, `c-` and 1 to 38 of `[a-z0-9-]`: the name of its folder.
    pub copy: String,
    pub action: Action,
}

/// The bytes of one request, up to the line `end`. So a caller that keeps its connection open after
/// that line holds nobody up.
pub fn read(input: impl Read) -> io::Result<Vec<u8>> {
    let mut input = BufReader::new(input.take(MAX_REQUEST as u64 + 1));
    let mut request = Vec::new();
    loop {
        let start = request.len();
        let read = input.read_until(b'\n', &mut request)?;
        if read == 0 || request[start..] == *b"end\n" {
            return Ok(request);
        }
    }
}

fn valid_copy(word: &str) -> bool {
    word.strip_prefix("c-").is_some_and(|rest| {
        (1..=38).contains(&rest.len())
            && rest
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

fn wanted(rest: &str) -> Option<Wanted> {
    let words: Vec<&str> = rest.split(' ').collect();
    let [name, arch, version, day] = words[..] else {
        return None;
    };
    let fits = |word: &str| word.len() <= MAX_WORD;
    let good =
        valid_package_name(name) && fits(name) && valid_debian_version(version) && fits(version);
    let day = match day {
        "-" => None,
        day => Some(Day::parse(day)?),
    };
    Some(Wanted {
        name: good.then(|| name.to_owned())?,
        arch: Arch::parse(arch)?,
        version: version.to_owned(),
        day,
    })
}

impl Request {
    /// Reads a request. An error refuses all of it, and names a line by its number only.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_REQUEST {
            return Err(format!("the request has more than {MAX_REQUEST} bytes"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "the request is not UTF-8")?;
        let text = text
            .strip_suffix("\nend\n")
            .ok_or("the request does not end with the line end")?;
        let mut lines = text.split('\n').enumerate();
        let mut value = |key: &str| {
            let (_, line) = lines.next()?;
            line.strip_prefix(key)?.strip_prefix(' ')
        };
        if value("seawall-copy-fetch") != Some("1") {
            return Err(format!("the first line is not {FIRST_LINE}"));
        }
        // `remove` has the id in its only line.
        let second = text.split('\n').nth(1).unwrap_or_default();
        if let Some(copy) = second.strip_prefix("remove ") {
            if !valid_copy(copy) || text.split('\n').count() != 2 {
                return Err("the request to remove a copy has a wrong form".to_owned());
            }
            return Ok(Request {
                copy: copy.to_owned(),
                action: Action::Remove,
            });
        }
        let copy = value("copy")
            .filter(|copy| valid_copy(copy))
            .ok_or("line 2 is not the id of a copy")?;
        let release = value("release")
            .and_then(|value| value.split_once(' '))
            .and_then(|(distribution, version)| Release::parse(distribution, version))
            .ok_or("line 3 is not a known release")?;
        let arch = value("arch")
            .and_then(Arch::parse)
            .filter(|arch| matches!(arch, Arch::Amd64 | Arch::Arm64))
            .ok_or("line 4 is not the architecture amd64 or arm64")?;
        let time = value("time")
            .and_then(Moment::parse)
            .ok_or("line 5 is not a time")?;

        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        for (at, line) in lines {
            let number = at + 1;
            let rest = line
                .strip_prefix("package ")
                .ok_or_else(|| format!("line {number} is not a package"))?;
            if items.len() == MAX_PACKAGES {
                return Err(format!("the request has more than {MAX_PACKAGES} packages"));
            }
            items.push(match wanted(rest) {
                Some(package) => {
                    if !seen.insert((package.name.clone(), package.arch)) {
                        return Err(format!("line {number} repeats a package"));
                    }
                    Item::Package(package)
                }
                None => Item::Malformed(number),
            });
        }
        Ok(Request {
            copy: copy.to_owned(),
            action: Action::Fetch(Fetch {
                release,
                arch,
                time,
                items,
            }),
        })
    }
}
