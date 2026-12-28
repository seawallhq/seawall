//! `chrony.conf`: directives in any letter case, one per line. `include` and `confdir` are read where
//! they stand, and the files of a `sourcedir` hold source lines only.

use super::{Include, Includes, REFUSED_LINE, is_space};
use crate::parse::ParseError;

/// The poll interval of a source line that sets none.
const DEFAULT_MAXPOLL: i64 = 10;

/// The most folders of one `confdir` or `sourcedir`.
const MAX_FOLDERS: usize = 10;

#[derive(Default)]
struct State {
    /// The name and the poll interval of each source line.
    sources: Vec<(String, Option<i64>)>,
    user: Option<String>,
}

/// The value of `server`, `user` or `maxpoll`.
pub(super) fn value(
    key: &str,
    main: &str,
    includes: &mut Includes<'_>,
) -> Result<Option<String>, ParseError> {
    let mut state = State::default();
    read(main, 0, &mut state, includes)?;
    Ok(match key {
        "user" => state.user,
        "server" => {
            let mut names: Vec<String> = state.sources.into_iter().map(|(name, _)| name).collect();
            names.sort_unstable();
            (!names.is_empty()).then(|| names.join(" "))
        }
        "maxpoll" if state.sources.iter().any(|(_, poll)| poll.is_some()) => state
            .sources
            .iter()
            .map(|(_, poll)| poll.unwrap_or(DEFAULT_MAXPOLL))
            .max()
            .map(|poll| poll.to_string()),
        _ => None,
    })
}

/// The words of a line, or none for a blank line and a comment: a line that starts with `!`, `;`,
/// `#` or `%`.
fn words(line: &str) -> Vec<&str> {
    let line = line.trim_matches(is_space);
    if line.starts_with(['!', ';', '#', '%']) {
        return Vec::new();
    }
    line.split(is_space).filter(|w| !w.is_empty()).collect()
}

fn read(
    text: &str,
    depth: usize,
    state: &mut State,
    includes: &mut Includes<'_>,
) -> Result<(), ParseError> {
    for line in text.split('\n') {
        let words = words(line);
        let Some((directive, arguments)) = words.split_first() else {
            continue;
        };
        let include = match directive.to_ascii_lowercase().as_str() {
            "server" | "pool" | "peer" => {
                state.sources.push(source(arguments).ok_or(REFUSED_LINE)?);
                continue;
            }
            "user" => {
                let [user] = arguments else {
                    return Err(REFUSED_LINE);
                };
                state.user = Some(user.to_string());
                continue;
            }
            "include" => {
                let [path] = arguments else {
                    return Err(REFUSED_LINE);
                };
                Include::Chrony(path.to_string())
            }
            "confdir" => folders(arguments, ".conf")?,
            "sourcedir" => {
                for text in includes.texts(&folders(arguments, ".sources")?, depth)? {
                    read_sources(&text, state);
                }
                continue;
            }
            _ => continue,
        };
        for text in includes.texts(&include, depth)? {
            read(&text, depth + 1, state, includes)?;
        }
    }
    Ok(())
}

fn folders(arguments: &[&str], suffix: &'static str) -> Result<Include, ParseError> {
    if !(1..=MAX_FOLDERS).contains(&arguments.len()) {
        return Err(REFUSED_LINE);
    }
    Ok(Include::ChronyFolders {
        folders: arguments.iter().map(|f| f.to_string()).collect(),
        suffix,
    })
}

/// A file of a `sourcedir`. chrony skips a line that is no source line, and stops at a last line
/// with no line feed.
fn read_sources(text: &str, state: &mut State) {
    let Some((complete, _)) = text.rsplit_once('\n') else {
        return;
    };
    for line in complete.split('\n') {
        let words = words(line);
        if let Some((directive, arguments)) = words.split_first()
            && ["server", "pool", "peer"]
                .iter()
                .any(|word| directive.eq_ignore_ascii_case(word))
        {
            state.sources.extend(source(arguments));
        }
    }
}

/// The name of a source line and its `maxpoll`, the last one when it has two. chrony raises a
/// `maxpoll` below `minpoll` to `minpoll`, also the default. `None` for a line with no name, or with
/// a `maxpoll` or `minpoll` that is no number.
fn source(arguments: &[&str]) -> Option<(String, Option<i64>)> {
    let (name, options) = arguments.split_first()?;
    let mut poll = None;
    let mut least = None;
    let mut options = options.iter();
    while let Some(option) = options.next() {
        if option.eq_ignore_ascii_case("maxpoll") {
            poll = Some(super::whole_number(options.next()?)?);
        } else if option.eq_ignore_ascii_case("minpoll") {
            least = Some(super::whole_number(options.next()?)?);
        }
    }
    let raised = least.filter(|least| *least > poll.unwrap_or(DEFAULT_MAXPOLL));
    Some((name.to_string(), raised.or(poll)))
}
