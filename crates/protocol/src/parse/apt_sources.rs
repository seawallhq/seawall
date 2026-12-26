//! `apt_sources`: the package sources of `/etc/apt/sources.list` and of the files of
//! `/etc/apt/sources.list.d`, as apt reads them. A file has one of two forms ([`Format`]): one
//! line per source, or deb822 entries of several fields.
//!
//! `apt_sources_unsigned`: those of the sources with an option that turns the check of signatures off
//! ([`OPTIONS`]). An option of a source that is on must be one of apt's plain words for yes and no.
//! Any other value makes this fact unreadable, and `apt_sources` ignores it. apt ignores the field
//! `Allow-Insecure` of a deb822 entry, which its manual names, and this fact prints it all the same.
//!
//! A malformed entry makes both facts unreadable. The names and values of other options are not
//! checked, so a source prints that apt refuses for a bad `signed-by`. Eleven things that apt lets pass,
//! always or in some entries, are refused:
//!
//! *   an empty suite or component
//! *   a quote or bracket left open after the last component
//! *   a NUL byte
//! *   a URI that starts with a colon
//! *   a URI with no `//` after its scheme, except for the schemes of [`LOCAL`]. apt reads
//!     `http:host/path` as `http://host/path`.
//! *   a URI whose scheme has a character other than ASCII letters, digits, `+`, `-` and `.`
//! *   an entry with several URIs in which one after the first has an `@` or `%40`
//! *   a line of a one-line file with an `@` or `%40` in its comment, when its URI is [`Host::Other`]
//!     and the `#` can stand inside a password: it is not at the start of a word, or the URI
//!     [`can_be_cut`]
//! *   a line of a deb822 entry with no colon. apt joins it with the next field into one field name,
//!     and refuses the entry only when it needs that field or when no field follows.
//! *   a line of a deb822 file that starts with a carriage return and holds anything else. apt reads
//!     it as an unknown field, as the field without the carriage return, or as more of the field
//!     before it, by its place and text.
//! *   an `Enabled` of one word that starts with a digit, after an optional sign, and is neither `1`
//!     nor a decimal, octal or hexadecimal zero. apt takes `2` for yes, `4294967296` for no, and
//!     `0b0` for yes or no by its release.
//!
//! **No credential leaves the target.** [`hide`] replaces a user and password with `***@`. A path can
//! hold a token, so it prints only for the public archives of Debian and Ubuntu ([`is_public`]) and
//! for the schemes of [`LOCAL`]. A query and a fragment never print, except for those schemes, where
//! they are a part of the path. apt puts the suite and the components into the path too, so
//! [`hide_word`] hides them by the same hosts. A password with a blank in it splits, and its rest
//! lands in another URI, in another field or, after a `#`, in a comment. So an `@` or `%40` in a URI
//! after the first one, in a suite or in a component is refused, and so is a URI that looks like the
//! first part of such a password. One in a comment is refused only when the `#` can stand inside a
//! password, so a note such as `# ask admin@example.org` changes nothing. No comment prints.
//!
//! **The work is bounded, and not only the output.** Each word of an entry is read a fixed number of
//! times, before the lines are built ([`Words`]). Each line then costs only what it prints, and the
//! lines stop at the output limit. So a long word that is hidden or refused costs no more than one that
//! prints.

use super::apt_config::yes_or_no;
use super::{ParseError, is_space};
use crate::facts::{MAX_OUTPUT, escape_with, valid_escaped};

/// The types of a source.
pub(crate) const TYPES: [&str; 2] = ["deb", "deb-src"];

/// The options that turn the check of signatures off for one source, as a one-line entry names them.
/// The field of a deb822 entry has the same name, in any case.
pub(crate) const OPTIONS: [&str; 2] = ["trusted", "allow-insecure"];

/// The schemes that name a path or a disc of the target and no host. apt takes them with `//` and
/// without it.
const LOCAL: [&str; 6] = [
    "file",
    "copy",
    "cdrom",
    "store",
    "mirror+file",
    "mirror+copy",
];

/// The hosts of the public archives of Debian and Ubuntu, next to the country mirrors of
/// [`is_public`]. No path there is a secret.
const PUBLIC_HOSTS: [&str; 9] = [
    "deb.debian.org",
    "security.debian.org",
    "archive.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "ports.ubuntu.com",
    "old-releases.ubuntu.com",
    "esm.ubuntu.com",
    "ppa.launchpadcontent.net",
];

const FORM: ParseError = ParseError("an apt source has an unexpected form");
const TYPE: ParseError = ParseError("an apt source has an unknown type");
const CREDENTIALS: ParseError =
    ParseError("an apt source has a user or password in an unexpected place");
const OPTION: ParseError = ParseError("an option of an apt source is no plain yes or no");
/// The value is over the output limit: the reason that the helper gives for such a value.
const TOO_LONG: ParseError = ParseError("the value has an unexpected form");

/// The form of a file of package sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One line per source, as in `sources.list` and `*.list`.
    OneLine,
    /// Entries of several fields with an empty line between them, as in `*.sources`.
    Deb822,
}

/// The form of a file of `/etc/apt/sources.list.d` with this name, or `None` for a name that apt
/// ignores: one that starts with `.`, holds a character other than ASCII letters, digits, `_`, `-`,
/// `:` and `.`, or has another ending.
pub fn source_format(name: &str) -> Option<Format> {
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b':' | b'.');
    if name.starts_with('.') || !name.bytes().all(plain) {
        return None;
    }
    if name.ends_with(".list") {
        Some(Format::OneLine)
    } else if name.ends_with(".sources") {
        Some(Format::Deb822)
    } else {
        None
    }
}

/// The fact's value from the texts of the files, in the order in which apt reads them: `none`, or
/// one line `<type> <URI> <suite> <components>` per enabled source. A one-line entry gives one
/// line, and a deb822 entry one per type, URI and suite.
pub fn apt_sources(files: &[(Format, String)]) -> Result<String, ParseError> {
    read(files, false)
}

/// The value of `apt_sources_unsigned` from the same texts: `none`, or the lines of [`apt_sources`]
/// for each source with an option of [`OPTIONS`] that is a yes, with the name of the option before the
/// type. A source with both options gives two lines.
pub fn apt_sources_unsigned(files: &[(Format, String)]) -> Result<String, ParseError> {
    read(files, true)
}

fn read(files: &[(Format, String)], unsigned: bool) -> Result<String, ParseError> {
    let mut value = Value {
        text: String::new(),
        unsigned,
    };
    for (format, text) in files {
        if text.contains('\0') {
            return Err(FORM);
        }
        match format {
            Format::OneLine => {
                for line in text.split('\n') {
                    one_line(line, &mut value)?;
                }
            }
            Format::Deb822 => deb822(text, &mut value)?,
        }
    }
    if value.text.is_empty() {
        return Ok("none".to_string());
    }
    Ok(value.text)
}

/// The values of [`OPTIONS`] of one source, each empty when the source does not set it.
type Options = [Vec<u8>; OPTIONS.len()];

/// The lines of the value so far.
struct Value {
    text: String,
    /// Whether the value is that of `apt_sources_unsigned`.
    unsigned: bool,
}

impl Value {
    /// What stands before the type in the lines of a source: nothing for `apt_sources`, or each option
    /// that is a yes.
    fn starts(&self, options: &Options) -> Result<Vec<String>, ParseError> {
        if !self.unsigned {
            return Ok(vec![String::new()]);
        }
        let mut starts = Vec::new();
        for (name, value) in OPTIONS.iter().zip(options) {
            if !value.is_empty() && yes_or_no(value).ok_or(OPTION)? {
                starts.push(format!("{name} "));
            }
        }
        Ok(starts)
    }

    /// Adds one line per type, URI and suite. The URIs are printed ones.
    fn add_all(
        &mut self,
        kinds: &[&str],
        uris: &[String],
        words: &Words,
        options: &Options,
    ) -> Result<(), ParseError> {
        let starts = self.starts(options)?;
        // A source without a line costs nothing, however many types, URIs and suites it has.
        if starts.is_empty() {
            return Ok(());
        }
        let [local, public, other] =
            [Host::Local, Host::Public, Host::Other].map(|host| words.printed(host));
        for kind in kinds {
            for uri in uris {
                let (suites, components) = match Host::of(uri) {
                    Host::Local => &local,
                    Host::Public => &public,
                    Host::Other => &other,
                };
                for suite in suites {
                    for start in &starts {
                        self.add(start, [kind, uri, suite, components])?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Adds a line of printed fields. It fails once the value, with its line feed, is over the
    /// output limit, so a short file with a large product of fields ends at once.
    fn add(&mut self, start: &str, fields: [&str; 4]) -> Result<(), ParseError> {
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        let line = fields.join(" ");
        count(start.len() + line.len());
        self.text.push_str(start);
        self.text.push_str(&line);
        if self.text.len() >= MAX_OUTPUT {
            return Err(TOO_LONG);
        }
        Ok(())
    }
}

/// Whether the word is the URI of a source as this module prints it: [`hide`] changes nothing in it.
pub(crate) fn valid_uri(word: &str) -> bool {
    valid_escaped(word) && hide(word).is_ok_and(|printed| printed == word)
}

/// Whether the suite and the components of a line are printed as this module prints them after its
/// URI: [`checked`] accepts each one, [`hide_word`] changes nothing in them, and a suite that is a
/// path has no component. `-` can also be the name of a component, so it fits any suite.
pub(crate) fn valid_words(uri: &str, suite: &str, components: &str) -> bool {
    let host = Host::of(uri);
    let same = |word: &str| checked(word).is_ok() && hide_word(word, host) == word;
    same(suite)
        && components.split(',').all(same)
        && (components == "-" || check_suite(suite, true).is_ok())
}

/// Counts the bytes that a step reads or prints, for the tests of the limit on work.
fn count(bytes: usize) {
    #[cfg(test)]
    tests::WORK.with(|work| work.set(work.get() + bytes));
    #[cfg(not(test))]
    let _ = bytes;
}

/// The word as [`escape_with`] prints it.
fn escaped(word: &[u8], extra: &[u8]) -> String {
    count(word.len());
    escape_with(word, extra)
}

/// Where the last `@` or `%40` of the text starts and ends.
fn last_at(text: &[u8]) -> Option<(usize, usize)> {
    count(text.len());
    let plain = text.iter().rposition(|&c| c == b'@').map(|i| (i, i + 1));
    let encoded = text
        .windows(3)
        .rposition(|w| w == b"%40")
        .map(|i| (i, i + 3));
    plain.max(encoded)
}

/// The URI as the fact prints it.
fn uri(word: &[u8]) -> Result<String, ParseError> {
    hide(&escaped(word, b""))
}

/// The URI, as [`escaped`] prints it, without its secrets.
///
/// *   A user and password are `***@`.
/// *   A path that is not empty is `/***`, except on a host of [`is_public`].
/// *   A query or a fragment is left out.
/// *   The text after `//` is only `***` when it has no plain host, and when an `@` or `%40` comes
///     after the first `/`, `?` or `#`. A password can hold a `/` and a path an `@`, so nothing
///     says there where the host is.
///
/// A scheme of [`LOCAL`] has no host. There, only the text up to the last `@` or `%40` is `***@`.
fn hide(word: &str) -> Result<String, ParseError> {
    count(word.len());
    let (scheme, rest) = word.split_once(':').ok_or(FORM)?;
    if last_at(scheme.as_bytes()).is_some() {
        return Err(CREDENTIALS);
    }
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.');
    if scheme.is_empty() || !scheme.bytes().all(plain) {
        return Err(FORM);
    }
    if LOCAL.contains(&scheme) {
        let (slashes, rest) = match rest.strip_prefix("//") {
            Some(rest) => ("//", rest),
            None => ("", rest),
        };
        let (hidden, rest) = without_user(rest)?;
        return Ok(format!("{scheme}:{slashes}{hidden}{rest}"));
    }
    let rest = rest.strip_prefix("//").ok_or(FORM)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if last_at(tail.as_bytes()).is_some() {
        return Ok(format!("{scheme}://***"));
    }
    let (hidden, host) = without_user(authority)?;
    let Some(name) = host_name(host) else {
        return Ok(format!("{scheme}://***"));
    };
    let path = match tail.split(['?', '#']).next().unwrap_or_default() {
        path if path.is_empty() || is_public(name) => path,
        _ => "/***",
    };
    Ok(format!("{scheme}://{hidden}{host}{path}"))
}

/// What the URI of a source names, which decides what of its line prints.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    /// A path or a disc of the target: a scheme of [`LOCAL`].
    Local,
    /// A host of [`is_public`].
    Public,
    /// Any other host, also one that is hidden.
    Other,
}

impl Host {
    /// The kind of host of a URI that [`hide`] printed.
    fn of(uri: &str) -> Self {
        let (scheme, rest) = uri.split_once(':').unwrap_or_default();
        if LOCAL.contains(&scheme) {
            return Self::Local;
        }
        let rest = rest.strip_prefix("//").unwrap_or(rest);
        let host = rest.split('/').next().unwrap_or_default();
        let host = host.strip_prefix("***@").unwrap_or(host);
        match host_name(host) {
            Some(name) if is_public(name) => Self::Public,
            _ => Self::Other,
        }
    }
}

/// A suite or a component, as [`escaped`] prints it, without its secrets. apt puts it into the path
/// of the URL, so a path or a query can stand in it.
///
/// *   After a URI of [`Host::Local`], it prints as it is.
/// *   After one of [`Host::Public`], it prints unless a `?` or `#` is in it.
/// *   After any other one, it prints when it has only ASCII letters, digits, `.`, `-`, `_`, `+` and
///     `~`, and when it is `/` or `./`.
///
/// Otherwise it is `***`, or `***/` when it ends in `/`.
fn hide_word(word: &str, host: Host) -> &str {
    count(word.len());
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+' | b'~');
    let prints = match host {
        Host::Local => true,
        Host::Public => !word.contains(['?', '#']),
        Host::Other => matches!(word, "/" | "./") || word.bytes().all(plain),
    };
    match word {
        _ if prints => word,
        _ if word.ends_with('/') => "***/",
        _ => "***",
    }
}

/// The text after the last `@` or `%40`, with `***@` for what stands before it.
fn without_user(text: &str) -> Result<(&str, &str), ParseError> {
    match last_at(text.as_bytes()) {
        Some((_, end)) => Ok(("***@", &text[end..])),
        None if starts_a_password(text) => Err(CREDENTIALS),
        None => Ok(("", text)),
    }
}

/// The name or the address in brackets of `<host>` or `<host>:<port>`, or `None` for any other text.
fn host_name(host: &str) -> Option<&str> {
    let end = match host.strip_prefix('[') {
        Some(address) => address.find(']')? + 2,
        None => host.find(':').unwrap_or(host.len()),
    };
    let (name, port) = host.split_at(end);
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_');
    let address = |c: u8| c.is_ascii_hexdigit() || matches!(c, b'.' | b':' | b'[' | b']');
    let named = !name.is_empty() && name.bytes().all(plain);
    let numbered = name.starts_with('[') && name.bytes().all(address);
    let port = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|port| port.bytes().all(|c| c.is_ascii_digit()));
    ((named || numbered) && port).then_some(name)
}

/// Whether the host is a public archive of Debian or Ubuntu: one of [`PUBLIC_HOSTS`], or a country
/// mirror `<two letters>.archive.ubuntu.com` or `ftp.<two letters>.debian.org`.
fn is_public(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let country = name.strip_suffix(".archive.ubuntu.com").or_else(|| {
        name.strip_prefix("ftp.")
            .and_then(|rest| rest.strip_suffix(".debian.org"))
    });
    PUBLIC_HOSTS.contains(&name.as_str())
        || country.is_some_and(|c| c.len() == 2 && c.bytes().all(|c| c.is_ascii_lowercase()))
}

/// The text after the first colon of an authority. The colons of an address in brackets at its start
/// do not count.
fn after_colon(authority: &str) -> Option<&str> {
    let after_brackets = match authority.strip_prefix('[') {
        Some(address) => address.split_once(']').map_or(authority, |(_, rest)| rest),
        None => authority,
    };
    after_brackets.split_once(':').map(|(_, rest)| rest)
}

/// Whether a URI with no `@` can be the first part of a user and password that a blank cut: the
/// text up to the first `/` has a colon with more than a port after it.
fn starts_a_password(rest: &str) -> bool {
    let authority = rest.split('/').next().unwrap_or_default();
    after_colon(authority).is_some_and(|port| !port.bytes().all(|c| c.is_ascii_digit()))
}

/// Whether a URI that [`hide`] accepts can still be the first part of a cut password, such as
/// `https://user:12`: its authority has a colon, and no path follows it. [`escaped`] printed the URI,
/// and nothing in it is hidden yet.
fn can_be_cut(uri: &str) -> bool {
    let rest = uri.split_once("//").map_or(uri, |(_, rest)| rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    after_colon(authority).is_some() && !tail.starts_with('/')
}

/// A suite or a component, as [`escaped`] prints it: not empty, and with no part of a password.
fn checked(word: &str) -> Result<&str, ParseError> {
    if word.is_empty() {
        return Err(FORM);
    }
    if last_at(word.as_bytes()).is_some() {
        return Err(CREDENTIALS);
    }
    Ok(word)
}

/// A suite that ends in `/` is a path and has no component. Any other has at least one.
fn check_suite(suite: &str, has_components: bool) -> Result<(), ParseError> {
    if checked(suite)?.ends_with('/') == has_components {
        return Err(FORM);
    }
    Ok(())
}

/// The suites and the components of an entry, checked, and as [`escaped`] prints them. A comma inside
/// a component has an escape.
struct Words {
    suites: Vec<String>,
    components: Vec<String>,
}

impl Words {
    fn new(suites: &[&[u8]], components: &[&[u8]]) -> Result<Self, ParseError> {
        let suites: Vec<String> = suites.iter().map(|word| escaped(word, b"")).collect();
        for suite in &suites {
            check_suite(suite, !components.is_empty())?;
        }
        let components: Vec<String> = components.iter().map(|word| escaped(word, b",")).collect();
        for component in &components {
            checked(component)?;
        }
        Ok(Self { suites, components })
    }

    /// The suites and the field of the components, `-` for none, as they print after a URI of this
    /// kind.
    fn printed<'a>(&'a self, host: Host) -> (Vec<&'a str>, String) {
        let hidden = |words: &'a [String]| -> Vec<&'a str> {
            words.iter().map(|word| hide_word(word, host)).collect()
        };
        let components = match hidden(&self.components) {
            none if none.is_empty() => "-".to_string(),
            words => words.join(","),
        };
        (hidden(&self.suites), components)
    }
}

fn is_blank(c: u8) -> bool {
    is_space(char::from(c))
}

fn trim_start(text: &[u8]) -> &[u8] {
    let blanks = text.iter().take_while(|c| is_blank(**c)).count();
    &text[blanks..]
}

/// The line up to its comment, and the comment: from the first `#` that is not inside the options.
fn split_comment(line: &str) -> (&str, &str) {
    let mut open = 0i64;
    for (i, c) in line.bytes().enumerate() {
        match c {
            b'[' => open += 1,
            b']' => open -= 1,
            b'#' if open <= 0 => return line.split_at(i),
            _ => {}
        }
    }
    (line, "")
}

/// One line of a file of [`Format::OneLine`]: `<type> [<options>] <URI> <suite> <component>...`.
fn one_line(line: &str, value: &mut Value) -> Result<(), ParseError> {
    let (line, comment) = split_comment(line);
    let inside_a_word = !line.ends_with(is_space);
    let line = line.trim_matches([' ', '\t', '\r']);
    if line.is_empty() {
        return Ok(());
    }
    let Some(end) = line.find([' ', '\t', '\u{b}']) else {
        return Err(FORM);
    };
    let (kind, rest) = line.split_at(end);
    if !TYPES.contains(&kind) {
        return Err(TYPE);
    }
    let mut rest = trim_start(rest.as_bytes());
    let mut options = Options::default();
    if let Some(text) = rest.strip_prefix(b"[") {
        rest = after_options(text, &mut options)?;
    }
    let source = escaped(&word(&mut rest)?.ok_or(FORM)?, b"");
    let printed = hide(&source)?;
    let suite = word(&mut rest)?.ok_or(FORM)?;
    let mut components = Vec::new();
    while let Some(word) = word(&mut rest)? {
        components.push(word);
    }
    let components: Vec<&[u8]> = components.iter().map(Vec::as_slice).collect();
    let words = Words::new(&[&suite], &components)?;
    // The `#` can be a part of a password, and its `@` then stands in the comment.
    if Host::of(&printed) == Host::Other
        && last_at(comment.as_bytes()).is_some()
        && (inside_a_word || can_be_cut(&source))
    {
        return Err(CREDENTIALS);
    }
    value.add_all(&[kind], &[printed], &words, &options)
}

/// The text after the options, which start after their `[`. Each option is `<key>=<value>`, and the
/// last one can have the `]` at its end. The last value of each of [`OPTIONS`] goes into `found`. apt
/// takes their names only in lower case.
fn after_options<'a>(options: &'a [u8], found: &mut Options) -> Result<&'a [u8], ParseError> {
    let mut rest = trim_start(options);
    while rest.first() != Some(&b']') {
        let mut option = word(&mut rest)?.ok_or(FORM)?;
        if option.len() < 3 {
            return Err(FORM);
        }
        if option.ends_with(b"]") {
            option.pop();
            // The word is read, so the `]` lies before the rest.
            let read = options.len() - rest.len();
            let end = options[..read]
                .iter()
                .rposition(|&c| c == b']')
                .ok_or(FORM)?;
            rest = &options[end..];
        }
        match option.iter().position(|&c| c == b'=') {
            Some(at) if at > 0 && at + 1 < option.len() => {
                let (key, value) = (&option[..at], &option[at + 1..]);
                if let Some(i) = OPTIONS.iter().position(|name| name.as_bytes() == key) {
                    found[i] = value.to_vec();
                }
            }
            _ => return Err(FORM),
        }
    }
    Ok(trim_start(&rest[1..]))
}

/// The next word as apt's `ParseQuoteWord` reads it, or `None` at the end. A blank inside `"..."`
/// or `[...]` does not end the word. The quotes are left out, and `%xx` is the byte it stands for.
fn word(rest: &mut &[u8]) -> Result<Option<Vec<u8>>, ParseError> {
    let text = trim_start(rest);
    if text.is_empty() {
        return Ok(None);
    }
    let mut end = 0;
    while let Some(&c) = text.get(end).filter(|c| !is_blank(**c)) {
        let close = match c {
            b'"' => b'"',
            b'[' => b']',
            _ => {
                end += 1;
                continue;
            }
        };
        let inside = &text[end + 1..];
        end += 2 + inside.iter().position(|&c| c == close).ok_or(FORM)?;
    }
    let (raw, after) = text.split_at(end);
    *rest = trim_start(after);
    let mut word = Vec::with_capacity(raw.len());
    let mut raw = raw;
    while let Some((&c, tail)) = raw.split_first() {
        raw = tail;
        match (c, tail) {
            (b'%', [high, low, after @ ..]) => match (hex(*high), hex(*low)) {
                (Some(high), Some(low)) => {
                    word.push(high * 16 + low);
                    raw = after;
                }
                _ => word.push(c),
            },
            (b'"', _) => {}
            _ => word.push(c),
        }
    }
    Ok(Some(word))
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// The fields of a deb822 entry that the facts read, each as its words.
#[derive(Default)]
struct Entry<'a> {
    types: Option<Vec<&'a str>>,
    uris: Option<Vec<&'a str>>,
    suites: Option<Vec<&'a str>>,
    components: Option<Vec<&'a str>>,
    enabled: Option<Vec<&'a str>>,
    /// The fields of [`OPTIONS`].
    options: [Option<Vec<&'a str>>; OPTIONS.len()],
}

impl<'a> Entry<'a> {
    fn field(&mut self, name: &str) -> Option<&mut Option<Vec<&'a str>>> {
        let [trusted, allow_insecure] = &mut self.options;
        let fields = [
            ("Types", &mut self.types),
            ("URIs", &mut self.uris),
            ("Suites", &mut self.suites),
            ("Components", &mut self.components),
            ("Enabled", &mut self.enabled),
            (OPTIONS[0], trusted),
            (OPTIONS[1], allow_insecure),
        ];
        fields
            .into_iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, field)| field)
    }

    fn add_to(self, value: &mut Value) -> Result<(), ParseError> {
        let types = self.types.ok_or(FORM)?;
        if types.iter().any(|kind| !TYPES.contains(kind)) {
            return Err(TYPE);
        }
        let enabled = self.enabled.unwrap_or_default();
        if types.is_empty() || is_off(&enabled)? {
            return Ok(());
        }
        let bytes = |words: Option<Vec<&'a str>>| -> Vec<&'a [u8]> {
            words
                .unwrap_or_default()
                .into_iter()
                .map(str::as_bytes)
                .collect()
        };
        let (uris, suites) = (bytes(self.uris), bytes(self.suites));
        let components = bytes(self.components);
        if uris.is_empty() || suites.is_empty() {
            return Err(FORM);
        }
        // The rest of a password that a blank cut.
        if uris.iter().skip(1).any(|uri| last_at(uri).is_some()) {
            return Err(CREDENTIALS);
        }
        let uris = uris.into_iter().map(uri).collect::<Result<Vec<_>, _>>()?;
        let options = self
            .options
            .map(|words| words.unwrap_or_default().join(" ").into_bytes());
        value.add_all(&types, &uris, &Words::new(&suites, &components)?, &options)
    }
}

/// Whether the value of `Enabled` turns an entry off: one of apt's words for no, or a zero in
/// decimal, octal or hexadecimal form. A word that starts with a digit is read only when it is such
/// a zero or `1`, each with an optional sign. Any other one, such as `2`, is refused: apt accepts it,
/// but takes some of them for no. Any other text, also of several words, is yes, as for apt.
fn is_off(words: &[&str]) -> Result<bool, ParseError> {
    let [word] = words else {
        return Ok(false);
    };
    let number = word.strip_prefix(['+', '-']).unwrap_or(word);
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return Ok(["no", "false", "without", "off", "disable"]
            .iter()
            .any(|off| off.eq_ignore_ascii_case(word)));
    }
    if number == "1" {
        return Ok(false);
    }
    let digits = number
        .strip_prefix("0x")
        .or_else(|| number.strip_prefix("0X"))
        .unwrap_or(number);
    if digits.is_empty() || digits.bytes().any(|c| c != b'0') {
        return Err(FORM);
    }
    Ok(true)
}

/// The entries of a file of [`Format::Deb822`]. A line that is empty or holds only carriage returns
/// ends an entry, and a line of other blanks does not. A line that starts with `#` is a comment,
/// also inside a field. A line that starts with a blank goes on with the field before it. The last
/// of a repeated field counts.
fn deb822<'a>(text: &'a str, value: &mut Value) -> Result<(), ParseError> {
    let mut entry: Option<Entry<'a>> = None;
    // The name of the field that a line with a blank at its start goes on with.
    let mut name = "";
    for line in text.split('\n').filter(|line| !line.starts_with('#')) {
        if line.bytes().all(|c| c == b'\r') {
            if let Some(entry) = entry.take() {
                entry.add_to(value)?;
            }
            continue;
        }
        if line.starts_with('\r') {
            return Err(FORM);
        }
        let more = if line.starts_with(is_space) {
            line
        } else {
            let (field, first) = line.split_once(':').ok_or(FORM)?;
            name = field.trim_end_matches(is_space);
            if let Some(field) = entry.get_or_insert_default().field(name) {
                *field = Some(Vec::new());
            }
            first
        };
        // A line before the first field of an entry goes on with nothing.
        if let Some(Some(words)) = entry.as_mut().and_then(|entry| entry.field(name)) {
            words.extend(more.split(is_space).filter(|word| !word.is_empty()));
        }
    }
    entry.map_or(Ok(()), |entry| entry.add_to(value))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        /// The bytes that [`count`] added up in this thread.
        pub(super) static WORK: Cell<usize> = const { Cell::new(0) };
    }

    /// The result and the counted work of one file.
    fn work(format: Format, text: &str) -> (Result<String, ParseError>, usize) {
        WORK.set(0);
        let result = apt_sources(&[(format, text.to_string())]);
        (result, WORK.get())
    }

    fn entry(types: usize, uris: &str, suites: &str, components: &str) -> String {
        let types = "deb ".repeat(types);
        format!("Types: {types}\nURIs: {uris}\nSuites: {suites}\nComponents: {components}\n")
    }

    /// An escape has four bytes, and a word is read at most seven times.
    fn most(text: &str) -> usize {
        4 * 7 * text.len() + 2 * MAX_OUTPUT
    }

    /// Hidden or refused words cost no more than twice what the same words cost where they print,
    /// however many types and URIs the entry has. The `***` of a short word is longer than the word.
    #[test]
    fn hidden_words_cost_what_printed_ones_do() {
        const LONG: usize = 300_000;
        let hidden = "https://h.example ".repeat(60);
        let printed = "http://deb.debian.org ".repeat(60);
        for filler in ["a", ",", "/"] {
            let long = filler.repeat(LONG);
            for (suites, components) in [
                (format!("x/{long}/"), String::new()),
                (format!("x/{long}x"), "main".to_string()),
                ("x".to_string(), format!("main/{long}")),
                (
                    "x".to_string(),
                    format!("main {}", format!("{filler}/ ").repeat(LONG / 3)),
                ),
            ] {
                let text = entry(60, &hidden, &suites, &components);
                let (result, cost) = work(Format::Deb822, &text);
                let starts = result
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with("deb https://h.example ");
                assert!(starts || result == Err(TOO_LONG), "{filler}");
                assert!(cost <= most(&text), "{filler}: {cost}");

                let text = entry(60, &printed, &suites, &components);
                let (result, limit) = work(Format::Deb822, &text);
                assert_eq!(result, Err(TOO_LONG), "{filler}");
                assert!(cost <= 2 * limit, "{filler}: {cost} over {limit}");

                let text = entry(60, &hidden, &format!("{suites} a@b"), &components);
                let (result, cost) = work(Format::Deb822, &text);
                assert!(matches!(result, Err(CREDENTIALS | FORM)), "{filler}");
                assert!(cost <= most(&text), "{filler}: {cost}");

                let text = format!("deb https://h.example {suites} {components}\n");
                let (result, cost) = work(Format::OneLine, &text.repeat(3));
                assert!(result.is_ok() || result == Err(TOO_LONG), "{filler}");
                assert!(cost <= 3 * most(&text), "{filler}: {cost}");
            }
        }
    }

    /// The product of types, URIs and suites stops at the output limit, hidden or not.
    #[test]
    fn many_types_uris_and_suites_stop_at_the_output_limit() {
        for uri in [
            "https://h.example/s ",
            "http://deb.debian.org/s ",
            "file:/s ",
        ] {
            for suite in ["x/y ", "x "] {
                let text = entry(
                    50_000,
                    &uri.repeat(20_000),
                    &suite.repeat(50_000),
                    "main a/b",
                );
                let (result, cost) = work(Format::Deb822, &text);
                assert_eq!(result, Err(TOO_LONG), "{uri}{suite}");
                assert!(cost <= most(&text), "{uri}{suite}: {cost}");
            }
        }
    }
}
