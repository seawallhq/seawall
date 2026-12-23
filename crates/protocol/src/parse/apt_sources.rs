//! `apt_sources`: the package sources of `/etc/apt/sources.list` and of the files of
//! `/etc/apt/sources.list.d`, as apt reads them. A file has one of two forms ([`Format`]): one
//! line per source, or deb822 entries of several fields.
//!
//! A malformed entry makes the fact unreadable. The names and values of options are not checked, so
//! the fact prints a source that apt refuses for a bad `signed-by`. Eleven things that apt lets pass,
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
//! *   a line of a one-line file with an `@` or `%40` in its comment, when the host of its URI is not
//!     one of [`is_public`]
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
//! after the first one, in a suite, in a component or in the comment of a source is refused, and so is
//! a URI that looks like the first part of such a password.

use super::{ParseError, is_space};
use crate::facts::{MAX_OUTPUT, escape, escape_with, valid_escaped};

/// The types of a source.
pub(crate) const TYPES: [&str; 2] = ["deb", "deb-src"];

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
    let mut value = Value(String::new());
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
    if value.0.is_empty() {
        return Ok("none".to_string());
    }
    Ok(value.0)
}

/// The lines of the value so far.
struct Value(String);

impl Value {
    /// Adds a line of printed fields. It fails once the value, with its line feed, is over the
    /// output limit, so a short file with a large product of fields ends at once.
    fn add(&mut self, fields: [&str; 4]) -> Result<(), ParseError> {
        if !self.0.is_empty() {
            self.0.push('\n');
        }
        self.0.push_str(&fields.join(" "));
        if self.0.len() >= MAX_OUTPUT {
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
/// URI: [`hide_word`] changes nothing in them.
pub(crate) fn valid_words(uri: &str, suite: &str, components: &str) -> bool {
    let host = Host::of(uri);
    let same = |word: &str| hide_word(word, host) == word;
    same(suite) && components.split(',').all(same)
}

/// Where the last `@` or `%40` of the text starts and ends.
fn last_at(text: &[u8]) -> Option<(usize, usize)> {
    let plain = text.iter().rposition(|&c| c == b'@').map(|i| (i, i + 1));
    let encoded = text
        .windows(3)
        .rposition(|w| w == b"%40")
        .map(|i| (i, i + 3));
    plain.max(encoded)
}

/// The URI as the fact prints it.
fn uri(word: &[u8]) -> Result<String, ParseError> {
    hide(&escape(word))
}

/// The URI, as [`escape`] prints it, without its secrets.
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

/// A suite or a component, as [`escape`] prints it, without its secrets. apt puts it into the path
/// of the URL, so a path or a query can stand in it.
///
/// *   After a URI of [`Host::Local`], it prints as it is.
/// *   After one of [`Host::Public`], it prints unless a `?` or `#` is in it.
/// *   After any other one, it prints when it has only ASCII letters, digits, `.`, `-`, `_`, `+` and
///     `~`, and when it is `/` or `./`.
///
/// Otherwise it is `***`, or `***/` when it ends in `/`.
fn hide_word(word: &str, host: Host) -> &str {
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
        None if starts_a_password(text.as_bytes()) => Err(CREDENTIALS),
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

/// Whether a URI with no `@` can be the first part of a user and password that a blank cut: the
/// text up to the first `/` has a colon with more than a port after it. The colons of an address
/// in brackets do not count.
fn starts_a_password(rest: &[u8]) -> bool {
    let after_brackets = match rest.first() {
        Some(b'[') => rest.iter().position(|&c| c == b']').map_or(0, |i| i + 1),
        _ => 0,
    };
    let authority = rest[after_brackets..]
        .split(|&c| c == b'/')
        .next()
        .unwrap_or_default();
    authority
        .iter()
        .position(|&c| c == b':')
        .is_some_and(|colon| !authority[colon + 1..].iter().all(u8::is_ascii_digit))
}

/// A suite or a component: not empty, and with no part of a password.
fn checked(word: &[u8]) -> Result<&[u8], ParseError> {
    if word.is_empty() {
        return Err(FORM);
    }
    if last_at(word).is_some() {
        return Err(CREDENTIALS);
    }
    Ok(word)
}

/// The components as one field, `-` for none. A comma inside a component has an escape.
fn components(words: &[&[u8]], host: Host) -> Result<String, ParseError> {
    if words.is_empty() {
        return Ok("-".to_string());
    }
    let words = words
        .iter()
        .map(|word| {
            let word = escape_with(checked(word)?, b",");
            Ok(hide_word(&word, host).to_string())
        })
        .collect::<Result<Vec<String>, ParseError>>()?;
    Ok(words.join(","))
}

/// A suite that ends in `/` is a path and has no component. Any other has at least one.
fn check_suite(suite: &[u8], has_components: bool) -> Result<(), ParseError> {
    if checked(suite)?.ends_with(b"/") == has_components {
        return Err(FORM);
    }
    Ok(())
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
    if let Some(options) = rest.strip_prefix(b"[") {
        rest = after_options(options)?;
    }
    let source = uri(&word(&mut rest)?.ok_or(FORM)?)?;
    let suite = word(&mut rest)?.ok_or(FORM)?;
    let mut words = Vec::new();
    while let Some(word) = word(&mut rest)? {
        words.push(word);
    }
    check_suite(&suite, !words.is_empty())?;
    let host = Host::of(&source);
    // The `#` can be a part of a password, and its `@` then stands in the comment.
    if host == Host::Other && last_at(comment.as_bytes()).is_some() {
        return Err(CREDENTIALS);
    }
    let words: Vec<&[u8]> = words.iter().map(Vec::as_slice).collect();
    let suite = escape(&suite);
    let components = components(&words, host)?;
    value.add([kind, &source, hide_word(&suite, host), &components])
}

/// The text after the options, which start after their `[`. Each option is `<key>=<value>`, and the
/// last one can have the `]` at its end.
fn after_options(options: &[u8]) -> Result<&[u8], ParseError> {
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
            Some(at) if at > 0 && at + 1 < option.len() => {}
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

/// The fields of a deb822 entry that the fact reads, each as its words.
#[derive(Default)]
struct Entry<'a> {
    types: Option<Vec<&'a str>>,
    uris: Option<Vec<&'a str>>,
    suites: Option<Vec<&'a str>>,
    components: Option<Vec<&'a str>>,
    enabled: Option<Vec<&'a str>>,
}

impl<'a> Entry<'a> {
    fn field(&mut self, name: &str) -> Option<&mut Option<Vec<&'a str>>> {
        let fields = [
            ("Types", &mut self.types),
            ("URIs", &mut self.uris),
            ("Suites", &mut self.suites),
            ("Components", &mut self.components),
            ("Enabled", &mut self.enabled),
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
        let words = bytes(self.components);
        if uris.is_empty() || suites.is_empty() {
            return Err(FORM);
        }
        // The rest of a password that a blank cut.
        if uris.iter().skip(1).any(|uri| last_at(uri).is_some()) {
            return Err(CREDENTIALS);
        }
        let uris = uris.into_iter().map(uri).collect::<Result<Vec<_>, _>>()?;
        for suite in &suites {
            check_suite(suite, !words.is_empty())?;
        }
        for kind in types {
            for uri in &uris {
                let host = Host::of(uri);
                let components = components(&words, host)?;
                for suite in &suites {
                    value.add([kind, uri, hide_word(&escape(suite), host), &components])?;
                }
            }
        }
        Ok(())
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
