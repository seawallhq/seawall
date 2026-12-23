//! Custom profiles: a built-in profile with some checks added and some removed.
//!
//! "Custom profiles" of docs/designs/check_library_profiles.md gives the form and the reasons.
//! [`parse_profile`] takes the name and the text of a profile and reads no file.
//! [`Library::resolve`] gives the checks of the profile.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

use crate::format::{self, valid_id};
use crate::library::Library;

/// The most bytes of the text of a profile.
const MAX_BYTES: usize = 64 * 1024;

/// The most entries of `add`, and of `remove`, as written: a repeated id counts each time.
const MAX_IDS: usize = 512;

/// The most characters of a message of the `toml` crate, which can quote a key of any length.
const MAX_TOML_MESSAGE: usize = 200;

/// The mark of a check line whose check runs only because another check requires it. A profile of
/// this name would make its own lines look like such lines.
const REQUIREMENT: &str = "requirement";

/// A built-in profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltIn {
    /// `baseline`.
    Baseline,
    /// `strict`.
    Strict,
}

impl BuiltIn {
    /// The name of the profile, as [`Library::profile`] takes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Strict => "strict",
        }
    }
}

/// A custom profile. [`Library::resolve`] gives its checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProfile {
    /// The name of the profile.
    pub name: String,
    /// The built-in profile that it changes.
    pub base: BuiltIn,
    /// The ids of the checks that it adds to the base.
    pub add: BTreeSet<String>,
    /// The ids of the checks that it takes off the base.
    pub remove: BTreeSet<String>,
}

/// Why a custom profile is not valid. [`ProfileError::detail`] gives the reason as one word, and
/// `Display` a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// The file cannot be used, such as a text over 64 KiB.
    File(String),
    /// The name, the TOML, a key, a value, the length of a list or the form of an id is wrong.
    Form(String),
    /// The library has no check of this id.
    UnknownCheck(String),
    /// This id is in both `add` and `remove`.
    AddAndRemove(String),
}

impl ProfileError {
    /// The reason: `file`, `form`, `unknown_check` or `add_and_remove`.
    pub fn detail(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::Form(_) => "form",
            Self::UnknownCheck(_) => "unknown_check",
            Self::AddAndRemove(_) => "add_and_remove",
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(m) | Self::Form(m) => f.write_str(m),
            Self::UnknownCheck(id) => write!(f, "the library has no check `{id}`"),
            Self::AddAndRemove(id) => write!(f, "`{id}` is in both `add` and `remove`"),
        }
    }
}

impl std::error::Error for ProfileError {}

/// `base` is a string here, because a derived enum also accepts a table such as
/// `{ strict = {} }`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    base: String,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

/// The custom profile of this name and TOML text, checked against the library. A text with more
/// than one fault always gives the same reason: the checks run in the order of this function.
pub fn parse_profile(
    name: &str,
    text: &str,
    library: &Library,
) -> Result<CustomProfile, ProfileError> {
    if text.len() > MAX_BYTES {
        return Err(ProfileError::File(format!(
            "the profile is over {MAX_BYTES} bytes"
        )));
    }
    check_name(name)?;
    let raw: RawProfile = toml::from_str(text).map_err(|e| toml_error(text, &e))?;
    let base = match raw.base.as_str() {
        "baseline" => BuiltIn::Baseline,
        "strict" => BuiltIn::Strict,
        _ => return Err(form("`base` is not `baseline` or `strict`")),
    };
    let lists = [("add", &raw.add), ("remove", &raw.remove)];
    for (key, ids) in lists {
        if ids.len() > MAX_IDS {
            return Err(form(format!("`{key}` has more than {MAX_IDS} entries")));
        }
    }
    for (key, ids) in lists {
        if let Some(i) = ids.iter().position(|id| !valid_id(id)) {
            let entry = i + 1;
            return Err(form(format!(
                "entry {entry} of `{key}` does not have the form of a check id"
            )));
        }
    }
    if let Some(id) = raw
        .add
        .iter()
        .chain(&raw.remove)
        .find(|id| library.check(id).is_none())
    {
        return Err(ProfileError::UnknownCheck(id.clone()));
    }
    let add: BTreeSet<String> = raw.add.into_iter().collect();
    let remove: BTreeSet<String> = raw.remove.into_iter().collect();
    if let Some(id) = add.intersection(&remove).next() {
        return Err(ProfileError::AddAndRemove(id.clone()));
    }
    Ok(CustomProfile {
        name: name.to_string(),
        base,
        add,
        remove,
    })
}

fn form(message: impl Into<String>) -> ProfileError {
    ProfileError::Form(message.into())
}

/// Refuses a name that does not match `^[a-z0-9][a-z0-9-]{0,31}$` or that is reserved.
fn check_name(name: &str) -> Result<(), ProfileError> {
    // An id has the same form with up to 64 characters.
    if !valid_id(name) || name.len() > 32 {
        return Err(form(
            "the name of the profile is not 1 to 32 characters of a-z, 0-9 and -, or starts with -",
        ));
    }
    if format::PROFILES.contains(&name) || name == REQUIREMENT {
        return Err(form(format!("the profile name `{name}` is reserved")));
    }
    Ok(())
}

/// The error of a text that is not TOML or does not have the keys and types of a profile, with its
/// line. The message can quote the text, so it is cut and holds no control character.
fn toml_error(text: &str, error: &toml::de::Error) -> ProfileError {
    let message: String = error
        .message()
        .chars()
        .take(MAX_TOML_MESSAGE)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let before = error
        .span()
        .and_then(|span| text.as_bytes().get(..span.start));
    form(match before {
        Some(before) => {
            let line = 1 + before.iter().filter(|byte| **byte == b'\n').count();
            format!("line {line}: {message}")
        }
        None => message,
    })
}
