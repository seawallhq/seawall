//! `banner`: whether the text that a person sees at a login tells the system or its version.

/// The escapes of `agetty` that print the system, its release, its version or its machine type.
const ESCAPES: [char; 5] = ['S', 's', 'r', 'm', 'v'];

/// `os-info` or `no-os-info` for the banner of the id. The name of the system alone is no such
/// information, because the stock `/etc/motd` of Debian has it: a version number must follow it.
///
/// Only `agetty` replaces the escapes, and it reads `/etc/issue`. In the other banners, a backslash
/// is a part of the text.
pub fn os_info(id: &str, text: &str) -> &'static str {
    let lower = text.to_ascii_lowercase();
    if (id == "issue" && has_escape(text))
        || ["debian", "ubuntu"].iter().any(|n| has_version(&lower, n))
    {
        "os-info"
    } else {
        "no-os-info"
    }
}

/// Whether the text has one of [`ESCAPES`]. Two backslashes are one backslash of the text.
fn has_escape(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.next().is_some_and(|next| ESCAPES.contains(&next)) {
            return true;
        }
    }
    false
}

/// Whether the name stands before a version number, with `GNU/Linux` between them or not. The text
/// and the name are in lower case.
fn has_version(text: &str, name: &str) -> bool {
    text.split(name).skip(1).any(|after| {
        let mut words = after.split([' ', '\t']);
        // The name ends here, so `Debian13` is another word.
        if words.next() != Some("") {
            return false;
        }
        let mut words = words.filter(|w| !w.is_empty()).peekable();
        words.next_if_eq(&"gnu/linux");
        words
            .next()
            .is_some_and(|word| word.starts_with(|c: char| c.is_ascii_digit()))
    })
}
