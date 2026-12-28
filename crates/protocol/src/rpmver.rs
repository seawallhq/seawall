//! RPM version form and order, as `rpm-version(7)` gives them. The order is not the Debian one of
//! [`debver`](crate::debver), so this module shares nothing with it.

use std::cmp::Ordering;

/// An RPM version: `[epoch:]version[-release]`. Only [`Self::parse`] makes one, so only a text of
/// the right form can be compared.
///
/// It has no `Ord` and no `PartialEq`: `1.05` and `1.5` are equal in this order and are different
/// texts.
#[derive(Debug, Clone, Copy)]
pub struct RpmVersion<'a> {
    epoch: u32,
    version: &'a str,
    release: Option<&'a str>,
}

impl<'a> RpmVersion<'a> {
    /// Reads a version. The epoch is a decimal that fits in 32 bits, and no epoch is 0. The version
    /// and the release hold ASCII letters, digits and `._+~^`, with at least one letter or digit in
    /// each. `None` for any other text, also for some that RPM itself reads, such as `1.0-` or
    /// `1-2-3`.
    ///
    /// The words `not-installed` and `not-found` have the form of an RPM version, so a caller checks
    /// for such a word first.
    pub fn parse(text: &'a str) -> Option<Self> {
        let (epoch, rest) = match text.split_once(':') {
            Some((epoch, rest)) => (parse_epoch(epoch)?, rest),
            None => (0, text),
        };
        let (version, release) = match rest.split_once('-') {
            Some((version, release)) => (version, Some(release)),
            None => (rest, None),
        };
        (valid_part(version) && release.is_none_or(valid_part)).then_some(Self {
            epoch,
            version,
            release,
        })
    }

    /// Compares the epochs as numbers, then the versions, then the releases. A missing release is
    /// older than any release.
    pub fn compare(&self, other: &RpmVersion<'_>) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare_part(self.version, other.version))
            .then_with(|| match (self.release, other.release) {
                (Some(a), Some(b)) => compare_part(a, b),
                (a, b) => a.is_some().cmp(&b.is_some()),
            })
    }
}

/// The digits are checked first, because `str::parse` also takes a leading `+`.
fn parse_epoch(epoch: &str) -> Option<u32> {
    let digits = epoch.bytes().all(|c| c.is_ascii_digit());
    digits.then(|| epoch.parse().ok()).flatten()
}

fn valid_part(part: &str) -> bool {
    part.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'~' | b'^'))
        && part.bytes().any(|c| c.is_ascii_alphanumeric())
}

/// One step of a version or a release. The variants stand from old to new, and the derived order
/// compares the variant first and then its fields from left to right.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Segment<'a> {
    Tilde,
    End,
    Caret,
    /// Letters compare by their bytes.
    Letters(&'a str),
    /// The number of digits and the digits, without leading zeros. So numbers of any length compare
    /// by their value.
    Digits(usize, &'a str),
}

/// The first segment of the part after any separators, and the text after it.
fn next_segment(part: &str) -> (Segment<'_>, &str) {
    let part = part.trim_start_matches(['.', '_', '+']);
    let run =
        |in_run: fn(&char) -> bool| part.split_at(part.find(|c| !in_run(&c)).unwrap_or(part.len()));
    match part.chars().next() {
        None => (Segment::End, part),
        Some('~') => (Segment::Tilde, &part[1..]),
        Some('^') => (Segment::Caret, &part[1..]),
        Some('0'..='9') => {
            let (digits, rest) = run(char::is_ascii_digit);
            let digits = digits.trim_start_matches('0');
            (Segment::Digits(digits.len(), digits), rest)
        }
        // `valid_part` lets in nothing else.
        Some(_) => {
            let (letters, rest) = run(char::is_ascii_alphabetic);
            (Segment::Letters(letters), rest)
        }
    }
}

/// Compares two versions or two releases segment by segment, up to the first difference.
fn compare_part(mut a: &str, mut b: &str) -> Ordering {
    loop {
        let (segment_a, rest_a) = next_segment(a);
        let (segment_b, rest_b) = next_segment(b);
        let order = segment_a.cmp(&segment_b);
        if order != Ordering::Equal || segment_a == Segment::End {
            return order;
        }
        (a, b) = (rest_a, rest_b);
    }
}
