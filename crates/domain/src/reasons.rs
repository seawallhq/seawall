//! The reasons that domain assessment writes when something did not happen.
//!
//! A closed list: docs/designs/domain_assessment.md, "Reasons", gives each name, where it is
//! written and what it means.

use std::fmt;

/// Why a request was refused or a check has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The lookup service did not answer on its socket in time.
    LookupUnavailable,
    /// The response of the lookup service failed the second parse.
    LookupBadOutput,
}

impl Reason {
    /// Every reason of the list.
    pub const ALL: [Reason; 2] = [Reason::LookupUnavailable, Reason::LookupBadOutput];

    /// The name that a record line and a response carry.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::LookupUnavailable => "lookup_unavailable",
            Reason::LookupBadOutput => "lookup_bad_output",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_is_in_the_table_of_the_spec() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/designs/domain_assessment.md"
        );
        let spec = std::fs::read_to_string(path).expect("the spec");
        let (_, section) = spec.split_once("\n### Reasons\n").expect("the section");
        let (section, _) = section.split_once("\n### ").expect("the next section");
        let names: Vec<&str> = section
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split(" | ").next())
            .flat_map(|cell| cell.split(", "))
            .map(|name| name.trim_matches('`'))
            .collect();
        for reason in Reason::ALL {
            assert!(names.contains(&reason.as_str()), "{reason}");
        }
    }
}
