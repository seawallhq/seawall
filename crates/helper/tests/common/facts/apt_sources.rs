//! The cases of `apt_sources` and `apt_sources_unsigned`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    [Fact::AptSources, Fact::AptSourcesUnsigned]
        .map(|fact| {
            let mut cases = FactCases::new(
                fact,
                Counts {
                    refused: 1,
                    accepted: 1,
                    refused_in_batch: 1,
                    unknown_ids: 0,
                },
            );
            let reason = format!("{} takes no argument", fact.name());
            cases.refuse(&["extra"], &reason);
            cases.accept(&[]);
            cases
        })
        .into()
}
