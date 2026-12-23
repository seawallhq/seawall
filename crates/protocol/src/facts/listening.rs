//! Who can reach a port: `listening`.

use super::{ArgForm, Arguments, FactRecord, MAX_OUTPUT, ValueForm};
use crate::args::valid_port;
use crate::tables::LISTENING_VALUES;

/// `listening <port>`
pub(super) const LISTENING: FactRecord = FactRecord {
    name: "listening",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::word(valid_port)],
        takes: "one port",
        refusal: "the port is not valid",
        fit: None,
    },
    value: ValueForm::one_line(|value| LISTENING_VALUES.contains(&value)),
    max_output: MAX_OUTPUT,
};

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::Listening,
            Shape {
                max_output: 65_536,
                unset_words: UNSET,
                multi_line: false,
                fields: 0,
                arguments: 1,
                unknown_id: None,
            },
        );
        takes(Fact::Listening, &["22"], &["022"]);
        prints(
            Fact::Listening,
            &[
                "not-listening",
                "local-only",
                "non-local firewall=allowed",
                "non-local firewall=restricted",
                "non-local firewall=blocked",
            ],
            &["", "non-local", "non-local firewall=open"],
        );
    }
}
