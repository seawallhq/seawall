//! The listening sockets of a machine: `listening_ports`.

use super::forms::{PORT, YES_NO, sorted_lines, split_fields};
use super::{Arguments, Compares, FactRecord, FieldForm, ItemKey, MAX_LONG_OUTPUT, ValueForm};
use crate::parse::cgroup::valid_unit;

/// `listening_ports`: `none`, or lines `<tcp|udp> <port> <local|non-local> <unit or -> <yes|no>` with
/// no repeat, sorted field by field, the port as a number. Field 1 is only the protocol, so
/// `<protocol>/<port>` keys an item: with the protocol as the key, one accepted port would accept
/// every port of the protocol.
pub(super) const LISTENING_PORTS: FactRecord = FactRecord {
    name: "listening_ports",
    implemented: true,
    arguments: Arguments::NONE,
    value: ValueForm {
        item_key: ItemKey::FirstTwoFields('/'),
        ..ValueForm::lines(valid_ports, FIELDS, &[Compares::NotEmpty])
    },
    max_output: MAX_LONG_OUTPUT,
};

const FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&["tcp", "udp"]),
    PORT,
    FieldForm::OneOf(&["local", "non-local"]),
    // The full name of the service, scope or socket unit that opened the socket. `-` is "service unknown".
    FieldForm::Word(|word| word == "-" || valid_unit(word)),
    YES_NO,
];

fn valid_ports(value: &str) -> bool {
    value == "none"
        || sorted_lines(value, |line| {
            let f = split_fields(FIELDS, line)?;
            Some((f[0], f[1].parse::<u16>().ok()?, f[2], f[3], f[4]))
        })
}

#[cfg(test)]
mod tests {
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::ListeningPorts,
            Shape {
                max_output: 262_144,
                unset_words: UNSET,
                multi_line: true,
                fields: 5,
                arguments: 0,
                unknown_id: None,
            },
        );
        prints(
            Fact::ListeningPorts,
            &[
                "none",
                "tcp 22 non-local ssh.service yes",
                "tcp 1 local - no",
                "udp 65535 local user@1000.service no",
                "tcp 9 local - no\ntcp 10 local - no\ntcp 10 non-local - no\nudp 2 local - no",
                "tcp 22 local a.service no\ntcp 22 local b.scope no\ntcp 22 local c.socket no",
            ],
            &[
                "",
                "tcp 22 non-local ssh.service",
                "tcp 22 non-local ssh.service yes no",
                "tcp 0 local - no",
                "tcp 65536 local - no",
                "tcp 022 local - no",
                "sctp 22 local - no",
                "tcp 22 any - no",
                "tcp 22 local a b.service no",
                "tcp 22 local ssh no",
                "tcp 22 local .service no",
                "tcp 22 local - maybe",
                "tcp  22 local - no",
                "tcp 22 local - no\n",
                "none\ntcp 22 local - no",
                "tcp 22 local - no\nnone",
                "tcp 22 local - no\ntcp 22 local - no",
                "tcp 10 local - no\ntcp 9 local - no",
                "udp 1 local - no\ntcp 2 local - no",
            ],
        );
    }
}
