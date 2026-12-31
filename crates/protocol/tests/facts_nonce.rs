//! The argument of `nonce`.

use crate::common;

use protocol::facts::Fact;

use common::takes_one_argument;

#[test]
fn arguments() {
    takes_one_argument(
        Fact::Nonce,
        "0123456789abcdef0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF",
    );
}
