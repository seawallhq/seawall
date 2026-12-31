//! The argument of `pending`.

use crate::common;

use protocol::facts::Fact;

use common::takes_no_argument;

#[test]
fn arguments() {
    takes_no_argument(Fact::Pending);
}
