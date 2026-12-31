//! The argument of `helper_checksum`.

use crate::common;

use protocol::facts::Fact;

use common::takes_no_argument;

#[test]
fn arguments() {
    takes_no_argument(Fact::HelperChecksum);
}
