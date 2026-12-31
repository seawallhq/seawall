//! The arguments of `kernel_release`.

use crate::common;

use protocol::facts::Fact;

#[test]
fn arguments() {
    common::takes_no_argument(Fact::KernelRelease);
}
