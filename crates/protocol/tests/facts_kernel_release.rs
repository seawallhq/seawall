//! The arguments of `kernel_release`.

mod common;

use protocol::facts::Fact;

#[test]
fn arguments() {
    common::takes_no_argument(Fact::KernelRelease);
}
