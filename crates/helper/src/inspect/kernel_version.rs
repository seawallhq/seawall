//! The read of `kernel_version`: the `uname` system call.

use protocol::parse::kernel_version;

use super::{Cannot, Host};

pub(super) fn kernel_version(host: &dyn Host) -> Result<String, Cannot> {
    Ok(kernel_version::kernel_version(
        &host.kernel_release(),
        &host.kernel_version(),
    ))
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    /// The fault: the two fields of `uname` change places.
    #[test]
    fn kernel_version_joins_both_fields_of_uname() {
        let fake = Fake::new();
        assert_eq!(
            fake.read(Fact::KernelVersion, None),
            Ok("6.8.0-155.155".into())
        );
    }
}
