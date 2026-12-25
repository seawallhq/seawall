//! The read of `kernel_release`: the `uname` system call.

use super::{Cannot, Host};

pub(super) fn kernel_release(host: &dyn Host) -> Result<String, Cannot> {
    Ok(host.kernel_release())
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    #[test]
    fn kernel_release_checks_its_form() {
        let mut fake = Fake::new();
        assert_eq!(
            fake.read(Fact::KernelRelease, None),
            Ok("6.8.0-155-generic".into())
        );
        fake.kernel_release = "6.8 0".to_string();
        assert_eq!(
            fake.read(Fact::KernelRelease, None).unwrap_err(),
            "the value has an unexpected form"
        );
    }
}
