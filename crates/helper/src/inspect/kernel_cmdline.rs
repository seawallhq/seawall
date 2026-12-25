//! The read of `kernel_cmdline`.

use protocol::parse::cmdline;

use super::{Cannot, Host, required};

const CMDLINE: &str = "/proc/cmdline";

pub(super) fn kernel_cmdline(host: &dyn Host, parameter: &str) -> Result<String, Cannot> {
    Ok(cmdline::parameter(parameter, &required(host, CMDLINE)?))
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    #[test]
    fn kernel_cmdline_reads_proc() {
        let read = |fake: Fake| fake.read(Fact::KernelCmdline, Some("audit"));
        assert_eq!(
            read(Fake::new().file(CMDLINE, "ro audit=1\n")),
            Ok("1".into())
        );
        for fake in [
            Fake::new(),
            Fake::new().denied(CMDLINE),
            Fake::new().folder(CMDLINE, &[]),
        ] {
            assert_eq!(
                read(fake).unwrap_err(),
                "/proc/cmdline is missing or unreadable"
            );
        }
    }
}
