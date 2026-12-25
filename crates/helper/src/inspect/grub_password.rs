//! The read of `grub_password`.

use protocol::parse::grub;

use super::{Cannot, Host, optional};

const GRUB_CFG: &str = "/boot/grub/grub.cfg";

pub(super) fn grub_password(host: &dyn Host) -> Result<String, Cannot> {
    Ok(grub::password(&optional(host, GRUB_CFG)?).to_string())
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    #[test]
    fn grub_password_reads_the_menu() {
        let read = |fake: Fake| fake.read(Fact::GrubPassword, None);
        let text = "set superusers=\"root\"\npassword_pbkdf2 root grub.pbkdf2.x\n";
        assert_eq!(read(Fake::new().file(GRUB_CFG, text)), Ok("set".into()));
        assert_eq!(read(Fake::new()), Ok("unset".into()));
        for fake in [
            Fake::new().denied(GRUB_CFG),
            Fake::new().folder(GRUB_CFG, &[]),
        ] {
            assert_eq!(
                read(fake).unwrap_err(),
                "/boot/grub/grub.cfg cannot be read"
            );
        }
    }
}
