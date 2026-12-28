//! The read of `grub_password`.

use protocol::names;
use protocol::parse::grub;

use super::{Cannot, Host, no_known_name, optional};

pub(super) fn grub_password(host: &dyn Host) -> Result<String, Cannot> {
    let path = names::GRUB_CFG.get(host.family());
    let text = optional(host, path.ok_or_else(|| no_known_name("grub_cfg"))?)?;
    Ok(grub::password(&text).to_string())
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    const GRUB_CFG: &str = names::GRUB_CFG.debian;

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
