//! The read of `grub_password`.

use protocol::names;
use protocol::parse::grub;

use super::{Cannot, Host, no_known_name, optional};

pub(super) fn grub_password(host: &dyn Host) -> Result<String, Cannot> {
    let path = names::GRUB_CFG.get(host.family());
    let text = optional(host, path.ok_or_else(|| no_known_name("grub_cfg"))?)?;
    // In the Red Hat family, `grub.cfg` has the lines of a password also when nobody set one.
    let user_password = match names::GRUB_USER_CFG.get(host.family()).flatten() {
        Some(path) if grub::uses_user_cfg(&text) => grub::user_password(&optional(host, path)?),
        _ => true,
    };
    Ok(grub::password(&text, user_password).to_string())
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::family::OS_RELEASE;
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
        // The Red Hat family keeps the password in a file of its own.
        const USER_CFG: &str = "/boot/grub2/user.cfg";
        let stock = || {
            Fake::new().file(OS_RELEASE, "ID=\"almalinux\"\n").file(
                "/boot/grub2/grub.cfg",
                &fixture("grub", "almalinux-9.grub.cfg"),
            )
        };
        assert_eq!(read(stock()), Ok("unset".into()));
        let with_password = stock().file(USER_CFG, "GRUB2_PASSWORD=grub.pbkdf2.x\n");
        assert_eq!(read(with_password), Ok("set".into()));
        let closed = read(stock().denied(USER_CFG));
        assert_eq!(closed.unwrap_err(), "/boot/grub2/user.cfg cannot be read");
        // A `grub.cfg` with its own password does not need that file.
        let own = Fake::new()
            .file(OS_RELEASE, "ID=\"almalinux\"\n")
            .file("/boot/grub2/grub.cfg", text)
            .denied(USER_CFG);
        assert_eq!(read(own), Ok("set".into()));
    }
}
