//! The read of `apt_setting`: `apt-config dump` of the one key, so no other setting of APT is read.

use protocol::parse::apt_config;
use protocol::tables::{APT_KEYS, Program};

use super::{Cannot, Host, run_ok};

pub(super) fn apt_setting(host: &dyn Host, key: &str) -> Result<String, Cannot> {
    let entry = APT_KEYS.iter().find(|(known, _)| *known == key);
    let (_, kind) = entry.ok_or_else(|| Cannot::new("the APT key is not valid"))?;
    let failed = "apt-config dump failed";
    let out = run_ok(host, Program::AptConfig, &["dump", key], failed)?;
    Ok(apt_config::setting(key, *kind, &out)?)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    #[test]
    fn apt_setting_asks_for_one_key() {
        let key = "APT::Get::AllowUnauthenticated";
        let command = format!("apt-config dump {key}");
        let read = |fake: Fake| fake.read(Fact::AptSetting, Some(key));
        let set = Fake::new().program(&command, 0, &format!("{key} \"1\";\n"));
        assert_eq!(read(set), Ok("true".into()));
        assert_eq!(
            read(Fake::new().program(&command, 0, "")),
            Ok("unset".into())
        );
        for fake in [
            Fake::new(),
            Fake::new().signal(&command),
            Fake::new().program(&command, 100, &format!("{key} \"0\";\n")),
        ] {
            assert_eq!(read(fake).unwrap_err(), "apt-config dump failed");
        }
    }
}
