//! The read of `banner`.

use protocol::parse::banner;
use protocol::tables::BANNERS;

use super::{Cannot, Host, existing};

pub(super) fn banner(host: &dyn Host, id: &str) -> Result<String, Cannot> {
    let entry = BANNERS.iter().find(|(key, _)| *key == id);
    let (_, path) = entry.ok_or_else(|| Cannot::new("the banner id is not valid"))?;
    let text = existing(host, path)?;
    let value = text.map_or("absent", |text| banner::os_info(id, &text));
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use super::*;
    use crate::inspect::testing::*;

    #[test]
    fn banner_reads_the_file_of_the_id() {
        for (id, path) in BANNERS {
            let read = |fake: Fake| fake.read(Fact::Banner, Some(id));
            assert_eq!(
                read(Fake::new().file(path, "Debian 13\n")),
                Ok("os-info".into())
            );
            let escape = if id == "issue" {
                "os-info"
            } else {
                "no-os-info"
            };
            assert_eq!(read(Fake::new().file(path, "\\r\n")), Ok(escape.into()));
            assert_eq!(read(Fake::new().file(path, "")), Ok("no-os-info".into()));
            assert_eq!(read(Fake::new()), Ok("absent".into()));
            for fake in [Fake::new().denied(path), Fake::new().folder(path, &[])] {
                assert_eq!(read(fake), Err(format!("{path} cannot be read")));
            }
        }
    }
}
