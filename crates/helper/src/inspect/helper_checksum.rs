//! The read of `helper_checksum`: the bytes of the installed helper.

use std::path::Path;

use sha2::{Digest, Sha256};

use super::{Cannot, Host};

/// The path of the installed helper, which `helper_checksum` hashes.
pub const HELPER_PATH: &str = "/usr/local/sbin/seawall-helper";

pub(super) fn helper_checksum(host: &dyn Host) -> Result<String, Cannot> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hasher = Sha256::new();
    host.read_no_follow(Path::new(HELPER_PATH), &mut |bytes| hasher.update(bytes))
        .map_err(|_| Cannot::new("sha256sum failed"))?;
    let mut hex = String::with_capacity(64);
    for b in hasher.finalize().iter() {
        hex.push(char::from(HEX[usize::from(b >> 4)]));
        hex.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use protocol::facts::Fact;

    use crate::inspect::testing::*;

    #[test]
    fn helper_checksum_hashes_the_file() {
        let mut fake = Fake::new();
        fake.helper = Some(b"abc".to_vec());
        assert_eq!(
            fake.read(Fact::HelperChecksum, None).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut big = Fake::new();
        big.helper = Some(vec![7u8; 200_000]);
        assert_eq!(
            big.read(Fact::HelperChecksum, None).unwrap(),
            protocol::sums::sha256_hex(&[7u8; 200_000])
        );
        assert_eq!(
            Fake::new().read(Fact::HelperChecksum, None).unwrap_err(),
            "sha256sum failed"
        );
    }
}
