//! The keys that sign the lists of Debian and Ubuntu. No other key counts, and none comes from a
//! server or from an archive.
//!
//! Each key is the body of its OpenPGP public key packet, in Base64. Debian signs with a subkey, and
//! the comment then names the primary key that it belongs to. A test compares each packet with its
//! fingerprint.

use base64ct::{Base64, Encoding};
use ring::digest;

use crate::request::Archive;

/// A key of an archive.
#[derive(Debug, Clone)]
pub struct Key {
    /// The archive whose lists it can sign.
    pub archive: Archive,
    /// The SHA-1 of the packet, by which a signature names its key. Some have its last 8 bytes only.
    pub fingerprint: [u8; 20],
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
}

impl Key {
    /// The RSA key of a version 4 public key packet.
    pub fn from_packet(archive: Archive, packet: &[u8]) -> Option<Self> {
        // The version, 4 bytes of time, and 1 for RSA.
        let (&[4, _, _, _, _, 1], rest) = packet.split_first_chunk()? else {
            return None;
        };
        let (modulus, rest) = number(rest)?;
        let (exponent, rest) = number(rest)?;
        if !rest.is_empty() {
            return None;
        }
        let mut digest = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        digest.update(&[0x99]);
        digest.update(&u16::try_from(packet.len()).ok()?.to_be_bytes());
        digest.update(packet);
        Some(Key {
            archive,
            fingerprint: digest.finish().as_ref().try_into().ok()?,
            modulus: modulus.to_vec(),
            exponent: exponent.to_vec(),
        })
    }
}

/// Splits off a number of OpenPGP: its length in bits, then its bytes from the first bit that is not
/// zero.
pub(crate) fn number(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (bits, rest) = bytes.split_first_chunk()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*bits)).div_ceil(8))
}

/// The built-in keys.
pub fn built_in() -> Vec<Key> {
    KEYS.iter()
        .filter_map(|(archive, packet)| {
            Key::from_packet(*archive, &Base64::decode_vec(packet).ok()?)
        })
        .collect()
}

const KEYS: [(Archive, &str); 8] = [
    // Debian 10: 0146DC6D4A0B2914BDED34DB648ACFD622F3D138
    // of the primary key 80D15823B7FD1561F9F7BCDDDC30D7C23CBBABEE
    (
        Archive::Debian,
        "BFyy5ecBEACuCqoxAbSIAGsR0AbpPDOn7BlXuv/YhWonKGcbK7T7Kg5xipqL154/xczfJmTVj3kUTT2DtEna\
         NpzKGELlOyuD4ZUn/V5Ky+516Bmf5CeoRnseubAmxgoUqGe1qTXVO++GzDTywozgpWjFlKYyAGrzg5Rb3kgv\
         JIz2+byB7X5piCvvR+VeEqd76jVUp4daWi+2YgalZont8IeP3mkOgmF7q5SSYQgnMys0hozsVDSvgZ0FjCoM\
         iZbTvMxFaTzQC/u5/p/7nFy/bvLbJbxmMoXm7RkpaWf5VlfgR9R0KAn/Qt5X+/2BVsJ5qc2oYkHqToOkq7oj\
         MbMpeLuscWLUaK6iJWDL1K/HbuJGklrKQvGcYWfwLsunOj2rTfiAYhYvBCeNPUV0/JrakVXVUc0VlDcmdBEn\
         ATzIaHD/lumWVpRQkq/J1Ja8EyA6xwQdB21GcDggxRescZUiFg39rBiSOG5t5Um6FuzFpAOql0Ch1qgjPbQ9\
         UF8T5cVt+csIHDGDNH+b6YTSJbUYI4FKgXDlI9AGKEIX888GOpCNkonPVu1S+u/uCks24sTIDRGwcEUaq2q9\
         PUrge/Hpjt2Lfn82b8mC3LZ7vm8xIZSbUH4bakWMTKlmO05yQ4dD2FU3iy+8wkYWepzBkhqAwX7ru3Baa/8B\
         VvkKi+xcsq/WpPOmVElaIQARAQAB",
    ),
    // Debian 11: A7236886F3CCCAAD148A27F80E98404D386FA1D9
    // of the primary key 1F89983E0081FDE018F3CC9673A4F27B8DD47936
    (
        Archive::Debian,
        "BGAEHQwBEAC8chuIZ+O2KpPEihNN2r7jRZSz9DRVoNePZO3LFSA0WTcoInH/ukUgmR0q+nqd4GCF/3/MbJqk\
         snJM5yHqwIAkZq+Uw6rO0rBjiMjHrTh6JfrKIiaoILp5l+nJZFRU9igDnnKv9wOrsODNyTZbxl3kkbbDJUh0\
         3UtMCtpt5/vlVa/bWf/zRZZp0p5wDgGs6JjNzne+DXunw/cUXxRfTpeDUtvaF6sCUuTabAlNJ36MRBAAxUVQ\
         Zi4hhU2zDdC7QS83Is507BryrGTXQQGnxGjYFukRWGPnk3ZYEG3SC8F7lO0xPp/gFIVWlrFdJXQozZRXVIU3\
         XtZXUwX8nKQRffIc3VdSoLhN76SVusZj0q14LR6wcxRzKTBAT+fSeXEbKA+JCVOyHYRhpyqmRlZqF12TqmA1\
         7PIie+DysnuY5PeqKDRzunrV9JS62+xzFSSEV5D4r9zo9OEAxGXMa8Z6mdErtpvEuf0iyt+1uEZ6fyk1mon1\
         DyNMchBH7LM/4v33V7Wvl76GjEh+Mx82l0J1WEA6DfQh99dpNDfj2Eg5cUlTIpwZ9i4dSU4IUQ5flsPBqZXD\
         kqDvJPIUT3qm1zJwsH6V61Oxjj5DL+yvfKQGceO26IYFTQPkhmPN3lBZZkOzHYSIlrtXXiyU/I0KBc9mjXlt\
         w8YDdS7asYfHvQAQ72E3TQARAQAB",
    ),
    // Debian 12: 4CB50190207B4758A3F73A796ED0E7B82643E131
    // of the primary key B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8
    (
        Archive::Debian,
        "BGPL0BUBEADlIikS7hDU7PG64tF5vOTdUSBui36HPoe0t7wfobtkDCzKsm8lVyz7DAgo+Ikj6zF7ocM7t8Pr\
         N8b0c2dNRw5GDcVMxdNEC06/Beu78mWncrH/YMrWBblSYDEQcURpZHtyMU9C5JwCJT1+A8rOT/ukHTmbZJvR\
         /DhFMxl5JAUBqYm2MzRo+yCCTnDXIuPS+BjP5Ms5wxZ1AfEHxw+6QY/5vGqRhplI78D1DoFbRSUe17n3JSB5\
         CQnqOJfqaaXXkE4PLmdnpViKhDQGdAm4+li/stqFvw4ZZg7hR5IL3/4SpXE7UDBiB9tmTUCo43qiqFU549iR\
         d4EMvMSUPvZ3P2GQ910SAwirTL7NGQccFoKGB2NxPM0YRP8scqrgF/7vAU2iEuDt8ObZdbZeg79rCDY162/B\
         UwHMHuLbqOcbSYEq2JOEnW1CKIdjIJ9vJsOCGrz9BzTN2hUGvxZemP1ZBiyAqK9VE3t/vXb0wB5I8NC2x7qv\
         YHlIrg6kefoWXfkgRkwnYpmX0ywtLF2t3U7xfDYksQd8kP/025YCYeB0t+0ODiDHNlFnmVEU5bx2L9Hw7SCl\
         AnOoZdCKd3mhrXl4Dlc61NtAnnBybWNsFIXJBOJcTIX1PYdcBA7BPBgerpgAYVELerhZukshAWmmqaAXm/8c\
         hoSeWEdfnBUpvtmdgG8AtwARAQAB",
    ),
    // Debian 13: B8E5F13176D2A7A75220028078DBA3BC47EF2265
    // of the primary key 04B54C3CDCA79751B16BC6B5225629DF75B188BD
    (
        Archive::Debian,
        "BGfpPhUBEACygnWLGoIlLzcdlGoqPilLsgSQb/PN4pw+o3UJMfmWNtHulhVm/bpQr+ut/4POrp19kxaYU0tB\
         5vcPPAz5PpG00kw47c42XO0WAngq+Z8c/X7pDu0prGiTXHnWf0rINHXn403SN7EISGClSiTiU7l8jOhClUy3\
         ZbVNMYFGzVa5VfBSzp8i7QBcAH3YS+FdE1vQQI3vZ13T25s3nghT6AHCmTnSRdHjdEoKY8/FpTTlLc+x3Q3i\
         5qqUYwwj9rOd2FtyZ+pudOIW/CQX0+PGeNTGkVkuDiCA8B4vzZ8nJyMnoQ8AeDLsb9PVkzPCL9NwtB0Wrat5\
         mcAq00oQGD3J8OKNtRHux76fIA/M1VemjxKbC79knGfCYaOtyNC7NasjcKnOJLuy5DlNnnXkXpmQCO6f2mWe\
         tsq7qUAZaW02u7sQ4QLs+zK+cwz5Fcni5Lo0FRfsWdIVGYJjtxZZY0Lh7qRzYESv/KIhxnq8Iim+/rtWfHrP\
         cq9hjykFQ3vtZKFfIhhDJMg6cNh+ev+JrHb+2RcEnogtYxyHmh9Eb0iSvYN7Uxi8hc/wdmn6+l/J/vSrjXrN\
         z8f9mUt48MjLpkssMPVHfM2mPaLoqBINP7zS3uVLZ5maYUaRJDTkg72es9DFg9t3DxVSCwsPTet8MDRPDEFV\
         7q2cDXTqHoV0JzrbFcWBQwARAQAB",
    ),
    // Debian 11, security: ED541312A33F1128F10B1C6C54404762BBB6E853
    // of the primary key AC530D520F2F3269F5E98313A48449044AAD5C5D
    (
        Archive::DebianSecurity,
        "BGAEHLABEADrzFhCqk4pzchO4otMWxxRHoDIWAJEnR5upFQ3AwbudSP68+mMMPeMb707PNfaC8T6dRghMG5Z\
         68t5g+DWd70nnn87yvOgRV9erUVJgFD+KoBNz1CjRRFgt/LaBihSjgKqRMPUwqAis8kwEO6o+uI7cHiFttCh\
         yfBaWS/SZKCJmUi6dgFQO4JiZfmlFlQCekwQZphhlgZeUrd952F75ZqDgtQgVnFvKhtMBkYfNX7UINP5Jcxk\
         BJU1slOArjwIQp8GCnHJznDlT43Hafq4L7ycHNNv6l9ViN2TyRTqq++YpffXKq3qEhJjuoSRC+xlFBnADaKq\
         llE3uEiGIt0fe2qpThfTskvfqNAbn5dHPU2WA2kUyayFbOA9o8SdoGjePZM7QInxDWH0vsMxOuGLW4DTpUeF\
         7xEbNw/tPL8IoKgE3sgKX8UbP1R+4Pxty1XCASGCQh3Z0k/wIJU3AEO4lr8C5YRSdmkmB9K6TFYwZkpUyZr6\
         ihyyOsC5wttnObwE5zWMztEofTaJM+p31FIzSa7mZGyCGAtTobvvGhLgy04Yq78A0dN1SFg3hdwYRUHZHSn5\
         H2bcwGPC6+61hsW9x6W0frJXpAunc3JS49oOm3uPM7BOgM9npP/5ldX2qwD3o6ZgNrwvQeYp3UfVyjZ7Qirh\
         VNikRwkoYbMPcX0FCHDqSwARAQAB",
    ),
    // Debian 12, security: B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8
    // of the primary key 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0
    (
        Archive::DebianSecurity,
        "BGPL0F0BEADg0ux+DJGosdzyReAND8zy7WXNY1HbaXW57gyAkNLq6VkSdlj+VxEdZUbOJxhQZ1hLz/uPYK0+\
         htMeCPfJ0IFmJYo96nU1oA3GN7TC5WioorWmh5ncnIX+VV11yo33BQHVlv/P52TQQQCWY4Mn7zp7d5Btsjbi\
         aGYqddLadQKUIW7ErMToYnQws+Dh9AfVVy0IsYtnMd7lE2xdG3W//vuf4/Rr8dxRGMWcQlNlD/Rv2LgW+pPt\
         XJ9jHi6vdg5XxWY04ck+kNBM1o1mCoSP8jtIVNsJjMmufqlxn30BbH3C5vA0BQwnDEssReu4O1a7mqXaYry5\
         R+OTd3txyMh6riM1+t5eZujEjhJiTsq2GIJu+/fFv11Q5L+8wOPmTFaUN7Pg73H00a9JbUNE6p1XuLVJ8qc1\
         EpbBxYYqLZKHWlicq3BgYq/MFORVCuMhFaokv5ZuJAFLTZORBetkHBgJ0ns35B/6yJtM1nw94KDYm95HHnmC\
         Y81dbmQBxfhy5C0wLwokaGuRWBCnvH91WDjWSx54MsIb53x75onuH0GZB0P1+981sNJubEuE+1J91xkJI3xv\
         Atfo3jERO7LYwsiSZOvu+HgPy0X1900rTRSXgsD8b0nMjEBQP0f2d9i+Jc/l6dXxxU4xLO8bLH24O0FLjOqW\
         Rmvwa8Bdc9bc/0nTvVXLawARAQAB",
    ),
    // Debian 13, security: 89C87ACEA5DD6B8E6A7068808E9F831205B4BA95
    // of the primary key 5E04A1E3223A19A20706E20F9904613D4CCE68C6
    (
        Archive::DebianSecurity,
        "BGfpPl0BEAChBbWGxo5+KUAHyz3DSblZpFjzv71W1DNuceRhNfUOUsu3lZKeI1dd3jchp367fmaC5+2rsg5A\
         iZzuGwmhmFtgo1fB2ImCPGXuafexKMrJzpLIJm0YxZnNzWauEWmZGTui4UjZ6DjB+c0UvapShIoRxBCgXckT\
         O+w4RgcE5/aakAPh6PD4GyJHX8zAUZW21ZmS9NdNj3K4/8uBcICI0mRhwvXBFz5PmBOPY9n5hI5iKC8cKR8F\
         0CG1JRhtNsThx0S09fT+dQAnGPEo2PTwTcxji5OGHcWYfM4qMnfuEAjOGMCYh6GkKDzWMhc2kropnA0P3464\
         dK2sZ4peVOp2nx0m4GucqdtohZ0Ud9dJOchrjaS4Ob97s4bSti+cd0vboPxnZqi4i8GS2jvFBv8dkKbvn9Q4\
         TNJdx/r2GBlBxgHfZZq2P77uGZn1JjAzKGpNpW4KUG3p7LOsxGDUP1kjKbNryq35m/BTXIhDNizwfdClwVmK\
         ktFdApTpcHPlk/tIu3c1fOfmXZtkWv8oDJOXD0si2rabrfodCU7fRTOLRLc8pH83S/HSlAr4Fe6aAQMzzddU\
         pG5uNDBgFi0tBXB/Vvplz0P3t1YfdTTrnnWU2esYqIi/BMu8iu/yTe0eT8PFNwJLi9s26RSntD5blAlRlvTh\
         0lsq8ZOQbzNrZ4XbISgmzwARAQAB",
    ),
    // Ubuntu, 2018: F6ECB3762474EDA9D21B7022871920D1991BC93C
    (
        Archive::Ubuntu,
        "BFufwdoBEADv/Gxytx/LcSXYuM0MwKojbBye81s0G1nEx+lz6VAUpIUZnbkqdXBHC+dwrGS/CeeLuAjPRLU8\
         AoxE/jjvZVp8xFGEWHYdklqXGZ/gJfP5d3fIUBtZHZEJl8B8m9pMHf/AQQdsC+YzizSG5t5Mhnotw044LXtd\
         EEkx2t6Jz0OGrh+5IoxqX7pZiq6Cv19BohaUioKMdp7ES6RYfN7ol6HSLFlrMXtVfh/ijpN9j3ZhVGVeRC8k\
         KHQsJ5PkIbmvxBiUh7SJmfZUx0IQhNMaDHXfdZAGNtnhzzNReb1FqNLSVkrS/PnsAQzMhG1BDm2VOSF64jeb\
         KXffFqM5LXRQTeqTLsjUbbrqR6s/GCO8UF7jfUj6I7taLygmsHO/JD4jpKRC0gbpUBfaiJyLvuepx3kWoqL3\
         sN0LhlMI80+fA7GTvoOx4tpqVlzlE6TajYu+jfW3QpOFS5ewEMdL26hzxsZg/geZvTbArcP+OsJKRmhv4kNo\
         6AydyHQ/3ZV/f3X9mT3/SPLbJaumkgp3Yzd6t5PeBu+ZQk/mN5WNNuaihNEV7llb1ZhvY0Fxu9BVd/BNl0rz\
         uxp3rIinB2TX2SCg7wE5xXkwXuQ/2eTDE0v0HlGntkuZjGowDZkxHZQSxZVOzdZCRVaX/WEFLpKa2AQpw5RJ\
         rQ4oZ/OfifXyJzP27o03wQARAQAB",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_key_has_its_published_fingerprint() {
        let keys = built_in().into_iter().map(|key| {
            let hex: String = key.fingerprint.iter().map(|b| format!("{b:02X}")).collect();
            (key.archive, hex)
        });
        let expected = [
            (Archive::Debian, "0146DC6D4A0B2914BDED34DB648ACFD622F3D138"),
            (Archive::Debian, "A7236886F3CCCAAD148A27F80E98404D386FA1D9"),
            (Archive::Debian, "4CB50190207B4758A3F73A796ED0E7B82643E131"),
            (Archive::Debian, "B8E5F13176D2A7A75220028078DBA3BC47EF2265"),
            (
                Archive::DebianSecurity,
                "ED541312A33F1128F10B1C6C54404762BBB6E853",
            ),
            (
                Archive::DebianSecurity,
                "B0CAB9266E8C3929798B3EEEBDE6D2B9216EC7A8",
            ),
            (
                Archive::DebianSecurity,
                "89C87ACEA5DD6B8E6A7068808E9F831205B4BA95",
            ),
            (Archive::Ubuntu, "F6ECB3762474EDA9D21B7022871920D1991BC93C"),
        ];
        let expected = expected.map(|(archive, hex)| (archive, hex.to_string()));
        assert_eq!(keys.collect::<Vec<_>>(), expected);
    }
}
