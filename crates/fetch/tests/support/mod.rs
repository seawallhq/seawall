//! The feeds that the local HTTPS server of `server.rs` serves, and the server itself.
//!
//! The tests of tests/ and the unit tests of src/ share this file, and none uses all of it.

#![allow(dead_code)]

use std::io::Write;

use lzma_rust2::{XzOptions, XzWriter};
use tar::{Builder, EntryType, Header};

pub mod server;
pub use server::*;

/// The excerpt of the Debian feed.
pub const DEBIAN: &str = include_str!("../../../advisories/tests/fixtures/debian-tracker.json");

macro_rules! records {
    ($($path:literal),* $(,)?) => {
        [$(($path, include_str!(concat!("../../../advisories/tests/fixtures/", $path)))),*]
    };
}

const UBUNTU: [(&str, &str); 18] = records![
    "osv/cve/2020/UBUNTU-CVE-2020-8131.json",
    "osv/cve/2021/UBUNTU-CVE-2021-3449.json",
    "osv/cve/2022/UBUNTU-CVE-2022-3078.json",
    "osv/cve/2023/UBUNTU-CVE-2023-0881.json",
    "osv/cve/2023/UBUNTU-CVE-2023-1255.json",
    "osv/cve/2024/UBUNTU-CVE-2024-24199.json",
    "osv/cve/2024/UBUNTU-CVE-2024-26979.json",
    "osv/cve/2025/UBUNTU-CVE-2025-31164.json",
    "osv/cve/2025/UBUNTU-CVE-2025-32907.json",
    "osv/cve/2025/UBUNTU-CVE-2025-37818.json",
    "osv/cve/2026/UBUNTU-CVE-2026-102560.json",
    "osv/cve/2026/UBUNTU-CVE-2026-139015.json",
    "osv/cve/2026/UBUNTU-CVE-2026-41990.json",
    "osv/lsn/LSN-0071-1.json",
    "osv/usn/USN-4891-1.json",
    "osv/usn/USN-7604-2.json",
    "osv/usn/USN-8092-1.json",
    "osv/usn/USN-8659-1.json",
];

/// The excerpt of the Ubuntu feed, packed as the feed is.
pub fn ubuntu() -> Vec<u8> {
    let mut tar = Builder::new(Vec::new());
    for (path, text) in UBUNTU {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, text.as_bytes()).unwrap();
    }
    let mut xz = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).unwrap();
    xz.write_all(&tar.into_inner().unwrap()).unwrap();
    xz.finish().unwrap()
}
