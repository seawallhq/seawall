//! The signature check, on a published list and on lists that the tests sign.

use crate::support;

use copy_fetch::keys::built_in;
use copy_fetch::openpgp::{Refused, verify};
use copy_fetch::request::Archive;
use generated_input::proptest::prelude::*;
use generated_input::{check, edited, read};
use support::{known, signed, unknown};

const PUBLISHED: &str = include_str!("fixtures/bookworm-security.InRelease");

/// The text of the published list that is signed. It has no line that starts with a dash.
fn published_text() -> &'static str {
    let start = PUBLISHED.find("\n\n").unwrap() + 2;
    let end = PUBLISHED.find("\n-----BEGIN PGP SIGNATURE").unwrap();
    &PUBLISHED[start..end]
}

#[test]
fn a_published_list_is_signed_by_a_built_in_key() {
    let text = verify(PUBLISHED.as_bytes(), Archive::DebianSecurity, &built_in());
    assert_eq!(text.as_deref(), Ok(published_text()));
    // The same keys, for the lists of the other archive.
    let other = verify(PUBLISHED.as_bytes(), Archive::Debian, &built_in());
    assert_eq!(other, Err(Refused::UnknownSigner));
}

#[test]
fn only_the_text_of_a_known_key_counts() {
    let keys = [known().key(Archive::Debian)];
    let of = |list: &str| verify(list.as_bytes(), Archive::Debian, &keys);
    let text = "Codename: trixie\n- a dash\nSHA256:";
    let (good, _) = known().sign(text);
    let (stranger, _) = unknown().sign(text);
    let (wrong, _) = known().sign("another text");

    let list = signed(text, std::slice::from_ref(&good));
    assert_eq!(of(&list).as_deref(), Ok(text));
    let both = signed(text, &[stranger.clone(), wrong.clone(), good]);
    assert_eq!(of(&both).as_deref(), Ok(text));

    // The first list of Ubuntu 22.04 names its key by the key id only.
    let by_id = signed(text, &[known().sign_by_id(text)]);
    assert_eq!(of(&by_id).as_deref(), Ok(text));
    let stranger_by_id = signed(text, &[unknown().sign_by_id(text)]);
    assert_eq!(of(&stranger_by_id), Err(Refused::UnknownSigner));

    let stranger_only = signed(text, std::slice::from_ref(&stranger));
    assert_eq!(of(&stranger_only), Err(Refused::UnknownSigner));
    for bad in [
        list.replace("trixie", "forky"),
        by_id.replace("trixie", "forky"),
        format!("Codename: forky\n{list}"),
        format!("{list}Codename: forky\n"),
        list.replace("Hash: SHA512\n", "Hash: SHA512\nCodename: forky\n"),
        list.replace("- - a dash", "- a dash"),
        list.replace("- - a dash", "-a dash"),
        signed(text, &[stranger, wrong]),
        text.to_owned(),
        String::new(),
    ] {
        assert!(matches!(of(&bad), Err(Refused::Bad(_))), "{bad}");
    }
}

#[test]
fn a_signature_that_starts_with_a_zero_is_good() {
    let keys = [known().key(Archive::Debian)];
    let (text, packet) = (0..)
        .find_map(|n| {
            let text = format!("Codename: trixie\nNumber: {n}");
            let (packet, signature) = known().sign(&text);
            (signature[0] == 0).then_some((text, packet))
        })
        .unwrap();
    let list = signed(&text, &[packet]);
    let read = verify(list.as_bytes(), Archive::Debian, &keys);
    assert_eq!(read, Ok(text));
}

#[test]
fn a_changed_list_never_gives_another_text() {
    let keys = built_in();
    check(300, edited(vec![PUBLISHED.to_owned()]), |list| {
        let verify = || verify(list.as_bytes(), Archive::DebianSecurity, &keys);
        if let Ok(text) = read("openpgp", &list, verify) {
            prop_assert_eq!(text, published_text());
        }
        Ok(())
    });
}
