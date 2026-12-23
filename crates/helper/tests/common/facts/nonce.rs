//! The cases of `nonce`. Its argument is 32 lower-case hexadecimal digits, never a path.

use protocol::facts::Fact;

use super::{Counts, FactCases};

/// A nonce of the right form.
const NONCE: &str = "0123456789abcdef0123456789abcdef";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::Nonce,
        Counts {
            refused: 18,
            accepted: 1,
            refused_in_batch: 15,
            unknown_ids: 0,
        },
    );
    cases.refuse(&[], "nonce takes one nonce");
    cases.refuse(&[NONCE, "extra"], "nonce takes one nonce");
    let long = format!("{NONCE}0");
    for nonce in [
        &NONCE[1..],
        &long,
        &NONCE.to_uppercase(),
        "../0123456789abcdef0123456789abc",
        "",
    ] {
        cases.refuse(&[nonce], "the nonce is not valid");
    }
    cases.refuse_metas(&[NONCE], 0, "the nonce is not valid");
    cases.accept(&[NONCE]);
    vec![cases]
}
