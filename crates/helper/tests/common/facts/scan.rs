//! The cases of `scan`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const PATH: &str = "the excluded path is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut scan = FactCases::new(
        Fact::Scan,
        Counts {
            refused: 17,
            accepted: 2,
            refused_in_batch: 15,
            unknown_ids: 0,
        },
    );
    scan.refuse(&["/srv"; 17], "scan takes at most 16 excluded paths");
    for path in ["srv", "/", "/srv/../etc", "/srv/"] {
        scan.refuse(&["/home", path], PATH);
    }
    scan.refuse(&[&format!("/{}", "a".repeat(201))], PATH);
    scan.refuse_metas(&["/srv"], 0, PATH);
    scan.accept(&[]);
    scan.accept(&["/srv/data-1_a.b"; 16]);
    vec![scan]
}
