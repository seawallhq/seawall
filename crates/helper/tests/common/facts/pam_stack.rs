//! The cases of `pam_stack`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const SERVICE: &str = "the PAM service is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut cases = FactCases::new(
        Fact::PamStack,
        Counts {
            refused: 16,
            accepted: 4,
            refused_in_batch: 13,
            unknown_ids: 1,
        },
    );
    cases.refuse(&[], "pam_stack takes one PAM service");
    cases.refuse(&["su", "extra"], "pam_stack takes one PAM service");
    for service in ["sshd", "../login", "/etc/pam.d/login"] {
        cases.refuse(&[service], SERVICE);
    }
    cases.refuse_metas(&["su"], 0, SERVICE);
    for (service, _) in protocol::tables::PAM_SERVICES {
        cases.accept(&[service]);
    }
    vec![cases]
}
