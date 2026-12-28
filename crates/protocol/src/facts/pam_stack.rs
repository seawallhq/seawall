//! The rules of a PAM service: `pam_stack`.

use super::forms::all_lines;
use super::{
    ArgForm, Arguments, Compares, FactRecord, FieldForm, ItemKey, MAX_LONG_OUTPUT, ValueForm,
};
use crate::args::valid_pam_service;
use crate::parse::pam::valid_control;
use crate::tables::PAM_SERVICES;

/// `pam_stack <service>`: `absent`, `none`, or the rules of the stack, one per line: exactly four
/// fields with one space between, `<type> <control> <module> <arguments>`. Field 1 is only the type
/// of the rule, so the whole stack is one item with the key of the read, the service.
pub(super) const PAM_STACK: FactRecord = FactRecord {
    name: "pam_stack",
    implemented: true,
    arguments: Arguments {
        forms: &[ArgForm::id(
            |word| PAM_SERVICES.iter().any(|(id, _)| *id == word),
            valid_pam_service,
        )],
        takes: "one PAM service",
        refusal: "the PAM service is not valid",
        fit: None,
    },
    value: ValueForm {
        unset_words: &["absent", "none"],
        item_key: ItemKey::AllLines,
        ..ValueForm::lines(
            |value| matches!(value, "absent" | "none") || all_lines(FIELDS, value),
            FIELDS,
            &[Compares::NotEmpty],
        )
    },
    max_output: MAX_LONG_OUTPUT,
};

/// The types of a PAM rule, as `pam_stack` prints them.
pub(crate) const PAM_TYPES: [&str; 4] = ["auth", "account", "password", "session"];

const FIELDS: &[FieldForm] = &[
    FieldForm::OneOf(&PAM_TYPES),
    FieldForm::Word(valid_control),
    FieldForm::PamModule,
    FieldForm::PamArguments,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Fact;
    use crate::facts::testing::*;

    #[test]
    fn the_record() {
        shape(
            Fact::PamStack,
            Shape {
                max_output: 262_144,
                unset_words: &["absent", "none"],
                multi_line: true,
                fields: 4,
                arguments: 1,
                unknown_id: Some("the PAM service is not valid"),
            },
        );
        takes(Fact::PamStack, &["login"], &["sshd"]);
        prints(
            Fact::PamStack,
            &[
                "absent",
                "none",
                "auth required pam_unix.so -",
                "auth [success=1,default=ignore] pam_unix.so nullok\naccount required x.so <blanked>",
            ],
            &[
                "",
                "auth required pam_unix.so",
                "auth required pam_unix.so - -",
                "auth  required pam_unix.so",
                "Auth required pam_unix.so -",
                "other required pam_unix.so -",
                "auth required pam_unix.so -\n",
                "none\nauth required pam_unix.so -",
                "auth required pam_unix.so\t-",
                "auth required pam_unix.so \u{1b}",
            ],
        );
    }

    #[test]
    fn an_unknown_service_has_the_form_of_a_service() {
        // The services of today have the form that a later one has.
        for (service, _) in PAM_SERVICES {
            assert!(valid_pam_service(service), "{service}");
            assert!(!Fact::PamStack.is_unknown_id(&[service]), "{service}");
        }
        let long = "a".repeat(64);
        let longer = "a".repeat(65);
        for (service, unknown) in [
            ("sshd", true),
            ("later-1_a", true),
            (&long, true),
            (&longer, false),
            ("", false),
            ("Login", false),
            ("-login", false),
            ("../login", false),
            ("/etc/pam.d/login", false),
        ] {
            let got = Fact::PamStack.is_unknown_id(&[service]);
            assert_eq!(got, unknown, "{service}");
        }
    }
}
