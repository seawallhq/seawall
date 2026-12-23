//! The cases of `root_path`, `shell_settings` and `shells`.

use protocol::facts::Fact;

use super::{Counts, FactCases};

pub fn cases() -> Vec<FactCases> {
    let mut root_path = FactCases::new(
        Fact::RootPath,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    root_path.refuse(&["extra"], "root_path takes no argument");
    root_path.accept(&[]);

    let mut shell_settings = FactCases::new(
        Fact::ShellSettings,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    shell_settings.refuse(&["extra"], "shell_settings takes no argument");
    shell_settings.accept(&[]);

    let mut shells = FactCases::new(
        Fact::Shells,
        Counts {
            refused: 1,
            accepted: 1,
            refused_in_batch: 1,
            unknown_ids: 0,
        },
    );
    shells.refuse(&["extra"], "shells takes no argument");
    shells.accept(&[]);
    vec![root_path, shell_settings, shells]
}
