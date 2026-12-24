//! The cases of `file_meta` and `glob_meta`. The argument is an id of its own table, never a
//! path.

use protocol::facts::Fact;

use super::{Counts, FactCases};

const PATH_ID: &str = "the path id is not valid";
const GLOB_ID: &str = "the glob id is not valid";

pub fn cases() -> Vec<FactCases> {
    let mut file_meta = FactCases::new(
        Fact::FileMeta,
        Counts {
            refused: 15,
            accepted: 32,
            refused_in_batch: 12,
            unknown_ids: 1,
        },
    );
    let count = "file_meta takes one path id";
    file_meta.refuse(&[], count);
    file_meta.refuse(&["shadow", "passwd"], count);
    file_meta.refuse(&["/etc/shadow"], PATH_ID);
    file_meta.refuse(&["sudoers_d"], PATH_ID);
    file_meta.refuse_metas(&["shadow"], 0, PATH_ID);
    for (id, _) in protocol::tables::PATH_FILES {
        file_meta.accept(&[id]);
    }

    let mut glob_meta = FactCases::new(
        Fact::GlobMeta,
        Counts {
            refused: 15,
            accepted: 14,
            refused_in_batch: 12,
            unknown_ids: 1,
        },
    );
    let count = "glob_meta takes one glob id";
    glob_meta.refuse(&[], count);
    glob_meta.refuse(&["sudoers_d", "at_files"], count);
    glob_meta.refuse(&["/etc/*"], GLOB_ID);
    glob_meta.refuse(&["shadow"], GLOB_ID);
    glob_meta.refuse_metas(&["sudoers_d"], 0, GLOB_ID);
    for (id, _) in protocol::tables::GLOB_PATTERNS {
        glob_meta.accept(&[id]);
    }
    vec![file_meta, glob_meta]
}
