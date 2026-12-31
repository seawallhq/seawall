//! The arguments of `file_meta` and `glob_meta`.

use crate::common;

use protocol::facts::Fact;

use common::takes_one_argument;

#[test]
fn arguments() {
    takes_one_argument(Fact::FileMeta, "passwd", "bin_dirs");
    takes_one_argument(Fact::GlobMeta, "bin_dirs", "passwd");
}
