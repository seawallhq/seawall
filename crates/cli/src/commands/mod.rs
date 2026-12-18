//! The commands of `seawall`, one module for each command group: `init`, `scope` (`scope
//! check`), `evidence` (`evidence verify`, `evidence export` and `evidence anchor`), `check`,
//! `status`, `fix` (`fix plan`, `fix approve` and `fix reverse`), `control` (`stop` and
//! `resume`), `retest` and `uninstall`.

pub(crate) mod check;
pub(crate) mod control;
pub(crate) mod evidence;
pub(crate) mod fix;
pub(crate) mod init;
pub(crate) mod retest;
pub(crate) mod scope;
pub(crate) mod status;
pub(crate) mod uninstall;
