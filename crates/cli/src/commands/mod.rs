//! The commands of `seawall`, one module for each command group: `init`, `key` (`key create`
//! and `key show`), `scope` (`scope check`), `evidence` (`evidence verify`, `evidence export`
//! and `evidence anchor`), `check`, `status`, `report`, `discover`, `domain` (`domain hosts`),
//! `fix` (`fix plan`, `fix approve`,
//! `fix reverse` and `fix settle`), `approve` (the signing of `fix approve`, and `fix export`), `manual`
//! (`fix manual`), `decline` (`fix decline`), `screen` (the screen of a plan and its question), `control` (`stop` and `resume`), `probe` (`probe key`), `retest`, `advisories` (`advisories import` and
//! `advisories status`), `target` (`target setup`), `web`, `model` (`model statement`) and `uninstall`.

pub(crate) mod advisories;
pub(crate) mod approve;
pub(crate) mod check;
pub(crate) mod control;
pub(crate) mod decline;
pub(crate) mod discover;
pub(crate) mod domain;
pub(crate) mod evidence;
pub(crate) mod fix;
pub(crate) mod init;
pub(crate) mod key;
pub(crate) mod manual;
pub(crate) mod model;
pub(crate) mod probe;
pub(crate) mod report;
pub(crate) mod retest;
pub(crate) mod scope;
mod screen;
pub(crate) mod status;
pub(crate) mod target;
pub(crate) mod uninstall;
pub(crate) mod web;
