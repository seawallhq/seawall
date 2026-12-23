//! The facts `sysctl` and `sysctl_persisted`, declared only.

use super::FactRecord;

pub(super) const SYSCTL: FactRecord = FactRecord::declared("sysctl");
pub(super) const SYSCTL_PERSISTED: FactRecord = FactRecord::declared("sysctl_persisted");
