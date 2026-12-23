//! The facts `mount` and `mount_persisted`, declared only.

use super::FactRecord;

pub(super) const MOUNT: FactRecord = FactRecord::declared("mount");
pub(super) const MOUNT_PERSISTED: FactRecord = FactRecord::declared("mount_persisted");
