//! The saved state of a plan in the state folder: what `reverse` needs to restore the target. It is
//! the only file of the write side, beside the nonce store of [`crate::signature`], that changes
//! the state folder and the folder of the names of the waiting plans, and it changes nothing else.
//! [`crate::write`] makes the lock file in the state folder.
//!
//! The folder `<kind>/<plan id>` holds one line in each file: `step` with the step line,
//! `signature` with the signed block's record, `block` with the signed input of a firewall step as it came, `status` and `expire` with the letter and the expiry
//! date of an account, and `table` with the name of a firewall table. `sshd_conf` is the copy of an
//! earlier sshd drop-in, and the empty file `reverse-failed` marks a reverse that failed. The
//! callers give names of files and never a path, except for the source of that copy.
//!
//! The folder of the names holds an empty file for each saved state, which the fact `pending`
//! reads. [`crate::write`] explains the order of the two.

use std::path::{Path, PathBuf};

use protocol::args::valid_plan_id;
use protocol::recipe::{PlanId, Prior};
use protocol::{EXIT_CANNOT, steps::StepType};

use crate::fsops::{self, FsError};
use crate::kind::Kind;
use crate::signature::{MAX_INPUT, SIGNED_DIR};
use crate::write::{Failure, quit};

/// The file of the signed input of a firewall step, the plan block and its signature.
pub const BLOCK: &str = "block";

/// The reason of a saved state that is not on the disk.
const CANNOT_WRITE: &str = "cannot write the saved state";

/// Creates the folder `dir` with mode 0700 when it is absent.
pub(crate) fn private_folder(dir: &Path) -> Result<(), Failure> {
    if fsops::is_directory(dir) {
        return Ok(());
    }
    // Another first-time run can create it at any moment, so what is there counts only now.
    if fsops::make_private_dir(dir).is_ok() || fsops::is_directory(dir) {
        return Ok(());
    }
    let shown = dir.display();
    if fsops::exists_or_link(dir) {
        return quit(EXIT_CANNOT, format!("{shown} is not a directory"));
    }
    quit(EXIT_CANNOT, format!("cannot create {shown}"))
}

/// The folders of the saved states and of their names on this machine.
#[derive(Clone)]
pub struct Folders {
    /// The folder of the lock and of the folders of the kinds.
    pub state: PathBuf,
    /// The folder of the names of the waiting plans.
    pub pending: PathBuf,
    /// The owner and group of the folder `pending` and of the folders of the SSH and the account kind.
    pub root: (u32, u32),
    /// The owner and group of the folders of the firewall kind.
    pub firewall: (u32, u32),
}

impl Folders {
    /// The folder of the kind in the state folder.
    fn kind_dir(&self, kind: Kind) -> PathBuf {
        self.state.join(kind.folder())
    }

    /// The folder of the names of the kind.
    fn names_dir(&self, kind: Kind) -> PathBuf {
        self.pending.join(kind.folder())
    }

    /// The owner and group of the folders of the kind.
    fn owner(&self, kind: Kind) -> (u32, u32) {
        match kind {
            Kind::Ssh | Kind::Account => self.root,
            Kind::Firewall => self.firewall,
        }
    }

    /// Makes sure that a folder exists with this owner and mode ([`fsops::ensure_dir_with_mode`]).
    fn ensure_dir(dir: &Path, owner: (u32, u32), mode: u32) -> Result<(), String> {
        fsops::ensure_dir_with_mode(dir, owner, mode).map_err(|e| match e {
            fsops::OwnedDirError::NotDirectory | fsops::OwnedDirError::BadOwner => {
                format!("{} {e}", dir.display())
            }
            _ => format!("cannot create {}", dir.display()),
        })
    }

    /// The state folder and the folder of the kind in it, each created with mode 0700 when it is
    /// absent. Gives the folder of the kind.
    ///
    /// The folder of the names comes first and is on the disk before the folder of the kind exists,
    /// so that `pending` can take a kind with no names folder as a fault. When a kind has names and
    /// no folder, its saved states are gone or on a file system that is not mounted. Nothing is
    /// made then: a new folder would be hidden once the file system is back, or would let `reverse`
    /// clear the names. Nor is anything made when a kind has saved states and no names folder
    /// ([`Folders::names_are_there`]).
    pub fn kind_folder(&self, kind: Kind) -> Result<PathBuf, Failure> {
        let dir = self.kind_dir(kind);
        if !fsops::is_directory(&dir) {
            let names = self.names_dir(kind);
            self.names_are_there()
                .and_then(|()| self.ensure_names_dir(kind))
                .and_then(|()| {
                    (names.ancestors().take(3).try_for_each(fsops::sync_dir))
                        .map_err(|_| format!("cannot sync {}", names.display()))
                })
                .and_then(|()| self.no_lost_state())
                .or_else(|why| quit(EXIT_CANNOT, why))?;
            private_folder(&self.state)?;
            if fsops::exists_or_link(&dir) && !fsops::is_directory(&dir) {
                return quit(EXIT_CANNOT, format!("{} is not a directory", dir.display()));
            }
            Self::ensure_dir(&dir, self.owner(kind), 0o700)
                .or_else(|why| quit(EXIT_CANNOT, why))?;
        }
        Ok(dir)
    }

    /// Gives the reason when a kind has names and no folder of its state. It takes no lock: the
    /// folder is looked up again after the names are read, and a name comes after the folder, so a
    /// first run at the same time is no fault. Names beside a folder that is there are never listed:
    /// the account of the firewall fix can fill its folder of the names.
    fn no_lost_state(&self) -> Result<(), String> {
        for kind in Kind::ALL {
            let (names, dir) = (self.names_dir(kind), self.kind_dir(kind));
            if fsops::is_directory(&dir) {
                continue;
            }
            let waiting = match fsops::list_names(&names) {
                Ok(list) => !list.is_empty(),
                Err(e) if e.is_missing() => false,
                Err(_) => return Err(format!("{} cannot be read", names.display())),
            };
            if waiting && !fsops::is_directory(&dir) {
                return Err(format!(
                    "{}, but {} has names",
                    missing(&dir),
                    names.display()
                ));
            }
        }
        Ok(())
    }

    /// Makes sure that the folder of the names of a kind and its parent exist. They get mode 0755 on
    /// their descriptors, because the mask of the write modes is 0077. They hold no secret: the
    /// timers show the plan ids to every account already.
    fn ensure_names_dir(&self, kind: Kind) -> Result<(), String> {
        Self::ensure_dir(&self.pending, self.root, 0o755)?;
        Self::ensure_dir(&self.names_dir(kind), self.owner(kind), 0o755)
    }

    /// Gives the reason when a kind has saved states and its folder of the names is gone. A new
    /// folder of that kind would let `pending` leave those out. One of another kind would be hidden
    /// once a file system that is not mounted is back, with the name of the new plan in it. With no
    /// saved state there is nothing to leave out, and [`Saved::write_name`] makes the folder again.
    ///
    /// [`Folders::kind_folder`] calls it without the lock. The folder of the names is looked up again
    /// after the saved states are read, and a saved state comes after its folder of the names, so a
    /// first run at the same time is no fault. The saved states beside a folder of the names that is
    /// there are never listed: the account of the firewall fix can fill its folder of the saved states.
    pub fn names_are_there(&self) -> Result<(), String> {
        for kind in Kind::ALL {
            let (names, dir) = (self.names_dir(kind), self.kind_dir(kind));
            // A path that is no folder holds no saved state. A path of the names that is no folder
            // gets its reason from write_name.
            let has_names = || fsops::has_entry(&names).unwrap_or(true);
            if !fsops::is_directory(&dir) || has_names() {
                continue;
            }
            let states = fsops::list_names(&dir);
            if has_names() {
                continue;
            }
            let Ok(states) = states else {
                return Err(format!("{} cannot be read", dir.display()));
            };
            if states.iter().any(|n| valid_plan_id(n) && n != SIGNED_DIR) {
                return Err(format!(
                    "{}, but {} has saved states",
                    missing(&names),
                    dir.display()
                ));
            }
        }
        Ok(())
    }
}

/// The reason of a folder that a waiting plan needs and that is not there.
fn missing(dir: &Path) -> String {
    format!(
        "{} is missing, and a file system that is not mounted can be the reason",
        dir.display()
    )
}

/// A saved state file's text, or `None`: the shell's `$(cat <file>)`.
fn read(path: &Path) -> Option<String> {
    fsops::read_text(path).ok()
}

/// The saved state of one plan in one kind.
pub struct Saved {
    folders: Folders,
    kind: Kind,
    plan: PlanId,
}

impl Saved {
    /// The saved state of the plan in the folder of the kind. Nothing is opened.
    pub fn new(folders: Folders, kind: Kind, plan: PlanId) -> Self {
        Self {
            folders,
            kind,
            plan,
        }
    }

    /// The kind whose folder holds the saved state.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The folder that holds the saved state.
    pub fn kind_dir(&self) -> PathBuf {
        self.folders.kind_dir(self.kind)
    }

    /// The folder of the saved state.
    fn folder(&self) -> PathBuf {
        self.kind_dir().join(self.plan.as_str())
    }

    /// The saved state while it is written or removed. The name starts with ".", which
    /// `valid_plan_id` refuses.
    fn temporary(&self) -> PathBuf {
        self.kind_dir().join(format!(".{}.new", self.plan))
    }

    /// The folder of [`Saved::name_file`].
    fn names_dir(&self) -> PathBuf {
        self.folders.names_dir(self.kind)
    }

    /// The empty file whose name tells `pending` of the saved state.
    fn name_file(&self) -> PathBuf {
        self.names_dir().join(self.plan.as_str())
    }

    /// Whether anything has the name of the saved state.
    pub fn is_in_use(&self) -> bool {
        fsops::exists_or_link(&self.folder())
    }

    /// Whether the saved state is there.
    pub fn is_there(&self) -> bool {
        fsops::is_dir_no_follow(&self.folder())
    }

    /// Starts a new saved state: an empty temporary folder, which [`Saved::finish`] renames when it
    /// is complete.
    pub fn begin(&self) -> Result<(), Failure> {
        let tmp = self.temporary();
        if fsops::remove_tree(&tmp).is_err() {
            return quit(EXIT_CANNOT, format!("cannot remove {}", tmp.display()));
        }
        if fsops::make_private_dir(&tmp).is_err() {
            return quit(EXIT_CANNOT, format!("cannot create {}", tmp.display()));
        }
        Ok(())
    }

    /// Writes the new file `name` of a saved state that [`Saved::begin`] started.
    pub fn add(&self, name: &str, text: impl AsRef<[u8]>) -> Result<(), String> {
        fsops::write_new(&self.temporary().join(name), text.as_ref())
            .map_err(|_| CANNOT_WRITE.to_string())
    }

    /// Copies the sshd drop-in at `source` to the new file `sshd_conf` of a saved state that
    /// [`Saved::begin`] started.
    pub fn copy_drop_in(&self, source: &Path) -> Result<(), FsError> {
        fsops::copy_new(source, &self.temporary().join("sshd_conf"))
    }

    /// Puts the whole saved state on the disk and gives it its place, so that a reverse finds it
    /// after a power loss. The names of the kind folder and of the state folder too: this run can
    /// have created them, or an earlier one that was cut off before its sync. The name for
    /// `pending` is on the disk before the saved state has its place.
    pub fn finish(&self) -> Result<(), String> {
        let cannot = |_| CANNOT_WRITE.to_string();
        let (tmp, kind_dir) = (self.temporary(), self.kind_dir());
        fsops::sync_files(&tmp).map_err(cannot)?;
        self.write_name()?;
        fsops::rename(&tmp, &self.folder())
            .and_then(|()| kind_dir.ancestors().take(3).try_for_each(fsops::sync_dir))
            .map_err(cannot)
    }

    /// Puts the name of the plan where `pending` reads it, on the disk when it returns: the file,
    /// the folder of the kind, the folder of the names and its parent. A name that is there already
    /// is accepted, because a run that was cut off can have left it. The mode of a folder that such
    /// a run left is set again ([`Folders::ensure_names_dir`]).
    fn write_name(&self) -> Result<(), String> {
        let names = self.names_dir();
        self.folders.ensure_names_dir(self.kind)?;
        let file = self.name_file();
        let cannot = |what: &str| format!("cannot {what} {}", file.display());
        match fsops::create_new(&file) {
            Ok(_) => {}
            Err(fsops::FsError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(cannot("create")),
        }
        fsops::sync_file(&file)
            .and_then(|()| names.ancestors().take(3).try_for_each(fsops::sync_dir))
            .map_err(|_| cannot("sync"))
    }

    /// Removes the name of the plan. A name that is absent counts as removed. The sync after the
    /// removal can fail with no effect on the result: a power loss can then bring back a name with
    /// no saved state, which only keeps the plan open until a `reverse` clears it.
    fn remove_name(&self) -> Result<(), fsops::FsError> {
        let file = self.name_file();
        if !fsops::has_entry(&file)? {
            return Ok(());
        }
        fsops::remove_file(&file)?;
        let _ = fsops::sync_dir(&self.names_dir());
        Ok(())
    }

    /// Removes the name of a plan that has no saved state in this kind, under the first lock. Gives
    /// the reason when the name stays.
    ///
    /// Only the folder of the kind, with no entry of the plan in it, shows that the saved state is
    /// gone. A missing folder can come back with the saved state, when its file system is mounted
    /// again. The kind folder is synced first: an earlier run can have removed the saved state and
    /// failed at that sync, and the saved state must not come back without its name.
    pub fn clear_stale_name(&self) -> Result<(), String> {
        let cannot = |_| format!("cannot remove {}", self.name_file().display());
        if !fsops::has_entry(&self.name_file()).map_err(cannot)? {
            return Ok(());
        }
        let dir = self.kind_dir();
        if !fsops::has_entry(&dir).map_err(cannot)? {
            return Err(self.name_stays());
        }
        // An entry that is no saved state, or a folder that cannot be read, proves nothing.
        if fsops::has_entry(&self.folder()).map_err(cannot)? {
            return Err(format!("{} is not a directory", self.folder().display()));
        }
        fsops::sync_dir(&dir).map_err(cannot)?;
        self.remove_name().map_err(cannot)
    }

    /// The reason of a name that `reverse` keeps, because the folder of the kind is missing.
    pub fn name_stays(&self) -> String {
        format!(
            "{}, so the name {} stays",
            missing(&self.kind_dir()),
            self.name_file().display()
        )
    }

    /// Whether the plan has a name for `pending` in this kind. One that cannot be looked up counts.
    pub fn may_have_name(&self) -> bool {
        fsops::has_entry(&self.name_file()).unwrap_or(true)
    }

    /// Removes the saved state of a run that changed nothing, or whose change is taken back.
    pub fn discard(&self) {
        let _ = fsops::remove_tree(&self.temporary());
        let _ = self.remove(false);
    }

    /// Removes the saved state of a plan whose prior state is back and on the disk, then its name.
    /// The folder first gets its temporary name, so a run that is cut off leaves the whole saved
    /// state or none: with only a part of it, a later `reverse` would remove a prior drop-in that
    /// it no longer finds a copy of. The next `apply` of the plan id removes a temporary folder
    /// that is left.
    ///
    /// With `keep`, the whole saved state stays for the next `reverse` when the kind folder cannot
    /// be synced or the name cannot be removed. Without `keep` it goes all the same: an `apply`
    /// that failed left the target as before, so nothing needs it. The name stays in both cases,
    /// and after a sync that failed it must: a power loss can bring the saved state back, and
    /// `pending` must list it then.
    pub fn remove(&self, keep: bool) -> Result<(), FsError> {
        let (tmp, folder, kind_dir) = (self.temporary(), self.folder(), self.kind_dir());
        fsops::remove_tree(&tmp)?;
        if !fsops::exists_or_link(&folder) {
            // An `apply` that failed before the saved state had its place can have written the
            // name.
            let _ = self.clear_stale_name();
            return Ok(());
        }
        fsops::rename(&folder, &tmp)?;
        let removed = fsops::sync_dir(&kind_dir).and_then(|()| self.remove_name());
        if keep && removed.is_err() {
            let _ = fsops::rename(&tmp, &folder);
            let _ = fsops::sync_dir(&kind_dir);
            return removed;
        }
        let _ = fsops::remove_tree(&tmp);
        Ok(())
    }

    /// The step line of the saved state: one line in a regular file.
    pub fn step_line(&self) -> Result<String, String> {
        let (plan, file) = (&self.plan, self.folder().join("step"));
        if !fsops::is_regular(&file) {
            return Err(format!("the saved state of {plan} has no step file"));
        }
        let Some(line) = read(&file) else {
            return Err(format!("cannot read the saved state of {plan}"));
        };
        if line.contains('\n') {
            return Err(format!("the step file of {plan} has more than one line"));
        }
        Ok(line)
    }

    /// The signed input that the `apply` of a firewall step kept, or `None` without a regular file that can
    /// be read. At most one byte more than an input can have, so that a longer one is refused.
    pub fn block(&self) -> Option<Vec<u8>> {
        fsops::read_no_follow_max(&self.folder().join(BLOCK), MAX_INPUT).ok()
    }

    /// Checks the other files that the reverse of the step type needs, before it changes anything.
    /// `table` is the name of the plan's table.
    pub fn check(&self, step: StepType, table: &str) -> Result<(), String> {
        let (plan, folder) = (&self.plan, self.folder());
        match step {
            StepType::AccountLock => {
                let status = read(&folder.join("status")).unwrap_or_default();
                if !matches!(status.as_str(), "L" | "P" | "NP") {
                    return Err(format!(
                        "the saved status letter of {plan} is not L, P or NP"
                    ));
                }
                // A saved state from a helper before the expiry date has no expire file. That
                // helper never changed the expiry date, so the reverse leaves it as it is.
                let expire = folder.join("expire");
                if fsops::exists_or_link(&expire) {
                    let valid = fsops::is_regular(&expire)
                        && read(&expire).is_some_and(|e| e.bytes().all(|c| c.is_ascii_digit()));
                    if !valid {
                        return Err(format!("the saved expiry date of {plan} is not valid"));
                    }
                }
            }
            StepType::FirewallRestrictPort
                if read(&folder.join("table")).unwrap_or_default() != table =>
            {
                return Err(format!("the saved table name of {plan} is not {table}"));
            }
            _ => {}
        }
        Ok(())
    }

    /// What the files `status` and `expire` say. A file `expire` that is there and cannot be read
    /// gives a text that is no date.
    pub fn prior(&self) -> Prior {
        let folder = self.folder();
        let expire = folder.join("expire");
        Prior {
            status: read(&folder.join("status")).unwrap_or_default(),
            expire: fsops::exists_or_link(&expire)
                .then(|| read(&expire).unwrap_or_else(|| "x".to_string())),
        }
    }

    /// The path of the copy of an earlier sshd drop-in, or `None` when there was none.
    pub fn drop_in_copy(&self) -> Option<PathBuf> {
        let copy = self.folder().join("sshd_conf");
        fsops::is_regular(&copy).then_some(copy)
    }

    /// Whether a reverse of the plan failed.
    pub fn reverse_failed(&self) -> bool {
        fsops::exists_or_link(&self.folder().join("reverse-failed"))
    }

    /// Leaves the marker `reverse-failed`. A failure to write it is ignored, because the exit 2
    /// that follows already says that the target can be changed.
    pub fn mark_reverse_failed(&self) {
        let _ = fsops::touch(&self.folder().join("reverse-failed"));
    }
}
