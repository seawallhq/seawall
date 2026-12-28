//! The kernel calls that the standard library does not have. All unsafe code of the crate is here:
//! one small function for each call.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::handles::Want;
use super::proc;

/// `KCMP_FILES` of `linux/kcmp.h`.
const KCMP_FILES: libc::c_int = 2;

/// `_LINUX_CAPABILITY_VERSION_3` of `linux/capability.h`.
const CAPABILITY_VERSION: u32 = 0x2008_0522;

/// `PROC_SUPER_MAGIC` and `SYSFS_MAGIC` of `linux/magic.h`.
const PROC: u64 = 0x9fa0;
const SYSFS: u64 = 0x6265_6572;

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

/// Whether two threads share the table of their open files.
pub fn same_files(a: u32, b: u32) -> io::Result<bool> {
    // SAFETY: the call takes numbers only and writes no memory.
    let result = unsafe {
        libc::syscall(
            libc::SYS_kcmp,
            libc::c_long::from(a),
            libc::c_long::from(b),
            libc::c_long::from(KCMP_FILES),
            0_u64,
            0_u64,
        )
    };
    check(result).map(|r| r == 0)
}

/// The name of the protocol of an open socket, asked through its link in `/proc`.
pub fn socket_protocol(path: &Path) -> io::Result<String> {
    let path = c_path(path)?;
    let mut name = [0_u8; 64];
    // SAFETY: both texts end with a zero byte, and the kernel writes at most `name.len()` bytes.
    let length = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"system.sockprotoname".as_ptr(),
            name.as_mut_ptr().cast(),
            name.len(),
        )
    };
    let length = usize::try_from(length).map_err(|_| io::Error::last_os_error())?;
    let name = String::from_utf8_lossy(&name[..length]).into_owned();
    Ok(name.trim_end_matches('\0').to_string())
}

/// A handle that only names a file: it can read nothing of it and gives no right.
pub fn handle(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
}

/// The facts of a file behind a link of `/proc`, and how the kernel describes the handle to it. The
/// content is not opened.
pub fn without_opening(path: &Path) -> io::Result<(Metadata, String)> {
    let file = handle(path)?;
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    Ok((file.metadata()?, info))
}

/// Makes shared memory without a file, one page long, that stays until the program ends.
fn shared_memory(file: Option<&File>) -> io::Result<usize> {
    let (flags, fd) = match file {
        Some(file) => (libc::MAP_SHARED, file.as_raw_fd()),
        None => (libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1),
    };
    // SAFETY: the kernel chooses a free address, so no memory of the program changes. Nothing reads
    // or writes the new memory.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            fd,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(address as usize)
}

/// Maps the first page of a file, shared and writable, until the program ends.
pub fn map_shared(file: &File) -> io::Result<()> {
    shared_memory(Some(file)).map(|_| ())
}

/// The kernel's own device for shared memory without a file, read from a mapping of this program.
pub fn shared_memory_device() -> Result<(u32, u32), String> {
    let address = shared_memory(None).map_err(|e| format!("shared memory: {e}"))?;
    let maps =
        fs::read_to_string("/proc/self/maps").map_err(|e| format!("/proc/self/maps: {e}"))?;
    proc::maps(&maps)?
        .iter()
        .find(|m| m.shared && (m.start..m.end).contains(&(address as u64)))
        .map(|m| m.device)
        .ok_or_else(|| "/proc/self/maps: no line for the shared memory of this program".to_string())
}

/// Whether the account of this program may use a name in this way, with its rights of now.
pub fn may(path: &Path, want: Want) -> io::Result<()> {
    let path = c_path(path)?;
    let mut mode = 0;
    for (wanted, bit) in [
        (want.read, libc::R_OK),
        (want.write, libc::W_OK),
        (want.enter, libc::X_OK),
    ] {
        if wanted {
            mode |= bit;
        }
    }
    // SAFETY: the path ends with a zero byte, and the call writes no memory.
    let result = unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), mode, libc::AT_EACCESS) };
    check(result.into()).map(|_| ())
}

/// Whether the mount or the disk below a path is read-only.
pub fn read_only(path: &Path) -> io::Result<bool> {
    let path = c_path(path)?;
    // SAFETY: a structure of numbers, for which all zero bytes are a value.
    let mut facts: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path ends with a zero byte, and the kernel fills the one structure.
    let result = unsafe { libc::statvfs(path.as_ptr(), &raw mut facts) };
    check(result.into())?;
    Ok(facts.f_flag & libc::ST_RDONLY != 0)
}

/// Whether a path is on a `proc` or `sysfs` file system. A path that is not there is on none: its
/// mount lies below another one.
pub fn of_the_kernel(path: &Path) -> io::Result<bool> {
    let path = c_path(path)?;
    // SAFETY: a structure of numbers, for which all zero bytes are a value.
    let mut facts: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path ends with a zero byte, and the kernel fills the one structure.
    let result = unsafe { libc::statfs(path.as_ptr(), &raw mut facts) };
    match check(result.into()) {
        Ok(_) => Ok([PROC, SYSFS].contains(&(facts.f_type as u64))),
        Err(e)
            if [libc::ENOENT, libc::ENOTDIR]
                .map(Some)
                .contains(&e.raw_os_error()) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Enters the name space behind an open file of `/proc/<pid>/ns/`.
pub fn enter(namespace: &File) -> io::Result<()> {
    // SAFETY: the call takes an open file and a number.
    let result = unsafe { libc::setns(namespace.as_raw_fd(), 0) };
    check(result.into()).map(|_| ())
}

/// Makes an open folder the root folder of this program.
pub fn change_root(folder: &File) -> io::Result<()> {
    // SAFETY: the call takes an open file only.
    check(unsafe { libc::fchdir(folder.as_raw_fd()) }.into())?;
    std::os::unix::fs::chroot(".")?;
    std::env::set_current_dir("/")
}

fn prctl(option: libc::c_int, value: libc::c_ulong) -> io::Result<()> {
    let zero: libc::c_ulong = 0;
    // SAFETY: the options that this file uses take numbers only.
    let result = unsafe { libc::prctl(option, value, zero, zero, zero) };
    check(result.into()).map(|_| ())
}

/// The kernel ends this program when the thread that started it ends.
pub fn end_with_parent() -> io::Result<()> {
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong)
}

pub fn no_new_rights() -> io::Result<()> {
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1)
}

/// Lowers the upper limit of the rights of this thread to a mask.
pub fn limit_rights(limit: u64) -> io::Result<()> {
    for right in 0..64 {
        if limit >> right & 1 == 1 {
            continue;
        }
        match prctl(libc::PR_CAPBSET_DROP, right) {
            // A right that this kernel does not have.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => break,
            result => result?,
        }
    }
    Ok(())
}

#[repr(C)]
struct CapabilityHead {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Takes an account, its groups and its rights. Only this thread changes: the calls go to the kernel
/// and not through the C library, which would change every thread.
pub fn become_account(uid: u32, gid: u32, groups: &[u32], rights: u64) -> io::Result<()> {
    prctl(libc::PR_SET_KEEPCAPS, 1)?;
    // SAFETY: the pointer and the count belong to one slice, which the kernel only reads.
    check(unsafe { libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) })?;
    // SAFETY: the call takes numbers only.
    check(unsafe { libc::syscall(libc::SYS_setresgid, gid, gid, gid) })?;
    // SAFETY: the call takes numbers only.
    check(unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) })?;
    let head = CapabilityHead {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    let half = |shift: u32| {
        let bits = (rights >> shift & u64::from(u32::MAX)) as u32;
        CapabilityData {
            effective: bits,
            permitted: bits,
            inheritable: 0,
        }
    };
    let data = [half(0), half(32)];
    // SAFETY: both structures have the layout of version 3 of the call, which reads two halves.
    check(unsafe { libc::syscall(libc::SYS_capset, &raw const head, data.as_ptr()) })?;
    Ok(())
}

/// Gives this thread a filter of calls that allows every call, so that it has the same mark as a
/// process with a real filter.
pub fn open_filter() -> io::Result<()> {
    let mut allow = libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    };
    let program = libc::sock_fprog {
        len: 1,
        filter: &raw mut allow,
    };
    // SAFETY: the kernel reads one instruction through the two pointers, which live until here.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &raw const program,
        )
    };
    check(result.into()).map(|_| ())
}

/// An open file of a type that no list names: it would tell about changes of files.
pub fn watcher() -> io::Result<OwnedFd> {
    // SAFETY: the call takes a number and gives a new open file, which nothing else owns.
    let fd = check(unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }.into())?;
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: see above.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
