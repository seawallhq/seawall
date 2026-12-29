//! The filter on the arguments of system calls, for the service of the SSH fix and that of its undo.
//!
//! Both run with the user id of root. So the checks of the kernel let them send a signal to a process
//! outside the service, change its limits, or make it wait for a lock. `SystemCallFilter=` of the units
//! closes the calls that nothing there needs. It cannot look at an argument, and `fcntl`, `ioctl`,
//! `prlimit64` and `prctl` have uses that every program needs. This filter refuses the other uses with
//! `EPERM`.
//!
//! It holds for this process and every program that it starts, and nothing takes it away. It also
//! refuses `flock`, so the helper takes its own lock first (`write::FirstLock`). It must be
//! there before the process reads a request.
//!
//! A call through another architecture ends the process, because its numbers mean other calls.

use rustix::fs::FlockOperation;
use rustix::io::Errno;
use rustix::process::{Resource, getpid, getrlimit, prlimit};
use seccompiler::{
    BackendError, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

/// The commands of `fcntl` that set a receiver of signals (`F_SETOWN`, `F_SETOWN_EX`), take a lease
/// (`F_SETLEASE`), or take a lock on a part of a file (`F_SETLK`, `F_SETLKW`, `F_OFD_SETLK`,
/// `F_OFD_SETLKW`). A lease or a lock makes a process of root wait.
const FCNTL: [u64; 7] = [8, 15, 1024, 6, 7, 37, 38];

/// The commands of `ioctl` that set a receiver of signals: `FIOSETOWN` and `SIOCSPGRP`.
const IOCTL: [u64; 2] = [0x8901, 0x8902];

/// `PR_SCHED_CORE` of `prctl`, which can keep a processor core from another process.
const SCHED_CORE: u64 = 62;

/// The bit of a call of x32 on amd64. Such a call has the architecture of amd64, and some kernels
/// take it.
const X32: i64 = 0x4000_0000;

/// The numbers of the five calls.
struct Numbers {
    fcntl: i64,
    ioctl: i64,
    flock: i64,
    prctl: i64,
    prlimit64: i64,
}

const AMD64: Numbers = Numbers {
    fcntl: 72,
    ioctl: 16,
    flock: 73,
    prctl: 157,
    prlimit64: 302,
};

/// Only `ioctl` has a number of its own in x32.
const AMD64_X32: Numbers = Numbers {
    fcntl: X32 | AMD64.fcntl,
    ioctl: X32 | 514,
    flock: X32 | AMD64.flock,
    prctl: X32 | AMD64.prctl,
    prlimit64: X32 | AMD64.prlimit64,
};

const ARM64: Numbers = Numbers {
    fcntl: 25,
    ioctl: 29,
    flock: 32,
    prctl: 167,
    prlimit64: 261,
};

/// Sets the filter for this process and looks whether it holds. The process must have one thread.
pub fn set() -> Result<(), String> {
    let program = std::env::consts::ARCH.try_into().and_then(program);
    let program = program.map_err(|e| format!("the filter: {e}"))?;
    seccompiler::apply_filter(&program).map_err(|e| format!("the filter: {e}"))?;
    holds()
}

/// The program of the filter for one architecture. One that has no numbers here is an error.
fn program(arch: TargetArch) -> Result<BpfProgram, BackendError> {
    let tables: &[Numbers] = match arch {
        TargetArch::x86_64 => &[AMD64, AMD64_X32],
        TargetArch::aarch64 => &[ARM64],
        TargetArch::riscv64 => return Err(BackendError::InvalidTargetArch("riscv64".to_string())),
    };
    // The kernel reads each of these arguments as 32 bits, so the filter leaves the others out.
    let when = |argument, compare, value| {
        SeccompCondition::new(argument, SeccompCmpArgLen::Dword, compare, value)
            .and_then(|condition| SeccompRule::new(vec![condition]))
    };
    let one_of = |argument, values: &[u64]| -> Result<Vec<SeccompRule>, BackendError> {
        let rules = values.iter().map(|v| when(argument, SeccompCmpOp::Eq, *v));
        rules.collect()
    };
    let mut rules = Vec::new();
    for numbers in tables {
        rules.extend([
            (numbers.fcntl, one_of(1, &FCNTL)?),
            (numbers.ioctl, one_of(1, &IOCTL)?),
            (numbers.prctl, one_of(0, &[SCHED_CORE])?),
            // 0 is the process itself, which the C library needs.
            (numbers.prlimit64, vec![when(0, SeccompCmpOp::Ne, 0)?]),
            // With no rule, every call matches.
            (numbers.flock, Vec::new()),
        ]);
    }
    let refuse = SeccompAction::Errno(Errno::PERM.raw_os_error().unsigned_abs());
    SeccompFilter::new(
        rules.into_iter().collect(),
        SeccompAction::Allow,
        refuse,
        arch,
    )?
    .try_into()
}

/// Tries three of the refused calls on this process. Each does no harm when it is allowed. There is one
/// program for all calls, so a kernel that holds it to these holds it to the others.
fn holds() -> Result<(), String> {
    let file = std::fs::File::open("/proc/self/status").map_err(|e| format!("the filter: {e}"))?;
    let refused = |what: &str, result: Result<(), Errno>| match result {
        Err(Errno::PERM) => Ok(()),
        _ => Err(format!("{what} is allowed")),
    };
    let shared = FlockOperation::NonBlockingLockShared;
    refused("flock", rustix::fs::flock(&file, shared))?;
    refused("fcntl", rustix::fs::fcntl_lock(&file, shared))?;
    let limit = getrlimit(Resource::Core);
    refused(
        "prlimit",
        prlimit(Some(getpid()), Resource::Core, limit).map(|_| ()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::process::Command;

    /// What the program gives for a call: the value that the kernel gets.
    fn run(program: &BpfProgram, arch: u32, number: i64, arguments: [u64; 6]) -> u32 {
        let mut data = Vec::new();
        data.extend(u32::try_from(number).unwrap().to_le_bytes());
        data.extend(arch.to_le_bytes());
        data.extend([0; 8]);
        for argument in arguments {
            data.extend(argument.to_le_bytes());
        }
        let (mut at, mut value) = (0, 0u32);
        loop {
            let line = &program[at];
            at += 1;
            let jump = |yes: bool| usize::from(if yes { line.jt } else { line.jf });
            match line.code {
                0x20 => {
                    let from = usize::try_from(line.k).unwrap();
                    value = u32::from_le_bytes(data[from..from + 4].try_into().unwrap());
                }
                0x05 => at += usize::try_from(line.k).unwrap(),
                0x15 => at += jump(value == line.k),
                0x25 => at += jump(value > line.k),
                0x35 => at += jump(value >= line.k),
                0x54 => value &= line.k,
                0x06 => return line.k,
                other => panic!("the test does not know the instruction {other:#x}"),
            }
        }
    }

    /// The fault: the filter of one architecture lets a call through, or refuses one that every
    /// program needs. This runs for both, whatever the machine is.
    #[test]
    fn each_architecture_has_its_own_numbers() {
        const ALLOW: u32 = 0x7fff_0000;
        const REFUSE: u32 = 0x0005_0001;
        const END: u32 = 0x8000_0000;
        let (amd64, arm64) = (0xc000_003e, 0xc000_00b7);
        // fcntl, ioctl, flock, prctl, prlimit64 and read, from the tables of the kernel.
        for (arch, audit, other, numbers) in [
            (TargetArch::x86_64, amd64, arm64, [72, 16, 73, 157, 302, 0]),
            (
                TargetArch::x86_64,
                amd64,
                arm64,
                [72, 514, 73, 157, 302, 0].map(|n| n + 0x4000_0000),
            ),
            (
                TargetArch::aarch64,
                arm64,
                amd64,
                [25, 29, 32, 167, 261, 63],
            ),
        ] {
            let program = program(arch).unwrap();
            let [fcntl, ioctl, flock, prctl, prlimit, read] = numbers;
            let high = 1 << 32;
            for (number, arguments, want) in [
                (fcntl, [3, 8], REFUSE),
                (fcntl, [3, 15], REFUSE),
                (fcntl, [3, 1024], REFUSE),
                (fcntl, [3, 6], REFUSE),
                (fcntl, [3, 7], REFUSE),
                (fcntl, [3, 37], REFUSE),
                (fcntl, [3, 38], REFUSE),
                (fcntl, [3, high | 8], REFUSE),
                (ioctl, [3, 0x8901], REFUSE),
                (ioctl, [3, 0x8902], REFUSE),
                (ioctl, [3, high | 0x8901], REFUSE),
                (flock, [3, 2], REFUSE),
                (flock, [3, 8], REFUSE),
                (prctl, [62, 1], REFUSE),
                (prctl, [high | 62, 1], REFUSE),
                (prlimit, [1, 7], REFUSE),
                (prlimit, [high | 1, 7], REFUSE),
                // Descriptor flags, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC, the terminal and the own limits.
                (fcntl, [3, 1], ALLOW),
                (fcntl, [3, 2], ALLOW),
                (fcntl, [3, 3], ALLOW),
                (fcntl, [3, 4], ALLOW),
                (fcntl, [3, 1030], ALLOW),
                // The file descriptor is no command.
                (fcntl, [8, 1], ALLOW),
                (ioctl, [3, 0x5401], ALLOW),
                (prctl, [38, 1], ALLOW),
                (prlimit, [0, 7], ALLOW),
                (read, [3, 8], ALLOW),
            ] {
                let [first, second] = arguments;
                let arguments = [first, second, 0, 0, 0, 0];
                let said = run(&program, audit, number, arguments);
                assert_eq!(said, want, "{arch:?} {number} {arguments:x?}");
                let said = run(&program, other, number, arguments);
                assert_eq!(said, END, "{arch:?} {number} from another architecture");
            }
        }
        assert!(program(TargetArch::riscv64).is_err());
    }

    /// Makes each call on itself, with `$^X` in a program, and prints the names of those that give `EPERM`.
    const CALLS: &str = r#"
        my $arm = (POSIX::uname())[4] eq "aarch64";
        my ($fcntl, $ioctl, $flock, $prctl, $prlimit) = $arm ? (25, 29, 32, 167, 261) : (72, 16, 73, 157, 302);
        open(my $file, "<", "/proc/self/status") or die;
        pipe(my $from, my $to) or die;
        my ($f, $p, $none) = (fileno $file, fileno $from, "\0" x 64);
        my @calls = (
            own => [$fcntl, $p, 8, $$], own_ex => [$fcntl, $p, 15, pack("i i", 1, $$)],
            lease => [$fcntl, $f, 1024, 2],
            (map {; "lock$_" => [$fcntl, $f, $_, $none] } 6, 7, 37, 38),
            fio => [$ioctl, $p, 0x8901, pack("i", $$)], sioc => [$ioctl, $p, 0x8902, pack("i", $$)],
            flock => [$flock, $f, 5], limit => [$prlimit, $$, 4, 0, $none], core => [$prctl, 62, 0, 0, 0, 0],
            limit0 => [$prlimit, 0, 4, 0, $none], flags => [$fcntl, $f, 3, 0],
        );
        while (my ($name, $call) = splice(@calls, 0, 2)) {
            my ($number, @rest) = @$call;
            $! = 0;
            my $said = syscall($number, @rest);
            print "$name " if $said == -1 && $! == 1;
        }"#;

    /// The fault: a program that the helper starts can still make one of the calls. The filter holds for one
    /// thread and what it starts, so the test sets it in a thread of its own.
    #[test]
    fn a_program_inherits_the_filter() {
        let refused = || {
            let output = Command::new("perl").args(["-MPOSIX", "-e", CALLS]).output();
            let output = output.unwrap();
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        assert!(holds().is_err());
        assert!(!refused().contains("flock"));
        let said = std::thread::spawn(move || {
            set().unwrap();
            refused()
        });
        assert_eq!(
            said.join().unwrap(),
            "own own_ex lease lock6 lock7 lock37 lock38 fio sioc flock limit core "
        );
        assert!(holds().is_err());
    }
}
