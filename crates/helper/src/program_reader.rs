//! The SSH reader and the firewall reader: the services `read-ssh` and `read-firewall`. Each [`Call`] is
//! one fixed run of one program. A reader has a right that the check service lacks,
//! so it parses nothing: it passes on how the program ended and what it printed, and the check service
//! reads that with [`unpack`]. Before `sshd -T`, it asks [`crate::sshd_sight`] whether `sshd` would skip a
//! file.

use protocol::tables::Program;

use crate::mounts::Mounts;
use crate::run::{self, Output, RunError};
use crate::sshd_sight;
use crate::way_in::{Call, Service};

impl Call {
    /// The arguments of the program.
    const fn arguments(self) -> &'static [&'static str] {
        match self {
            Self::Effective => &["-T"],
            Self::Text => &["list", "ruleset"],
            Self::Json => &["-j", "list", "ruleset"],
        }
    }

    /// The call of a program that only a reader may run, `None` for any other program. A run with other
    /// arguments has no call, so it is an error.
    pub fn of(program: Program, arguments: &[&str]) -> Option<Result<Self, RunError>> {
        let service = match program {
            Program::Sshd => Service::ReadSsh,
            Program::Nft => Service::ReadFirewall,
            _ => return None,
        };
        let same = |call: &Self| call.service() == service && call.arguments() == arguments;
        let call = Self::ALL.into_iter().find(same);
        Some(call.ok_or_else(|| RunError(std::io::Error::other("no reader runs this call"))))
    }
}

/// Runs the program of the call and gives the answer: a line `<exit code or signal> <length of standard
/// error> <length of standard output>`, then the bytes of both. The standard error of `sshd` is left
/// out, because no fact reads it.
pub fn answer(call: Call) -> Result<Vec<u8>, String> {
    // Both families have the two programs by the same path, so the reader needs no look at the system.
    let ran = match call {
        Call::Effective => {
            let keys = sshd_sight::every_file_of_the_reader(&Mounts::of_this_process()?)?;
            let ran = run::run(Program::Sshd, call.arguments(), None);
            if ran.as_ref().is_ok_and(|output| !output.success())
                && let Some(why) = sshd_sight::hidden_host_keys(&keys)
            {
                return Err(why);
            }
            ran.map(|output| (output, Vec::new()))
        }
        Call::Text | Call::Json => run::run_with_stderr(Program::Nft, call.arguments(), None),
    };
    let (output, stderr) = ran.map_err(|e| e.to_string())?;
    Ok(pack(&output, &stderr))
}

const SIGNAL: &str = "signal";

fn pack(output: &Output, stderr: &[u8]) -> Vec<u8> {
    let end = output
        .code
        .map_or(SIGNAL.to_string(), |code| code.to_string());
    let line = format!("{end} {} {}\n", stderr.len(), output.stdout.len());
    [line.as_bytes(), stderr, &output.stdout].concat()
}

/// The result in the answer of a reader. An answer of another form, or with more or fewer bytes than its
/// first line says, is an error, so it never looks like a program that printed nothing.
pub(crate) fn unpack(answer: &[u8]) -> Result<(Output, Vec<u8>), String> {
    let read = || {
        let at = answer.iter().position(|byte| *byte == b'\n')?;
        let line = std::str::from_utf8(&answer[..at]).ok()?;
        let [end, stderr, stdout] = line.split(' ').collect::<Vec<_>>()[..] else {
            return None;
        };
        let code = match end {
            SIGNAL => None,
            code => Some(code.parse().ok()?),
        };
        let bytes = &answer[at + 1..];
        let (stderr, rest) = bytes.split_at_checked(stderr.parse().ok()?)?;
        if stdout.parse() != Ok(rest.len()) {
            return None;
        }
        Some((Output::new(code, rest.to_vec()), stderr.to_vec()))
    };
    read().ok_or_else(|| "the reader gave an unexpected answer".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fault: a cut or changed result reads as a program that exited 0 and printed nothing, or fewer
    /// rules.
    #[test]
    fn a_packed_result_is_whole_or_an_error() {
        let output = Output::new(Some(0), b"table ip a {\n}\xff".to_vec());
        let packed = pack(&output, b"why\n");
        assert_eq!(unpack(&packed), Ok((output, b"why\n".to_vec())));
        for cut in 0..packed.len() {
            assert!(unpack(&packed[..cut]).is_err(), "cut at {cut}");
        }
        assert!(unpack(&[&packed[..], b"x"].concat()).is_err());
        for (code, stderr) in [(Some(1), &b"no"[..]), (Some(0), b""), (None, b"")] {
            let output = Output::new(code, Vec::new());
            assert_eq!(
                unpack(&pack(&output, stderr)),
                Ok((output, stderr.to_vec()))
            );
        }
        for odd in [
            "\n",
            "x 0 0\n",
            " 0 0\n",
            "0 0\n",
            "0 0 0 0\n",
            "0 -1 0\n",
            "0 1 0\n",
        ] {
            assert!(unpack(odd.as_bytes()).is_err(), "{odd:?}");
        }
    }
}
