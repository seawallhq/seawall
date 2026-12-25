//! The frames between the two halves of the way in: `seawall-helper ask`, which the forced command of
//! an SSH key starts as a plain account, and `seawall-helper serve`, which systemd starts as root for
//! one connection of a socket.
//!
//! A frame is one kind byte, the length of its data as 4 bytes, the highest first, and the data, at
//! most [`MAX_DATA`] bytes. The service first sends a [`Kind::Hello`]. The request is one [`Kind::Word`]
//! for each word, then the standard input in [`Kind::Input`] frames, then a [`Kind::End`]. The answer is
//! any number of [`Kind::Out`] and [`Kind::Err`] frames and one [`Kind::Exit`] with the exit code.
//!
//! The last frame is what makes an answer whole. A run that was killed, a connection that broke and
//! an answer that somebody cut all lack it, so [`read_answer`] never gives an exit code for them.

use std::io::{self, Read, Write};

use crate::{EXIT_CANNOT, EXIT_CHANGED, EXIT_IN_USE, EXIT_OK, EXIT_REFUSED};

/// The most bytes of data in one frame.
pub const MAX_DATA: usize = 64 * 1024;

/// What a frame holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The service is there and reads the request. It has no data.
    Hello,
    /// One word of the call.
    Word,
    /// A part of the standard input.
    Input,
    /// The request is whole. It has no data.
    End,
    /// A part of the standard output.
    Out,
    /// A part of the standard error.
    Err,
    /// The run ended. The data is one byte, the exit code.
    Exit,
}

impl Kind {
    const ALL: [Self; 7] = [
        Self::Hello,
        Self::Word,
        Self::Input,
        Self::End,
        Self::Out,
        Self::Err,
        Self::Exit,
    ];

    fn byte(self) -> u8 {
        match self {
            Self::Hello => b'H',
            Self::Word => b'W',
            Self::Input => b'I',
            Self::End => b'E',
            Self::Out => b'O',
            Self::Err => b'R',
            Self::Exit => b'X',
        }
    }
}

/// Why no frame could be read, or no whole answer.
#[derive(Debug)]
pub enum FrameError {
    /// The stream ended before the first byte of a frame.
    End,
    /// The stream ended inside a frame, or it cannot be read.
    Cut(io::Error),
    /// The bytes break the form of a frame, or a frame stands where it cannot.
    Malformed(&'static str),
}

/// Writes one frame with one call of `write_all` for the head and one for the data. Data over
/// [`MAX_DATA`] is an error, and nothing is written.
pub fn write_frame(to: &mut (impl Write + ?Sized), kind: Kind, data: &[u8]) -> io::Result<()> {
    let length = u32::try_from(data.len())
        .ok()
        .filter(|_| data.len() <= MAX_DATA)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let [a, b, c, d] = length.to_be_bytes();
    to.write_all(&[kind.byte(), a, b, c, d])?;
    to.write_all(data)
}

/// Reads one frame. The length is checked before any data is read.
pub fn read_frame(from: &mut (impl Read + ?Sized)) -> Result<(Kind, Vec<u8>), FrameError> {
    let mut head = [0; 5];
    let mut have = 0;
    while have < head.len() {
        match from.read(&mut head[have..]) {
            Ok(0) if have == 0 => return Err(FrameError::End),
            Ok(0) => return Err(FrameError::Cut(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => have += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Cut(e)),
        }
    }
    let [kind, length @ ..] = head;
    let Some(kind) = Kind::ALL.into_iter().find(|k| k.byte() == kind) else {
        return Err(FrameError::Malformed("a frame of an unknown kind"));
    };
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length > MAX_DATA {
        return Err(FrameError::Malformed("a frame over the limit"));
    }
    let mut data = vec![0; length];
    from.read_exact(&mut data).map_err(FrameError::Cut)?;
    Ok((kind, data))
}

/// Reads the answer after the hello, writes its standard output to `out` and its standard error to
/// `err`, and gives the exit code of the last frame. Every other end is an error: a stream that ends
/// before the last frame, a frame of the request, a code that the helper does not have, and a byte
/// after the last frame. By then a part of the output can be written already, so the caller must not
/// exit with a code that stands for a whole answer.
///
/// The outer error is one of `out` or `err`.
pub fn read_answer(
    from: &mut (impl Read + ?Sized),
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> io::Result<Result<i32, FrameError>> {
    loop {
        match read_frame(from) {
            Ok((Kind::Out, data)) => out.write_all(&data)?,
            Ok((Kind::Err, data)) => err.write_all(&data)?,
            Ok((Kind::Exit, data)) => {
                let code = match data[..] {
                    [code] => i32::from(code),
                    _ => return Ok(Err(FrameError::Malformed("a last frame of another length"))),
                };
                if ![
                    EXIT_OK,
                    EXIT_CANNOT,
                    EXIT_CHANGED,
                    EXIT_IN_USE,
                    EXIT_REFUSED,
                ]
                .contains(&code)
                {
                    return Ok(Err(FrameError::Malformed("an unknown exit code")));
                }
                // The service ends the stream after its last frame. A stream that breaks here takes
                // nothing from an answer that is whole.
                return Ok(match from.read(&mut [0]) {
                    Ok(1..) => Err(FrameError::Malformed("a byte after the last frame")),
                    Ok(0) | Err(_) => Ok(code),
                });
            }
            Ok(_) => return Ok(Err(FrameError::Malformed("a frame of the request"))),
            Err(e) => return Ok(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: Kind, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, kind, data).unwrap();
        bytes
    }

    fn answer(bytes: &[u8]) -> (Result<i32, FrameError>, Vec<u8>, Vec<u8>) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = read_answer(&mut &bytes[..], &mut out, &mut err).unwrap();
        (result, out, err)
    }

    /// The fault: an answer that was cut at any byte is taken for a whole one.
    #[test]
    fn only_a_whole_answer_gives_an_exit_code() {
        let whole = [
            frame(Kind::Out, b"value\n"),
            frame(Kind::Err, b"why\n"),
            frame(Kind::Out, &[b'x'; MAX_DATA]),
            frame(Kind::Exit, &[0]),
        ]
        .concat();
        let (result, out, err) = answer(&whole);
        assert_eq!(result.unwrap(), 0);
        assert_eq!(out.len(), 6 + MAX_DATA);
        assert_eq!(err, b"why\n");
        for cut in (0..200).chain(whole.len() - 200..whole.len()) {
            assert!(answer(&whole[..cut]).0.is_err(), "cut at {cut}");
        }
    }

    /// The fault: a malformed answer is taken for a whole one.
    #[test]
    fn a_malformed_answer_gives_no_exit_code() {
        let exit = |code| frame(Kind::Exit, &[code]);
        for code in [0, 1, 2, 3, 64] {
            assert_eq!(answer(&exit(code)).0.unwrap(), i32::from(code));
        }
        let mut over = frame(Kind::Out, b"");
        over[1..5].copy_from_slice(&65_537_u32.to_be_bytes());
        over.extend([b'x'; MAX_DATA + 1]);
        let cases = [
            ("code 4", exit(4)),
            ("code 255", exit(255)),
            ("no code", frame(Kind::Exit, b"")),
            ("two codes", frame(Kind::Exit, &[0, 0])),
            ("over the limit", [over, exit(0)].concat()),
            ("unknown kind", [b"Q\0\0\0\0".to_vec(), exit(0)].concat()),
            (
                "a second hello",
                [frame(Kind::Hello, b""), exit(0)].concat(),
            ),
            (
                "a frame after the last",
                [exit(0), frame(Kind::Out, b"x")].concat(),
            ),
            ("a second last frame", [exit(0), exit(0)].concat()),
            (
                "another byte after the last",
                [exit(0), b"Q".to_vec()].concat(),
            ),
        ];
        for (name, bytes) in cases {
            assert!(
                matches!(answer(&bytes).0, Err(FrameError::Malformed(_))),
                "{name}"
            );
        }
        assert!(write_frame(&mut Vec::new(), Kind::Out, &[0; MAX_DATA + 1]).is_err());
    }
}
