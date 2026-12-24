//! A pipe that is full, whose reader is open and does not read. A write to it blocks.

use std::io::{ErrorKind, PipeReader, PipeWriter, Write};

use nix::fcntl::{FcntlArg, OFlag, fcntl};

/// The test keeps the reader: without it, a write gives an error in place of blocking.
pub fn full_pipe() -> (PipeReader, PipeWriter) {
    let (reader, mut writer) = std::io::pipe().unwrap();
    let flags = OFlag::from_bits_retain(fcntl(&writer, FcntlArg::F_GETFL).unwrap());
    fcntl(&writer, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).unwrap();
    // The last writes have one byte, so no space is left for a message of any length.
    for size in [4096, 1] {
        let bytes = vec![b'x'; size];
        loop {
            match writer.write(&bytes) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("filling the pipe: {e}"),
            }
        }
    }
    fcntl(&writer, FcntlArg::F_SETFL(flags)).unwrap();
    (reader, writer)
}
