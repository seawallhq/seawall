//! One line of a socket, read and written within a byte limit.
//!
//! The lookup socket carries one JSON line each way. The reader stops at the limit, so the other
//! side cannot make it use more memory than that.

use std::io::{self, ErrorKind};

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufWriter};

/// What [`read_line`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A whole line, without its line feed.
    Whole(Vec<u8>),
    /// The input ended before a first byte.
    End,
    /// The line is longer than the limit. The rest of it is still in the input, so the caller
    /// closes the connection.
    TooLong,
    /// The input ended inside a line.
    Cut,
}

/// Reads one line of at most `limit` bytes, its line feed not counted.
///
/// It is not safe to cancel: a dropped call loses the part of the line that it read.
pub async fn read_line<R>(reader: &mut R, limit: usize) -> io::Result<Line>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if line.is_empty() {
                Line::End
            } else {
                Line::Cut
            });
        }
        let end = chunk.iter().position(|&byte| byte == b'\n');
        let part = &chunk[..end.unwrap_or(chunk.len())];
        if part.len() > limit - line.len() {
            return Ok(Line::TooLong);
        }
        line.extend_from_slice(part);
        let used = part.len() + usize::from(end.is_some());
        reader.consume(used);
        if end.is_some() {
            return Ok(Line::Whole(line));
        }
    }
}

/// Writes one line and its line feed, and flushes. A line over the limit, or with a line feed
/// inside, is an `InvalidInput` error, and nothing is written.
///
/// A line that fits the buffer of 8 KiB with its line feed goes out in one write, so a program that
/// is killed leaves no part of it.
pub async fn write_line<W>(writer: &mut W, line: &[u8], limit: usize) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if line.len() > limit {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "a line of {} bytes is over the limit of {limit}",
                line.len()
            ),
        ));
    }
    if line.contains(&b'\n') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "a line holds a line feed",
        ));
    }
    let mut writer = BufWriter::new(writer);
    writer.write_all(line).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::BufReader;

    /// Keeps the bytes of each write apart.
    struct Writes(Vec<Vec<u8>>);

    impl AsyncWrite for Writes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.push(bytes.to_vec());
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Reads with a small buffer, so a line spans several reads.
    async fn read(input: &[u8], limit: usize) -> Vec<Line> {
        let mut reader = BufReader::with_capacity(3, input);
        let mut lines = Vec::new();
        loop {
            let line = read_line(&mut reader, limit).await.expect("read");
            let last = !matches!(line, Line::Whole(_));
            lines.push(line);
            if last {
                return lines;
            }
        }
    }

    fn whole(text: &str) -> Line {
        Line::Whole(text.as_bytes().to_vec())
    }

    #[tokio::test]
    async fn lines_then_the_end() {
        assert_eq!(
            read(b"one\n\nthree\n", 5).await,
            [whole("one"), whole(""), whole("three"), Line::End]
        );
        assert_eq!(read(b"", 5).await, [Line::End]);
    }

    #[tokio::test]
    async fn the_limit_counts_the_bytes_before_the_line_feed() {
        assert_eq!(read(b"12345\n", 5).await, [whole("12345"), Line::End]);
        assert_eq!(read(b"123456\n", 5).await, [Line::TooLong]);
        // No line feed is needed to refuse the line.
        assert_eq!(read(b"123456", 5).await, [Line::TooLong]);
    }

    #[tokio::test]
    async fn an_end_inside_a_line_is_cut() {
        assert_eq!(read(b"one\ntw", 5).await, [whole("one"), Line::Cut]);
        assert_eq!(read(b"12345", 5).await, [Line::Cut]);
    }

    #[tokio::test]
    async fn an_endless_line_stops_at_the_limit() {
        let mut reader = BufReader::new(tokio::io::repeat(b'a'));
        let line = read_line(&mut reader, 100_000).await.expect("read");
        assert_eq!(line, Line::TooLong);
    }

    #[tokio::test]
    async fn write_adds_the_line_feed_and_refuses_the_rest() {
        let mut out = Writes(Vec::new());
        write_line(&mut out, b"12345", 5).await.expect("write");
        for refused in [&b"123456"[..], b"1\n2"] {
            let error = write_line(&mut out, refused, 5).await.expect_err("refused");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
        }
        // One write, so a kill cannot leave the line without its line feed.
        assert_eq!(out.0, [b"12345\n"]);
    }
}
