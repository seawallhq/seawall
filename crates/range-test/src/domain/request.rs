//! `--lookup-request`: one raw line to the socket of the lookup service, and its one line back. The
//! suite runs it in the container `tool`.

use std::io;
use std::path::Path;
use std::time::Duration;

use domain::line::{Line, read_line, write_line};
use domain::lookup::{MAX_REQUEST, MAX_RESPONSE};
use tokio::io::{AsyncBufRead, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// How long the whole exchange may take. The lookup service ends each request within 90 seconds.
const ANSWER_TIME: Duration = Duration::from_secs(95);

/// Sends the line of the standard input and prints the answer. The result is the exit code.
pub fn main(socket: &Path) -> i32 {
    let exchange = || -> Result<Vec<u8>, String> {
        let mut line = Vec::new();
        // One byte over the limit is enough to refuse the line.
        let limit = u64::try_from(MAX_REQUEST).map_err(|error| error.to_string())? + 2;
        let input = io::Read::take(io::stdin().lock(), limit);
        io::BufRead::read_until(&mut io::BufReader::new(input), b'\n', &mut line)
            .map_err(|error| format!("reading the standard input: {error}"))?;
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?
            .block_on(ask(socket, &line, ANSWER_TIME))
    };
    match exchange() {
        Ok(answer) => {
            println!("{}", String::from_utf8_lossy(&answer));
            0
        }
        Err(error) => {
            eprintln!("seawall-range-test: {error}");
            1
        }
    }
}

/// Sends one line and reads one line.
async fn ask(socket: &Path, line: &[u8], time: Duration) -> Result<Vec<u8>, String> {
    let shown = socket.display();
    let exchange = async {
        let stream = UnixStream::connect(socket).await?;
        let (read, mut write) = stream.into_split();
        write_line(&mut write, line, MAX_REQUEST).await?;
        // The service drops a request whose caller closes, so `write` lives until the answer.
        let answer = answer(&mut BufReader::new(read)).await;
        drop(write);
        answer
    };
    match timeout(time, exchange).await {
        Ok(answer) => answer.map_err(|error| format!("{shown}: {error}")),
        Err(_) => Err(format!("{shown}: no answer within {time:?}")),
    }
}

async fn answer<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    match read_line(reader, MAX_RESPONSE).await? {
        Line::Whole(line) => Ok(line),
        Line::End => Err(io::Error::other("closed with no answer")),
        Line::Cut => Err(io::Error::other("the answer has no line feed")),
        Line::TooLong => Err(io::Error::other("the answer is over the limit")),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::super::tests::{Folder, PATIENCE};
    use super::*;

    /// Serves one connection: reads the request line, sends the bytes, and closes or holds.
    async fn against(reply: &'static [u8], hold: bool, time: Duration) -> Result<Vec<u8>, String> {
        let folder = Folder::new();
        let socket = folder.0.join("s");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.expect("read");
            assert_eq!(&request, b"ask\n");
            let _ = stream.write_all(reply).await;
            if hold {
                std::future::pending::<()>().await;
            }
        });
        let answer = tokio::time::timeout(PATIENCE, ask(&socket, b"ask", time)).await;
        server.abort();
        answer.expect("an end in time")
    }

    #[tokio::test]
    async fn one_line_goes_each_way() {
        // Twice: the caller can ask again.
        for _ in 0..2 {
            assert_eq!(
                against(b"answer\n", true, PATIENCE).await,
                Ok(b"answer".to_vec())
            );
        }
    }

    #[tokio::test]
    async fn every_other_end_is_an_error() {
        let short = Duration::from_millis(300);
        for (reply, hold, time, message) in [
            (&b""[..], true, short, "no answer within 300ms"),
            (b"", false, PATIENCE, "closed with no answer"),
            (b"half", false, PATIENCE, "no line feed"),
        ] {
            let error = against(reply, hold, time).await.expect_err("an error");
            assert!(error.contains(message), "{error}");
        }
        let long: &'static [u8] = vec![b'a'; MAX_RESPONSE + 1].leak();
        let error = against(long, true, PATIENCE).await.expect_err("an error");
        assert!(error.contains("over the limit"), "{error}");

        let folder = Folder::new();
        let time = PATIENCE;
        assert!(ask(&folder.0.join("none"), b"ask", time).await.is_err());
        let refused = folder.0.join("refused");
        drop(UnixListener::bind(&refused).expect("bind"));
        assert!(ask(&refused, b"ask", time).await.is_err());
        let held = folder.0.join("held");
        let _listener = UnixListener::bind(&held).expect("bind");
        let long = vec![b'a'; MAX_REQUEST + 1];
        let error = ask(&held, &long, time).await.expect_err("an error");
        assert!(error.contains("over the limit"), "{error}");
    }
}
