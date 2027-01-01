//! Remembers how a server starts to talk.
//!
//! A server or its gateway that refuses a login often says why in plain text
//! before it closes, and the SSH library only reports "Disconnected".

use super::BoxStream;
use std::io::Result;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Enough for a web answer and the SSH greeting.
const LIMIT: usize = 400;

#[derive(Clone, Default)]
pub(super) struct FirstWords(Arc<Mutex<Vec<u8>>>);

impl FirstWords {
    /// Passes everything through unchanged and keeps a copy of the start.
    pub fn listen(inner: BoxStream) -> (BoxStream, Self) {
        let words = Self::default();
        let stream = Listening {
            inner,
            words: words.clone(),
            left: LIMIT,
        };
        (Box::new(stream), words)
    }

    /// One log line. Only readable lines: the key exchange that may follow is
    /// not text, and nothing here is secret.
    pub fn describe(&self) -> String {
        let bytes = crate::runtime::lock_poison_tolerant(&self.0);
        let lines: Vec<&str> = bytes
            .split(|byte| *byte == b'\n')
            .map_while(|line| std::str::from_utf8(line).ok())
            .map(str::trim)
            .take_while(|line| !line.contains(|c: char| c.is_control()))
            .filter(|line| !line.is_empty())
            .collect();
        match (bytes.is_empty(), lines.is_empty()) {
            (true, _) => "The server closed the connection without a word".into(),
            (_, true) => "The server closed the connection after data that is not text".into(),
            _ => format!(
                "The server closed the connection after saying: {}",
                lines.join(" | ")
            ),
        }
    }
}

struct Listening {
    inner: BoxStream,
    words: FirstWords,
    left: usize,
}

impl AsyncRead for Listening {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if self.left > 0 {
            let new = &buf.filled()[before..];
            let keep = new.len().min(self.left);
            crate::runtime::lock_poison_tolerant(&self.words.0).extend(&new[..keep]);
            self.left -= keep;
        }
        result
    }
}

impl AsyncWrite for Listening {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn heard(sent: &[u8]) -> String {
        let (mut server, client) = tokio::io::duplex(4096);
        let (mut stream, words) = FirstWords::listen(Box::new(client));
        server.write_all(sent).await.unwrap();
        drop(server);
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, sent);
        words.describe()
    }

    #[tokio::test]
    async fn the_log_shows_what_a_refusing_server_said() {
        assert!(heard(b"").await.ends_with("without a word"));
        let web = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
        assert!(
            heard(web)
                .await
                .ends_with("saying: HTTP/1.1 502 Bad Gateway | Connection: close")
        );
        // The key exchange after the greeting is not text.
        let greeting = b"SSH-2.0-dropbear_2019.78\r\n\0\0\x02\x14\x0b\x14\xff5E\n";
        assert!(
            heard(greeting)
                .await
                .ends_with("saying: SSH-2.0-dropbear_2019.78")
        );
        assert!(heard(&[0xff; 900]).await.ends_with("not text"));
    }
}
