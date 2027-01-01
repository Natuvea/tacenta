//! The WebSocket carriage of the framed services (decision 0090).
//!
//! A browser cannot open a TCP socket, so the gateway offers each of the
//! four services at `{ws}/{service}` as a WebSocket, and pipes bytes to the
//! service's TCP port. This module is the client side of that in Rust: a
//! [`WsStream`] presents a WebSocket as an `AsyncRead + AsyncWrite` byte
//! stream, so the existing `establish` paths speak the unchanged framing over
//! it, and [`connect`] opens one over this crate's own TCP and TLS. Every
//! write becomes one binary message, of 16 KiB at most, taken once the one
//! before has left; reads concatenate binary messages, so message boundaries
//! carry no meaning and the framing is the only framing.
//!
//! Text messages are a protocol error, and a close frame is end of stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::url::Target;
use crate::{AccountConnection, ClientTls, Connection, DirConnection, ProvisionConnection};

/// The most that one write takes. A client ends a connection on which
/// nothing moves while an answer is owed, and what it sees move is what is
/// taken here: a long frame taken whole would look like silence.
const PIECE: usize = 16 * 1024;

/// The stream under a client WebSocket: TCP, or TLS over TCP.
pub enum MaybeTls {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A WebSocket presented as a byte stream; see the module documentation.
pub struct WsStream<S> {
    inner: WebSocketStream<S>,
    /// Bytes of the last binary message not yet handed to a reader.
    pending: Bytes,
    /// A close frame or the end of the stream has been seen.
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// Wrap an accepted or connected WebSocket.
    pub fn new(inner: WebSocketStream<S>) -> WsStream<S> {
        WsStream {
            inner,
            pending: Bytes::new(),
            eof: false,
        }
    }
}

fn io_err(e: tokio_tungstenite::tungstenite::Error) -> io::Error {
    use tokio_tungstenite::tungstenite::Error as E;
    match e {
        E::Io(e) => e,
        E::ConnectionClosed | E::AlreadyClosed => {
            io::Error::new(io::ErrorKind::UnexpectedEof, "websocket closed")
        }
        other => io::Error::other(other),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let n = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending[..n]);
                let _ = self.pending.split_to(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(Message::Binary(b))) => self.pending = b,
                Some(Ok(Message::Text(_))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text message on a binary carriage",
                    )));
                }
                // Pings are answered by the library on the next poll; pongs
                // and raw frames carry nothing for us.
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(Some(frame))))
                    if u16::from(frame.code) == crate::CLOSE_RATE_LIMITED =>
                {
                    return Poll::Ready(Err(crate::rate_limited()));
                }
                Some(Ok(Message::Close(_))) | None => self.eof = true,
                Some(Err(e)) => return Poll::Ready(Err(io_err(e))),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let buf = &buf[..buf.len().min(PIECE)];
        ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(io_err)?;
        Pin::new(&mut self.inner)
            .start_send(Message::Binary(Bytes::copy_from_slice(buf)))
            .map_err(io_err)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(io_err)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx).map_err(io_err)
    }
}

/// Open a WebSocket at `url` (`ws://` or `wss://`), over this crate's own TCP
/// and, for `wss://`, TLS under `tls` presenting the URL's host. The
/// handshake is the WebSocket library's; the bytes under it are ours.
pub async fn connect(url: &str, tls: &ClientTls) -> io::Result<WsStream<MaybeTls>> {
    let target = Target::parse(url)?;
    if !matches!(target.scheme.as_str(), "ws" | "wss") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "url must start with ws:// or wss://",
        ));
    }
    let tcp = TcpStream::connect((target.host.as_str(), target.port)).await?;
    let io = if target.tls {
        MaybeTls::Tls(Box::new(tls.wrap_tcp(&target.host, tcp).await?))
    } else {
        MaybeTls::Plain(tcp)
    };
    over(url, io).await
}

/// The handshake of [`connect`], over a stream already open.
async fn over<S: AsyncRead + AsyncWrite + Unpin>(url: &str, io: S) -> io::Result<WsStream<S>> {
    // Every message goes straight to `io`. The library would gather 128 KiB
    // first, which would count as sent.
    let config = WebSocketConfig::default().write_buffer_size(0);
    let (stream, _response) = tokio_tungstenite::client_async_with_config(url, io, Some(config))
        .await
        .map_err(|e| match e {
            // An older gateway refuses with the HTTP status.
            tokio_tungstenite::tungstenite::Error::Http(ref r) if r.status().as_u16() == 429 => {
                crate::rate_limited()
            }
            e => io_err(e),
        })?;
    Ok(WsStream::new(stream))
}

impl AccountConnection {
    /// [`connect`](AccountConnection::connect) over the WebSocket at `url`.
    pub async fn connect_ws(url: &str, tls: &ClientTls) -> io::Result<AccountConnection> {
        AccountConnection::establish(connect(url, tls).await?).await
    }
}

impl DirConnection {
    /// [`connect`](DirConnection::connect) over the WebSocket at `url`.
    pub async fn connect_ws(url: &str, tls: &ClientTls) -> io::Result<DirConnection> {
        DirConnection::establish(connect(url, tls).await?).await
    }
}

impl ProvisionConnection {
    /// [`connect`](ProvisionConnection::connect) over the WebSocket at `url`.
    pub async fn connect_ws(url: &str, tls: &ClientTls) -> io::Result<ProvisionConnection> {
        ProvisionConnection::establish(connect(url, tls).await?).await
    }
}

impl Connection {
    /// [`connect_as`](Connection::connect_as) over the WebSocket at `url`.
    pub async fn connect_as_ws(
        url: &str,
        tls: &ClientTls,
        device: &tacenta_relay::DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> io::Result<Connection> {
        Connection::establish(connect(url, tls).await?, device, sign).await
    }

    /// [`connect_as_ws`](Connection::connect_as_ws), pinging `signal` as
    /// [`establish_with_signal`](Connection::establish_with_signal) does.
    pub async fn connect_as_ws_with_signal(
        url: &str,
        tls: &ClientTls,
        device: &tacenta_relay::DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
        signal: std::sync::Arc<tokio::sync::Notify>,
    ) -> io::Result<Connection> {
        Connection::establish_with_signal(connect(url, tls).await?, device, sign, signal).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame, write_frame};
    use tokio::net::TcpListener;

    /// A WebSocket server that echoes the framed protocol: reads frames off
    /// a `WsStream` and writes each one back, so the test proves the byte
    /// stream carries the framing in both directions across messages.
    async fn framed_echo_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut stream = WsStream::new(ws);
            while let Ok(Some(frame)) = read_frame(&mut stream).await {
                write_frame(&mut stream, &frame).await.unwrap();
            }
        });
        format!("ws://{addr}/v1/ws/echo")
    }

    #[tokio::test]
    async fn frames_round_trip_over_a_websocket() {
        let url = framed_echo_server().await;
        let mut ws = connect(&url, &ClientTls::web_pki()).await.unwrap();
        for payload in [&b"hello"[..], &[0u8; 70_000][..], b""] {
            write_frame(&mut ws, payload).await.unwrap();
            let back = read_frame(&mut ws).await.unwrap().unwrap();
            assert_eq!(back, payload);
        }
        // The framing survives a read that spans messages: two frames sent
        // back to back arrive as two frames.
        write_frame(&mut ws, b"one").await.unwrap();
        write_frame(&mut ws, b"two").await.unwrap();
        assert_eq!(read_frame(&mut ws).await.unwrap().unwrap(), b"one");
        assert_eq!(read_frame(&mut ws).await.unwrap().unwrap(), b"two");
    }

    /// A long write is taken only as fast as it leaves, so that whoever
    /// counts what is taken sees a slow network move.
    #[tokio::test]
    async fn a_long_write_is_taken_as_it_leaves() {
        use std::cell::Cell;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (near, far) = tokio::io::duplex(1024);
        let (near, far) = tokio::join!(
            over("ws://peer/", near),
            tokio_tungstenite::accept_async(far)
        );
        let (mut near, mut far) = (near.unwrap(), WsStream::new(far.unwrap()));
        let long: Vec<u8> = (0..1u32 << 18).flat_map(u32::to_be_bytes).collect();
        let taken = Cell::new(0);
        let writes = async {
            while taken.get() < long.len() {
                let n = near.write(&long[taken.get()..]).await.unwrap();
                taken.set(taken.get() + n);
            }
            near.flush().await.unwrap();
        };
        let reads = async {
            let mut came = Vec::new();
            while came.len() < long.len() {
                assert!(far.read_buf(&mut came).await.unwrap() > 0);
                let ahead = taken.get() - came.len();
                assert!(ahead <= 4 * PIECE, "{ahead} bytes taken and not sent");
            }
            came
        };
        let ((), came) = tokio::join!(writes, reads);
        assert!(came == long);
    }

    #[tokio::test]
    async fn a_text_message_is_a_protocol_error_and_close_is_eof() {
        use futures_util::SinkExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            ws.send(Message::Text("nope".into())).await.unwrap();
            ws.close(None).await.unwrap();
        });
        let mut ws = connect(&format!("ws://{addr}/"), &ClientTls::web_pki())
            .await
            .unwrap();
        let err = read_frame(&mut ws).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(read_frame(&mut ws).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn the_rate_limit_close_code_is_a_rate_limit() {
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for code in [crate::CLOSE_RATE_LIMITED, 1000] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                ws.close(Some(CloseFrame {
                    code: code.into(),
                    reason: "".into(),
                }))
                .await
                .unwrap();
            }
        });
        let url = format!("ws://{addr}/");
        let mut ws = connect(&url, &ClientTls::web_pki()).await.unwrap();
        let err = read_frame(&mut ws).await.unwrap_err();
        assert!(crate::is_rate_limited(&err), "{err}");
        // Any other close is an ordinary end of stream.
        let mut ws = connect(&url, &ClientTls::web_pki()).await.unwrap();
        assert!(read_frame(&mut ws).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_older_gateways_http_429_is_a_rate_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for status in ["429 Too Many Requests", "502 Bad Gateway"] {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = tcp.read(&mut buf).await;
                let reply = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
                tcp.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let url = format!("ws://{addr}/");
        let Err(err) = connect(&url, &ClientTls::web_pki()).await else {
            panic!("connected")
        };
        assert!(crate::is_rate_limited(&err), "{err}");
        let Err(err) = connect(&url, &ClientTls::web_pki()).await else {
            panic!("connected")
        };
        assert!(!crate::is_rate_limited(&err), "{err}");
    }

    #[test]
    fn only_websocket_urls_are_accepted() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt
            .block_on(connect("http://127.0.0.1:1/", &ClientTls::web_pki()))
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
