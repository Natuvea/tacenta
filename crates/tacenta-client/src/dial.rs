//! How a client reaches the four services: TCP (plain or under TLS), or the
//! WebSocket carriage (decision 0090). One value, threaded through
//! every connect and reconnect, so the protocol code never knows which.

use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tacenta_transport::{
    AccountConnection, ClientTls, Connection, DirConnection, ProvisionConnection,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

/// How long one connection may take to be made: a network that swallows
/// packets otherwise holds the client for minutes.
const CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// How long a request may take to end once the client is paused
/// ([`Client::pause`](crate::Client::pause)): well inside the 30 seconds
/// iOS gives an app that goes to the background.
pub(crate) const PAUSE_GRACE: Duration = Duration::from_secs(5);

/// Whether a client uses the network ([`Client::pause`](crate::Client::pause)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Online {
    Yes,
    /// Going: no connection is made, and one still open has
    /// [`PAUSE_GRACE`] from its next use.
    Leaving,
    /// Gone: what was still under way fails.
    No,
}

/// One client's switch, shared by every connection it makes.
pub(crate) type Net = Arc<watch::Sender<Online>>;

/// A byte stream a service can be spoken over.
pub trait ByteStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync> ByteStream for T {}

/// The future a [`Connector`] returns.
pub type Connecting = Pin<Box<dyn Future<Output = Result<Box<dyn ByteStream>>> + Send>>;

/// A caller-supplied way of reaching the four services: given a service
/// name (`directory`, `relay`, `accounts`, `provisioning`), open a byte
/// stream to it. This is how a host that owns the sockets, the browser
/// above all, lends them to the client: the WebAssembly head implements it
/// with a WebSocket per service opened from JavaScript (decision 0090). The protocol spoken over the stream is unchanged.
pub trait Connector: Send + Sync {
    fn open(&self, service: &str) -> Connecting;
}

/// How to reach the services, and whether to.
#[derive(Clone)]
pub(crate) struct Dialer {
    pub(crate) route: Route,
    pub(crate) net: Net,
}

// On wasm the native arms are compiled out, so their fields go unread there.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
#[derive(Clone)]
pub(crate) enum Route {
    /// The service's own TCP port, with the certificate name and trust for
    /// TLS, or `None` for a plaintext development server.
    Tcp { trust: Option<(String, ClientTls)> },
    /// `{base}/{service}` over WebSocket; `wss://` is checked under `tls`
    /// presenting the URL's host. The addresses the caller passes are
    /// ignored: the gateway dials the services.
    WebSocket { base: String, tls: ClientTls },
    /// Streams the caller opens; the addresses are ignored.
    Custom(Arc<dyn Connector>),
}

/// Take one client off the network with `close`, which ends its connection.
/// A request under way has [`PAUSE_GRACE`]; then every connection of the
/// client is cut, so that `close` need not wait for a server that is silent.
pub(crate) async fn leave(net: &Net, close: impl Future<Output = ()>) {
    net.send_replace(Online::Leaving);
    tokio::pin!(close);
    tokio::select! {
        () = &mut close => return,
        () = crate::sleep(PAUSE_GRACE) => {}
    }
    // Unless the client came back meanwhile.
    net.send_if_modified(|now| {
        let leaving = *now == Online::Leaving;
        if leaving {
            *now = Online::No;
        }
        leaving
    });
    close.await;
}

impl From<Route> for Dialer {
    fn from(route: Route) -> Dialer {
        Dialer {
            route,
            net: Arc::new(watch::channel(Online::Yes).0),
        }
    }
}

impl Dialer {
    pub(crate) fn tcp(trust: Option<(&str, &ClientTls)>) -> Dialer {
        Dialer::from(Route::Tcp {
            trust: trust.map(|(name, tls)| (name.to_owned(), tls.clone())),
        })
    }

    pub(crate) async fn accounts(&self, addr: SocketAddr) -> Result<AccountConnection> {
        self.reach(async { AccountConnection::establish(self.open("accounts", addr).await?).await })
            .await
    }

    pub(crate) async fn provisioning(&self, addr: SocketAddr) -> Result<ProvisionConnection> {
        self.reach(async {
            ProvisionConnection::establish(self.open("provisioning", addr).await?).await
        })
        .await
    }

    pub(crate) async fn directory(&self, addr: SocketAddr) -> Result<DirConnection> {
        self.reach(async { DirConnection::establish(self.open("directory", addr).await?).await })
            .await
    }

    pub(crate) async fn relay(
        &self,
        addr: SocketAddr,
        device: &tacenta_relay::DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
        signal: Arc<tokio::sync::Notify>,
    ) -> Result<Connection> {
        self.reach(async {
            let line = self.open("relay", addr).await?;
            Connection::establish_with_signal(line, device, sign, signal).await
        })
        .await
    }

    /// Wait `d`, or less if the client leaves the network meanwhile; whether
    /// it is still on it.
    pub(crate) async fn wait(&self, d: Duration) -> bool {
        tokio::select! {
            () = left(&self.net, Online::Leaving) => false,
            () = crate::sleep(d) => true,
        }
    }

    /// Make one connection, within [`CONNECT_LIMIT`] and while online.
    async fn reach<T>(&self, connect: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            biased;
            () = left(&self.net, Online::Leaving) => Err(offline()),
            made = connect => made,
            () = crate::sleep(CONNECT_LIMIT) => Err(Error::new(
                ErrorKind::TimedOut,
                "the server did not answer in time",
            )),
        }
    }

    /// On the heap: a TLS or WebSocket handshake is most of what a call to
    /// the SDK would otherwise carry on the stack, at every level above it.
    fn open<'a>(
        &'a self,
        service: &'a str,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<Line>> + Send + 'a>> {
        Box::pin(self.open_line(service, addr))
    }

    async fn open_line(&self, service: &str, addr: SocketAddr) -> Result<Line> {
        let stream: Box<dyn ByteStream> = match &self.route {
            Route::Custom(connector) => connector.open(service).await?,
            #[cfg(not(target_arch = "wasm32"))]
            Route::Tcp { trust } => {
                let tcp = tokio::net::TcpStream::connect(addr).await?;
                match trust {
                    Some((name, tls)) => Box::new(tls.wrap(name, tcp).await?),
                    None => Box::new(tcp),
                }
            }
            #[cfg(not(target_arch = "wasm32"))]
            Route::WebSocket { base, tls } => {
                let url = format!("{}/{service}", base.trim_end_matches('/'));
                Box::new(tacenta_transport::ws::connect(&url, tls).await?)
            }
            // TCP is a native affair; a browser build reaches the services
            // only through a `Connector`.
            #[cfg(target_arch = "wasm32")]
            Route::Tcp { .. } | Route::WebSocket { .. } => {
                let _ = addr;
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    "TCP is not available on this target; use a Connector",
                ));
            }
        };
        Ok(Line {
            stream: Some(stream),
            reading: Box::pin(cut(&self.net)),
            writing: Box::pin(cut(&self.net)),
        })
    }
}

fn offline() -> Error {
    Error::new(ErrorKind::NotConnected, "the client is paused")
}

/// Ends once the client is as far off the network as `far`.
fn left(net: &Net, far: Online) -> impl Future<Output = ()> + Send + Sync + use<> {
    let mut net = net.subscribe();
    async move {
        let gone = |now: &Online| *now == Online::No || *now == far;
        if net.wait_for(gone).await.is_err() {
            // The client is gone, and its connections with it.
            std::future::pending::<()>().await;
        }
    }
}

/// Ends once a connection may carry nothing more: the client is off the
/// network, or was leaving it when the connection was used, [`PAUSE_GRACE`]
/// ago. So a request made while paused, on a connection still open, does
/// not wait for ever either, even if the client comes back meanwhile.
fn cut(net: &Net) -> impl Future<Output = ()> + Send + Sync + use<> {
    let gone = left(net, Online::No);
    #[cfg(not(target_arch = "wasm32"))]
    let late = {
        let leaving = left(net, Online::Leaving);
        async move {
            leaving.await;
            crate::sleep(PAUSE_GRACE).await;
        }
    };
    // The timer there is not `Send`, and no client there is paused, only shut
    // down: nothing is asked of it after that, and `gone` ends what was.
    #[cfg(target_arch = "wasm32")]
    let late = std::future::pending::<()>();
    async move {
        tokio::select! {
            () = gone => {}
            () = late => {}
        }
    }
}

/// A connection's stream, dropped once the client is off the network
/// ([`cut`]): a request waiting on a dead network then fails, as it
/// does when the network says so itself.
struct Line {
    stream: Option<Box<dyn ByteStream>>,
    /// One for each half: they wait in different tasks.
    reading: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    writing: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
}

impl Line {
    fn stream(&mut self, cx: &mut Context<'_>, write: bool) -> Result<Pin<&mut dyn ByteStream>> {
        let gone = if write {
            &mut self.writing
        } else {
            &mut self.reading
        };
        if self.stream.is_some() && gone.as_mut().poll(cx).is_ready() {
            self.stream = None;
        }
        match &mut self.stream {
            Some(stream) => Ok(Pin::new(&mut **stream)),
            None => Err(offline()),
        }
    }
}

impl AsyncRead for Line {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        self.get_mut().stream(cx, false)?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Line {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        self.get_mut().stream(cx, true)?.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.get_mut().stream(cx, true)?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.get_mut().stream(cx, true)?.poll_shutdown(cx)
    }
}
