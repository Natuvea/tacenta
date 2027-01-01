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
use tokio::sync::{Notify, watch};

/// How long one connection may take to be made: a network that swallows
/// packets otherwise holds the client for minutes.
const CONNECT_LIMIT: Duration = Duration::from_secs(10);

/// How long a connection to the relay may carry nothing either way while an
/// answer is owed: then the network swallows packets, and it could be a
/// quarter of an hour until the system says so. TCP sends a lost packet
/// again after about 1, 3, 7 and 15 seconds, which a phone needs that
/// changes networks or loses its signal for a moment. The relay itself
/// answers as soon as its journal is written; it hashes no password.
const SILENCE_LIMIT: Duration = Duration::from_secs(20);

/// The slowest network a request is waited for on, in bytes a second (64
/// kbit/s). The system may take a whole request at once and send it bit by
/// bit, which cannot be seen here, so a long one has this much more time: a
/// message of the greatest size about two minutes, a text nothing. A network
/// slower than this is still waited for as long as the system takes more.
/// Once it holds the rest, a message above about 150 KB can be given up each
/// time and may not arrive.
const SLOWEST: usize = 8 * 1024;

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
        signal: Arc<Notify>,
    ) -> Result<Relay> {
        self.reach(async {
            let line = self.open("relay", addr).await?;
            let moved = line.moved.clone();
            let made = Connection::establish_with_signal(line, device, sign, signal);
            Ok(Relay {
                connection: Some(made.await?),
                moved,
                unanswered: 0,
            })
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
            () = crate::sleep(CONNECT_LIMIT) => Err(late()),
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
            moved: Arc::default(),
        })
    }
}

fn offline() -> Error {
    Error::new(ErrorKind::NotConnected, "the client is paused")
}

fn late() -> Error {
    Error::new(ErrorKind::TimedOut, "the server did not answer in time")
}

/// The connection to the relay. The client is held up while it waits for an
/// answer, so it does not wait on a network that has gone silent.
pub(crate) struct Relay {
    /// `None` once it was given up.
    connection: Option<Connection>,
    /// Pinged whenever bytes go in or out.
    moved: Arc<Notify>,
    /// The size of the requests whose answers have not come: this one, and
    /// those before it that their callers dropped.
    unanswered: usize,
}

impl Relay {
    /// [`Connection::request`], or [`ErrorKind::TimedOut`] once nothing has
    /// moved for [`SILENCE_LIMIT`]. The connection is then gone, as if the
    /// network had dropped it: the request may have arrived or not, and the
    /// next one fails until there is a new connection. While the system takes
    /// or gives bytes, however slowly, it goes on; with no request open
    /// nothing is timed.
    pub(crate) async fn request(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let Some(connection) = &mut self.connection else {
            return Err(ErrorKind::BrokenPipe.into());
        };
        self.unanswered += request.len();
        let limit = SILENCE_LIMIT + Duration::from_secs((self.unanswered / SLOWEST) as u64);
        let answer = {
            let mut asked = std::pin::pin!(connection.request(request));
            loop {
                tokio::select! {
                    biased;
                    answer = &mut asked => break answer,
                    () = self.moved.notified() => {}
                    () = crate::sleep(limit) => break Err(late()),
                }
            }
        };
        match &answer {
            Ok(_) => self.unanswered = 0,
            Err(e) if e.kind() == ErrorKind::TimedOut => self.connection = None,
            Err(_) => {}
        }
        answer
    }

    /// [`Connection::close`].
    pub(crate) async fn close(&mut self) {
        if let Some(connection) = &mut self.connection {
            connection.close().await;
        }
    }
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
    /// See [`Relay::moved`].
    moved: Arc<Notify>,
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
        let line = self.get_mut();
        let before = buf.filled().len();
        let read = line.stream(cx, false)?.poll_read(cx, buf);
        if buf.filled().len() > before {
            line.moved.notify_one();
        }
        read
    }
}

impl AsyncWrite for Line {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        let line = self.get_mut();
        let written = line.stream(cx, true)?.poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(1..))) {
            line.moved.notify_one();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.get_mut().stream(cx, true)?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.get_mut().stream(cx, true)?.poll_shutdown(cx)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{AccountConfig, DefaultClient, Error as ClientError};
    use std::sync::Mutex;
    use tacenta_accounts::{AccountResponse, encode_account_response};
    use tacenta_relay::DeviceAddr;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::time::{Instant, timeout};

    const HOUR: Duration = Duration::from_secs(3600);
    /// How the relay marks its frames: an answer, or "there is mail".
    const ANSWER: u8 = 0;
    const PUSH: u8 = 1;

    fn nowhere() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// Gives out one connection.
    struct Once(Mutex<Option<DuplexStream>>);

    impl Connector for Once {
        fn open(&self, _: &str) -> Connecting {
            let near = self.0.lock().unwrap().take().expect("connects once");
            Box::pin(async move { Ok(Box::new(near) as Box<dyn ByteStream>) })
        }
    }

    async fn give(to: &mut DuplexStream, bytes: &[u8]) {
        to.write_u32(bytes.len() as u32).await.unwrap();
        to.write_all(bytes).await.unwrap();
    }

    async fn take(from: &mut DuplexStream) -> Vec<u8> {
        let len = from.read_u32().await.unwrap();
        let mut bytes = vec![0; len as usize];
        from.read_exact(&mut bytes).await.unwrap();
        bytes
    }

    /// A connection to a relay, signed in, over a network that holds `room`
    /// bytes; the relay's end of it; and the signal that there is mail.
    async fn connected(room: usize) -> (Relay, DuplexStream, Arc<Notify>) {
        let (near, mut far) = tokio::io::duplex(room);
        let once = Once(Mutex::new(Some(near)));
        let dialer = Dialer::from(Route::Custom(Arc::new(once)));
        let (me, mail) = (DeviceAddr::new("acme/alice", 1), Arc::new(Notify::new()));
        let dialing = dialer.relay(nowhere(), &me, |_| vec![0; 64], mail.clone());
        let signs_in = async {
            give(&mut far, b"challenge").await;
            take(&mut far).await;
            give(&mut far, &[1]).await;
        };
        let (relay, ()) = tokio::join!(dialing, signs_in);
        (relay.unwrap(), far, mail)
    }

    /// The network swallows a request or its answer: the call ends, and the
    /// connection as if it had been dropped. Whoever waits for mail is told,
    /// the server sees the end, and the next request does not wait.
    #[tokio::test(start_paused = true)]
    async fn a_silent_network_ends_the_connection() {
        let (mut relay, mut far, mail) = connected(4096).await;
        let start = Instant::now();
        let asked = timeout(HOUR, relay.request(b"one")).await;
        // Not the end of a stream: that would say an older server.
        let late = asked.expect("it waits for ever").unwrap_err();
        assert_eq!(late.kind(), ErrorKind::TimedOut);
        assert_eq!(start.elapsed().as_secs(), SILENCE_LIMIT.as_secs());

        let told = timeout(Duration::from_secs(1), mail.notified()).await;
        told.expect("a wait for mail goes on");
        assert_eq!(take(&mut far).await, b"one");
        assert_eq!(far.read(&mut [0]).await.unwrap(), 0, "still open");
        let again = timeout(Duration::from_secs(1), relay.request(b"two")).await;
        let again = again.expect("at once").unwrap_err();
        assert_eq!(again.kind(), ErrorKind::BrokenPipe, "it never went out");
    }

    /// With no request open a connection may be silent for as long as there
    /// is no mail. A push still comes, and the next request is answered.
    #[tokio::test(start_paused = true)]
    async fn waiting_for_mail_is_not_silence() {
        let (mut relay, mut far, mail) = connected(4096).await;
        for _ in 0..2 {
            assert!(timeout(HOUR, mail.notified()).await.is_err(), "it ended");
            give(&mut far, &[PUSH]).await;
            let told = timeout(Duration::from_secs(1), mail.notified()).await;
            told.expect("told of the mail");
            let answers = async {
                assert_eq!(take(&mut far).await, b"poll");
                give(&mut far, &[ANSWER, 7]).await;
            };
            let (answer, ()) = tokio::join!(relay.request(b"poll"), answers);
            assert_eq!(answer.unwrap(), [7]);
        }
    }

    /// Bytes that still move, in either direction, are no silence, however
    /// long the whole takes.
    #[tokio::test(start_paused = true)]
    async fn a_slow_network_is_not_silence() {
        const PIECE: usize = 16;
        let (mut relay, mut far, _) = connected(PIECE).await;
        let start = Instant::now();
        let request = [5; 10 * PIECE];
        let slowly = async {
            let pause = || crate::sleep(SILENCE_LIMIT - Duration::from_secs(5));
            let mut left = 4 + request.len();
            while left > 0 {
                pause().await;
                let mut piece = [0; PIECE];
                let part = left.min(PIECE);
                far.read_exact(&mut piece[..part]).await.unwrap();
                left -= part;
            }
            // At once: that the last piece arrived is not seen at this end.
            let answer = [ANSWER; 10 * PIECE];
            far.write_u32(answer.len() as u32).await.unwrap();
            for piece in answer.chunks(PIECE) {
                pause().await;
                far.write_all(piece).await.unwrap();
            }
        };
        let (answer, ()) = tokio::join!(relay.request(&request), slowly);
        assert_eq!(answer.unwrap().len(), 10 * PIECE - 1);
        assert!(start.elapsed() > 10 * SILENCE_LIMIT);
    }

    /// The system takes a long message at once and may still be sending it
    /// for a minute or two, also for a caller that is gone: the next request
    /// goes behind it. It has the time for that, and not for ever.
    #[tokio::test(start_paused = true)]
    async fn a_long_message_has_the_time_a_slow_network_needs() {
        let long = vec![5; 1 << 20];
        let (mut relay, mut far, _) = connected(4 << 20).await;
        let gone = timeout(Duration::from_secs(1), relay.request(&long)).await;
        assert!(gone.is_err());
        let answers = async {
            take(&mut far).await;
            crate::sleep(Duration::from_secs(120)).await;
            give(&mut far, &[ANSWER, 1]).await;
            take(&mut far).await;
            give(&mut far, &[ANSWER, 2]).await;
        };
        let (answer, ()) = tokio::join!(relay.request(b"short"), answers);
        assert_eq!(answer.unwrap(), [2]);

        // All of that is answered, so a short one is not waited for so long.
        let (mut other, _far, _) = connected(4 << 20).await;
        for (relay, request, most) in [(&mut relay, &b"short"[..], 20), (&mut other, &long, 150)] {
            let start = Instant::now();
            let asked = timeout(HOUR, relay.request(request)).await;
            asked.expect("it waits for ever").unwrap_err();
            assert!(start.elapsed().as_secs() <= most);
        }
    }

    /// A server whose services take every request and answer none, but for
    /// the sign-in if `signs_in`.
    struct Mute {
        signs_in: bool,
    }

    impl Connector for Mute {
        fn open(&self, service: &str) -> Connecting {
            let (near, mut far) = tokio::io::duplex(1 << 16);
            let answers = self.signs_in && service == "accounts";
            let greets = service != "accounts";
            tokio::spawn(async move {
                if greets {
                    give(&mut far, b"challenge").await;
                }
                take(&mut far).await;
                if answers {
                    let signed_in = AccountResponse::SignedIn {
                        username: "alice".into(),
                        token: "token".into(),
                    };
                    give(&mut far, &encode_account_response(&signed_in)).await;
                }
                std::future::pending::<()>().await;
            });
            Box::pin(async move { Ok(Box::new(near) as Box<dyn ByteStream>) })
        }
    }

    /// An app that was suspended after it asked finds the answer there and
    /// the time over, both at once: the answer counts.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_is_there_is_taken() {
        for _ in 0..50 {
            let answer = async {
                crate::sleep(Duration::from_secs(15)).await;
                Ok(())
            };
            let taken = crate::password::within_limit(answer).await;
            taken.expect("the answer was thrown away");
        }
    }

    /// Signing up, in and in again waits no longer than anything else: a
    /// client that must sign in again does so while it holds up every call.
    #[tokio::test(start_paused = true)]
    async fn signing_in_ends_on_a_silent_network() {
        let config = AccountConfig {
            directory: nowhere(),
            relay: nowhere(),
            accounts: nowhere(),
            provisioning: nowhere(),
            api_key: "key".into(),
            identifier: "alice".into(),
            password: "password".into(),
            device: 1,
        };
        for step in ["up", "change", "in", "provision"] {
            let mute = Mute {
                signs_in: step == "provision",
            };
            let dialer = Dialer::from(Route::Custom(Arc::new(mute)));
            let (at, key) = (nowhere(), "key");
            let asked = async {
                match step {
                    "up" => DefaultClient::sign_up_trusting(at, &dialer, key, "alice", "pw").await,
                    "change" => {
                        let (old, new) = ("pw", "new");
                        DefaultClient::change_password_trusting(at, &dialer, key, "alice", old, new)
                            .await
                    }
                    _ => DefaultClient::sign_in_trusting(&config, &dialer)
                        .await
                        .map(|_| ()),
                }
            };
            let ended = timeout(Duration::from_secs(16), asked).await;
            let ended = ended.unwrap_or_else(|_| panic!("{step} waits for ever"));
            let late = matches!(&ended, Err(ClientError::Io(e)) if e.kind() == ErrorKind::TimedOut);
            assert!(late, "{step}: {ended:?}");
        }
    }
}
