//! The one way a client asks the directory anything.

use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::time::Duration;

use tacenta_directory::DirResponse;
use tacenta_relay::DeviceAddr;
use tacenta_transport::DirConnection;

use crate::contact_rules::seconds_now;
use crate::dial::Dialer;

/// How long one question may take, with making the connection: a directory
/// that says nothing must not hold up a client for good. The largest
/// request, a batch of one-time keys, needs this much on a slow phone line.
pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// How long a connection is kept with nothing asked on it, in seconds. The
/// server ends one after five minutes, and a network may forget it sooner
/// and say nothing: the next question, "remove my computer" perhaps, would
/// fail though the server is there. Longer than the minute between the
/// questions an open app asks by itself: with less, each of them makes a new
/// connection, and a gateway allows only so many an hour for one address.
const KEPT_IDLE_SECS: u64 = 90;
const _: () = assert!(KEPT_IDLE_SECS >= crate::LISTED_CHECK_MINUTES * 60 + 30);

/// The directory, as this client reaches it. A connection is made when a
/// question needs one, and kept only while every question on it was answered:
/// answers do not say which question they are for, so one that comes late
/// would be taken for the next one's.
pub(crate) struct Directory {
    dialer: Dialer,
    addr: SocketAddr,
    line: Option<DirConnection>,
    /// When `line` last gave an answer, by the device's own clock: the other
    /// kind, that only counts up, stands still while the device sleeps.
    answered: u64,
}

/// Signs the connection's challenge.
type Signature = Vec<u8>;

impl Directory {
    pub(crate) fn new(dialer: &Dialer, addr: SocketAddr) -> Directory {
        Directory {
            dialer: dialer.clone(),
            addr,
            line: None,
            answered: 0,
        }
    }

    /// Ask the next question over a new connection.
    pub(crate) fn hang_up(&mut self) {
        self.line = None;
    }

    /// Make the connection now, before any question. For a first sign-in,
    /// which goes on when its one-time keys are refused: with no directory
    /// at all it must fail and be tried again, since a new device offers
    /// those keys only then.
    pub(crate) async fn open(&mut self) -> Result<()> {
        self.line = Some(within(ANSWER_LIMIT, self.dial()).await?);
        self.answered = seconds_now();
        Ok(())
    }

    /// Every question goes through here. The connection is taken out, and
    /// put back only with its answer: a call that fails, runs out of time or
    /// is dropped by its caller leaves none, and the next one makes its own.
    async fn ask(
        &mut self,
        question: impl AsyncFnOnce(&mut DirConnection) -> Result<DirResponse>,
    ) -> Result<DirResponse> {
        // A clock that was set back says nothing: a new connection too.
        let idle = seconds_now().abs_diff(self.answered);
        let kept = self.line.take().filter(|_| idle <= KEPT_IDLE_SECS);
        let answered = async {
            let mut line = match kept {
                Some(line) => line,
                None => self.dial().await?,
            };
            let answer = question(&mut line).await?;
            Ok((line, answer))
        };
        let (line, answer) = within(ANSWER_LIMIT, answered).await?;
        self.line = Some(line);
        self.answered = seconds_now();
        Ok(answer)
    }

    async fn dial(&self) -> Result<DirConnection> {
        let made = self.dialer.directory(self.addr).await;
        // An end of stream says that the directory does not know a question.
        // One before any question does not.
        made.map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => Error::new(ErrorKind::ConnectionAborted, e),
            _ => e,
        })
    }

    pub(crate) async fn register(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.register(device, identity, bundle, sign).await)
            .await
    }

    pub(crate) async fn deposit_prekeys(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundles: Vec<Vec<u8>>,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.deposit_prekeys(device, identity, bundles, sign).await)
            .await
    }

    pub(crate) async fn witness_record(
        &mut self,
        device: &DeviceAddr,
        generation: u64,
        record: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.witness_record(device, generation, record, sign).await)
            .await
    }

    pub(crate) async fn publish_list(
        &mut self,
        device: &DeviceAddr,
        publish: Vec<u8>,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.publish_list(device, publish, sign).await)
            .await
    }

    pub(crate) async fn fetch_list(
        &mut self,
        user: &str,
        account: &[u8],
        caller: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.fetch_list(user, account, caller, sign).await)
            .await
    }

    pub(crate) async fn fetch_devices(
        &mut self,
        user: &str,
        account: &[u8],
        caller: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.fetch_devices(user, account, caller, sign).await)
            .await
    }

    pub(crate) async fn lookup(&mut self, device: &DeviceAddr) -> Result<DirResponse> {
        self.ask(async |d| d.lookup(device).await).await
    }

    pub(crate) async fn lookup_as(
        &mut self,
        device: &DeviceAddr,
        caller: &DeviceAddr,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| d.lookup_as(device, caller, sign).await)
            .await
    }

    pub(crate) async fn rotate(
        &mut self,
        device: &DeviceAddr,
        identity: Vec<u8>,
        bundle: Vec<u8>,
        sign_possession: impl FnOnce(&[u8]) -> Signature,
        sign_rotation: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<DirResponse> {
        self.ask(async |d| {
            d.rotate(device, identity, bundle, sign_possession, sign_rotation)
                .await
        })
        .await
    }
}

/// `work`, or [`ErrorKind::TimedOut`] once `limit` is over.
async fn within<T>(limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::select! {
        biased;
        done = work => done,
        () = crate::sleep(limit) => Err(ErrorKind::TimedOut.into()),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::dial::{ByteStream, Connecting, Connector, Route};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

    /// Keeps the server's end of every connection made.
    #[derive(Default)]
    struct Ends(Arc<Mutex<Vec<DuplexStream>>>);

    impl Connector for Ends {
        fn open(&self, _: &str) -> Connecting {
            let ends = self.0.clone();
            Box::pin(async move {
                let (client, mut server) = tokio::io::duplex(4096);
                frame(&mut server, b"challenge").await;
                ends.lock().unwrap().push(server);
                Ok(Box::new(client) as Box<dyn ByteStream>)
            })
        }
    }

    async fn frame(to: &mut DuplexStream, bytes: &[u8]) {
        // Nobody is there any more if the client hung up.
        let _ = to.write_u32(bytes.len() as u32).await;
        let _ = to.write_all(bytes).await;
    }

    /// Read one question and give it `answer`.
    async fn give(to: &mut DuplexStream, answer: DirResponse) {
        let len = to.read_u32().await.unwrap();
        to.read_exact(&mut vec![0; len as usize]).await.unwrap();
        frame(to, &tacenta_directory::encode_dir_response(&answer)).await;
    }

    /// A server that takes the question and says nothing: the call ends all
    /// the same, and so does one to a server that is not even heard from.
    #[tokio::test(start_paused = true)]
    async fn a_question_has_a_time_limit() {
        let bob = DeviceAddr::new("acme/bob", 1);
        let ends = Ends::default();
        let never: Route = Route::Custom(Arc::new(Never));
        for route in [Route::Custom(Arc::new(ends)), never] {
            let mut directory =
                Directory::new(&Dialer::from(route), "127.0.0.1:1".parse().unwrap());
            let hour = Duration::from_secs(3600);
            let asked = tokio::time::timeout(hour, directory.lookup(&bob)).await;
            let late = asked.expect("it ends").unwrap_err();
            assert_eq!(late.kind(), ErrorKind::TimedOut);
        }
    }

    /// Never connects.
    struct Never;

    impl Connector for Never {
        fn open(&self, _: &str) -> Connecting {
            Box::pin(std::future::pending())
        }
    }

    /// A connection that ends before any question is a network failure. It
    /// must not read as "this directory does not know the question".
    #[tokio::test]
    async fn an_end_before_any_question_is_no_answer_to_one() {
        struct Gone;
        impl Connector for Gone {
            fn open(&self, _: &str) -> Connecting {
                let (client, _) = tokio::io::duplex(1);
                Box::pin(async move { Ok(Box::new(client) as Box<dyn ByteStream>) })
            }
        }
        let dialer = Dialer::from(Route::Custom(Arc::new(Gone)));
        let mut directory = Directory::new(&dialer, "127.0.0.1:1".parse().unwrap());
        let asked = directory.lookup(&DeviceAddr::new("acme/bob", 1)).await;
        assert_eq!(asked.unwrap_err().kind(), ErrorKind::ConnectionAborted);
    }

    /// A question is dropped before its answer comes. The next is asked over
    /// a new connection, and is not given the late answer to the first.
    #[tokio::test]
    async fn a_late_answer_is_not_taken_for_the_next_one() {
        let ends = Arc::new(Mutex::new(Vec::new()));
        let dialer = Dialer::from(Route::Custom(Arc::new(Ends(ends.clone()))));
        let mut directory = Directory::new(&dialer, "127.0.0.1:1".parse().unwrap());
        let bob = DeviceAddr::new("acme/bob", 1);
        {
            let mut asked = std::pin::pin!(directory.lookup(&bob));
            tokio::select! {
                biased;
                _ = asked.as_mut() => panic!("nobody answered"),
                () = tokio::task::yield_now() => {}
            }
        }
        let mut first = ends.lock().unwrap().pop().unwrap();
        give(&mut first, DirResponse::NotFound).await;
        ends.lock().unwrap().push(first);

        for answer in [DirResponse::RateLimited, DirResponse::Unauthorized] {
            let answered = async {
                let mut end = loop {
                    // The newest one, once it is there.
                    if ends.lock().unwrap().len() == 2 {
                        break ends.lock().unwrap().pop().unwrap();
                    }
                    tokio::task::yield_now().await;
                };
                give(&mut end, answer.clone()).await;
                ends.lock().unwrap().push(end);
            };
            let both = async { tokio::join!(directory.lookup(&bob), answered) };
            let both = tokio::time::timeout(Duration::from_secs(2), both).await;
            let (got, ()) = both.expect("asked over a connection of its own");
            assert_eq!(got.unwrap(), answer);
        }
        assert_eq!(ends.lock().unwrap().len(), 2, "kept while it answers");
    }

    /// A connection nothing was asked on for a while may be gone at the
    /// server's end: the next question goes over a new one.
    #[tokio::test]
    async fn an_idle_connection_is_not_used_again() {
        for (idle, connections) in [(0, 1), (KEPT_IDLE_SECS + 5, 2)] {
            let ends = Arc::new(Mutex::new(Vec::new()));
            let dialer = Dialer::from(Route::Custom(Arc::new(Ends(ends.clone()))));
            let mut directory = Directory::new(&dialer, "127.0.0.1:1".parse().unwrap());
            let bob = DeviceAddr::new("acme/bob", 1);
            for asked in 1..=2 {
                let expected = if asked == 1 { 1 } else { connections };
                let answered = async {
                    while ends.lock().unwrap().len() < expected {
                        tokio::task::yield_now().await;
                    }
                    let mut end = ends.lock().unwrap().pop().unwrap();
                    give(&mut end, DirResponse::NotFound).await;
                    ends.lock().unwrap().push(end);
                };
                let both = async { tokio::join!(directory.lookup(&bob), answered) };
                let both = tokio::time::timeout(Duration::from_secs(2), both).await;
                let (got, ()) = both.expect("asked where the answer comes");
                assert_eq!(got.unwrap(), DirResponse::NotFound);
                directory.answered -= idle;
            }
            assert_eq!(ends.lock().unwrap().len(), connections, "idle {idle}");
        }
    }
}
