//! The HTTP control-plane gateway.
//!
//! A small JSON API in front of the account store so a browser can create a
//! tenant and receive an API key. The account service speaks a TCP framed
//! binary protocol a browser cannot; this bridges to it by reusing
//! [`AccountStore`] directly (decision record 0046).
//!
//! v1 exposes tenant signup plus API-key management (decision record 0048). Key
//! management re-authenticates the tenant with its email/username + password on
//! every call, since there is no tenant session yet:
//!
//! - `POST /v1/tenants` — body `{ "username", "email", "password" }`; on success
//!   `201 { "tenant_id", "api_key" }`. The API key is returned **once** — the
//!   store keeps only its hash — so the caller must save it.
//! - `POST /v1/tenants/keys/create` — `{ "email", "password", "label"? }`;
//!   `201 { "api_key", "key_prefix" }`. Mints an additional key (rotation).
//! - `POST /v1/tenants/keys/list` — `{ "email", "password" }`;
//!   `200 { "keys": [ { "prefix", "label", "created_at" } ] }`. Never the secret.
//! - `POST /v1/tenants/keys/revoke` — `{ "email", "password", "prefix" }`;
//!   `200 { "revoked": bool }`. The revoked key stops resolving at once.
//!
//! Bad credentials return `401 { "error": "invalid_credentials" }`.
//!
//! For a person whose phone is gone (decision 0177), only on a gateway that is
//! told to ([`GatewayState::with_account_deletion`]), and otherwise `404`:
//!
//! - `POST /v1/account/delete` — `{ "organisation", "username", "password" }`;
//!   `200 { "due": "YYYY-MM-DD", "was_stopped": bool }`. It deletes nothing by
//!   itself: the account goes on the day `due`, unless its person opens the app
//!   before. Whatever is wrong, the answer is the one `401`; `429` after too
//!   many tries from one address or at one name. It logs nothing.
//!
//! A gateway whose account store is not the server's answers all five with
//! `503 { "error": "no_shared_accounts" }`
//! ([`GatewayState::without_accounts`]): a key it made would be one the server
//! has never heard of.
//!
//! Outside `v1`, and unauthenticated: `GET /.well-known/tacenta` is the
//! service document (decision 0090), saying where this deployment's
//! four services are and how to trust them. See [`ServiceDocument`].
//!
//! `GET /v1/ws/{directory|relay|accounts|provisioning}` upgrades to a
//! WebSocket carrying that service's framing as binary messages: the gateway
//! dials the service's TCP port (over the trust the document names) and
//! pipes bytes both ways, so a browser, which cannot open a TCP socket,
//! speaks the unchanged protocol (decision 0090). Authentication is the
//! service's own, inside the bytes; the gateway adds none and reads none.
//! The dial happens before the upgrade, so a service that is down answers
//! `502` rather than a socket that closes at once, and the paths answer
//! `404` when the document offers no carriage. One residual: the services
//! see every carried connection as coming from the gateway, so the
//! directory's per-source registration throttle (decision 0079) would pool
//! all carriage clients into one bucket; the gateway therefore throttles
//! directory upgrades per client IP itself, with a ceiling loose enough for
//! reconnects and tight enough to bound a single abuser. A connection over
//! the ceiling is accepted and closed at once with code 4429, which every
//! head reports as `rateLimited`: a JavaScript WebSocket cannot read the
//! status of a refused upgrade, so an HTTP 429 reached TypeScript as an
//! unexplained close.
//!
//! Signup is throttled **per client IP** (the source address the account TCP
//! service never sees), which is the natural home for the signup-throttling the
//! threat model records as a gap. The gateway trusts the left-most
//! `X-Forwarded-For` entry set by a front proxy, falling back to a single shared
//! bucket; deploy it behind a TLS-terminating proxy that sets that header.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Json, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tacenta_accounts::{AccountStore, AuthError, SignupError, StoreError, TenantId};
pub use tacenta_discovery::{ServiceDocument, Tls};
use tacenta_transport::ClientTls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

mod ratelimit;
use ratelimit::IpRateLimiter;

/// Shared gateway state: the account store, the per-IP signup throttle, and
/// the service document this deployment publishes.
#[derive(Clone)]
pub struct GatewayState {
    store: Arc<AccountStore>,
    limiter: Arc<Mutex<IpRateLimiter>>,
    /// Directory upgrades per client IP; see the module documentation.
    directory_limiter: Arc<Mutex<IpRateLimiter>>,
    service: Arc<ServiceDocument>,
    upstream: Arc<Upstream>,
    /// Whether `store` is the one the server uses; see
    /// [`without_accounts`](GatewayState::without_accounts).
    shares_accounts: bool,
    /// Whether a person may ask here for their account to be deleted.
    deletes_accounts: bool,
    /// How long a carriage client may take nothing of what is sent to it.
    stall: Duration,
}

/// A carriage client that takes nothing for this long is let go, as the
/// services do with a client of their own (`ServeLimits::idle`).
const CLIENT_STALL: Duration = Duration::from_secs(300);

/// Directory upgrades allowed per client IP per hour over the carriage: a
/// client opens one per sign-in and one per reconnect, so this bounds an
/// abuser well above what a flapping network costs a real user.
const DIRECTORY_UPGRADES_PER_HOUR: usize = 120;

/// The close code for a rate-limited carriage connection; the transport's,
/// which every head maps to `rateLimited`.
const CLOSE_RATE_LIMITED: u16 = tacenta_transport::CLOSE_RATE_LIMITED;

/// The directory-upgrade ceiling: `GATEWAY_DIRECTORY_UPGRADES_PER_HOUR` if
/// set to a positive number, else [`DIRECTORY_UPGRADES_PER_HOUR`]. Raise it
/// where many clients share one address (carrier-grade NAT, an office).
fn directory_upgrades_per_hour() -> usize {
    std::env::var("GATEWAY_DIRECTORY_UPGRADES_PER_HOUR")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DIRECTORY_UPGRADES_PER_HOUR)
}

/// Where the gateway itself dials the four services for the WebSocket
/// carriage, and how it trusts them: the document's addresses and trust,
/// with the host optionally replaced by an internal name (`server`, in
/// compose) that the document's public name resolves to from outside.
pub struct Upstream {
    directory: String,
    relay: String,
    accounts: String,
    provisioning: String,
    trust: Option<(String, ClientTls)>,
}

impl Upstream {
    /// The upstream a document implies, dialling `host` instead of the
    /// document's hosts when given.
    pub fn from_document(doc: &ServiceDocument, host: Option<&str>) -> Result<Upstream, String> {
        let at = |entry: &str| match host {
            Some(h) => {
                let port = entry.rsplit(':').next().unwrap_or("");
                let h = if h.contains(':') {
                    format!("[{h}]")
                } else {
                    h.to_owned()
                };
                format!("{h}:{port}")
            }
            None => entry.to_owned(),
        };
        let trust = tacenta_transport::trust_for(&doc.tls, &doc.server_name)
            .map_err(|e| format!("the document's private trust anchors: {e}"))?;
        Ok(Upstream {
            directory: at(&doc.directory),
            relay: at(&doc.relay),
            accounts: at(&doc.accounts),
            provisioning: at(&doc.provisioning),
            trust,
        })
    }

    fn address(&self, service: &str) -> Option<&str> {
        Some(match service {
            "directory" => &self.directory,
            "relay" => &self.relay,
            "accounts" => &self.accounts,
            "provisioning" => &self.provisioning,
            _ => return None,
        })
    }
}

impl GatewayState {
    /// Build state over an account store, with the default signup throttle and
    /// a service document pointing at the four services on loopback without
    /// TLS: the shape of a development server run with `cargo run -p
    /// tacenta-server`. A deployment uses [`with_service`](Self::with_service).
    pub fn new(store: Arc<AccountStore>) -> GatewayState {
        GatewayState::with_service(store, ServiceDocument::local("127.0.0.1"))
            .expect("the loopback document carries no trust anchors to fail on")
    }

    /// Build state over an account store, publishing `service` as this
    /// deployment's service document and dialling the services at the
    /// addresses it names. Fails only when the document's private trust
    /// anchors do not parse.
    pub fn with_service(
        store: Arc<AccountStore>,
        service: ServiceDocument,
    ) -> Result<GatewayState, String> {
        GatewayState::with_upstream(store, service, None)
    }

    /// [`with_service`](Self::with_service), dialling the services at
    /// `upstream_host` (an internal name) rather than the document's hosts.
    pub fn with_upstream(
        store: Arc<AccountStore>,
        service: ServiceDocument,
        upstream_host: Option<&str>,
    ) -> Result<GatewayState, String> {
        let upstream = Upstream::from_document(&service, upstream_host)?;
        Ok(GatewayState {
            store,
            limiter: Arc::new(Mutex::new(IpRateLimiter::default())),
            directory_limiter: Arc::new(Mutex::new(IpRateLimiter::with_limit(
                directory_upgrades_per_hour(),
            ))),
            service: Arc::new(service),
            upstream: Arc::new(upstream),
            shares_accounts: true,
            deletes_accounts: false,
            stall: CLIENT_STALL,
        })
    }

    /// Refuse to create tenants and to manage their keys: for a gateway whose
    /// store the server does not share, where a tenant would exist only here.
    pub fn without_accounts(mut self) -> GatewayState {
        self.shares_accounts = false;
        self
    }

    /// Take requests to delete an account (`POST /v1/account/delete`,
    /// decision 0177). Off by default, and then the path is not there: it
    /// waits for an app that warns its person of such a request.
    pub fn with_account_deletion(mut self) -> GatewayState {
        self.deletes_accounts = true;
        self
    }
}

// The service document itself is `tacenta_discovery::ServiceDocument`, the
// one definition the client reads too; this crate only serves it. Which
// document a deployment publishes is the binary's decision (`main.rs`), from
// the same `SITE_DOMAIN` the rest of the stack is configured with.

/// `GET /v1/ws/{service}`: dial the service, then upgrade and pipe bytes.
async fn ws_service(
    State(state): State<GatewayState>,
    Path(service): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(addr) = state.upstream.address(&service).map(str::to_owned) else {
        return error(StatusCode::NOT_FOUND, "unknown_service");
    };
    if state.service.ws.is_none() {
        // Not offered: an operator who withholds the carriage from the
        // document has closed it, not merely hidden it.
        return error(StatusCode::NOT_FOUND, "no_websocket_carriage");
    }
    if service == "directory" {
        let ip = client_ip(&headers);
        let over = state
            .directory_limiter
            .lock()
            .expect("gateway directory limiter poisoned")
            .check_and_record(&ip);
        if over {
            // Refused with a close code, not an HTTP 429: a JavaScript
            // WebSocket cannot read a refused upgrade's status, and every
            // head reads a close code, so each reports `rateLimited`.
            return ws.on_upgrade(|mut socket| async move {
                let _ = socket
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: CLOSE_RATE_LIMITED,
                        reason: "rate_limited".into(),
                    })))
                    .await;
            });
        }
    }
    // Dial first: a service that is down is a 502 the client and the
    // access log can both read, not a socket that opens and closes.
    let upstream = match dial(&addr, state.upstream.trust.as_ref()).await {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("tacenta-gateway: websocket carriage: cannot reach {service} at {addr}: {e}");
            return error(StatusCode::BAD_GATEWAY, "service_unreachable");
        }
    };
    ws.on_upgrade(move |socket| async move {
        // A dropped peer ends the socket; there is no one to report to but
        // the client, who sees the close.
        let _ = relay_bytes(socket, upstream, state.stall).await;
    })
}

/// A dialled service, plain or under TLS.
enum Dialled {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Dialled {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Dialled::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Dialled::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Dialled {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Dialled::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Dialled::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Dialled::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Dialled::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Dialled::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Dialled::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Dial `addr` under `trust`.
async fn dial(addr: &str, trust: Option<&(String, ClientTls)>) -> std::io::Result<Dialled> {
    let tcp = TcpStream::connect(addr).await?;
    Ok(match trust {
        Some((name, tls)) => Dialled::Tls(Box::new(tls.wrap_tcp(name, tcp).await?)),
        None => Dialled::Plain(tcp),
    })
}

/// Binary messages become bytes on the upstream; upstream bytes become
/// binary messages. When the client closes, the upstream's write side is
/// shut so the service sees end of stream and answers what it still has;
/// the socket closes when the upstream ends. When the upstream ends first,
/// the socket is closed with a close frame the client can read. A client that
/// takes nothing for `stall` is let go, so it cannot hold the connection.
async fn relay_bytes<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: WebSocket,
    upstream: S,
    stall: Duration,
) -> std::io::Result<()> {
    let (mut up_read, mut up_write) = tokio::io::split(upstream);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let to_upstream = tokio::spawn(async move {
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Binary(b)) => {
                    if up_write.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = up_write.shutdown().await;
    });
    let mut buf = bytes::BytesMut::with_capacity(16 * 1024);
    let outcome = loop {
        buf.reserve(16 * 1024);
        match up_read.read_buf(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(_) => {
                let chunk = buf.split().freeze();
                match tokio::time::timeout(stall, ws_tx.send(Message::Binary(chunk))).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => break Err(std::io::Error::other(e)),
                    // It would not take a close frame either: no second wait.
                    Err(late) => {
                        to_upstream.abort();
                        return Err(late.into());
                    }
                }
            }
            Err(e) => break Err(e),
        }
    };
    to_upstream.abort();
    // The upstream has ended or is being left: nothing more is read from it
    // while the client is told.
    drop(up_read);
    let _ = tokio::time::timeout(stall, ws_tx.close()).await;
    outcome
}

/// `GET /.well-known/tacenta`: the service document. Public and cacheable; it
/// carries nothing a client could not learn by connecting.
async fn service(State(state): State<GatewayState>) -> Response {
    (
        [(axum::http::header::CACHE_CONTROL, "public, max-age=300")],
        Json((*state.service).clone()),
    )
        .into_response()
}

/// The `POST /v1/tenants` request body.
#[derive(Debug, Deserialize)]
pub struct CreateTenant {
    pub username: String,
    pub email: String,
    pub password: String,
}

/// The success body: the tenant's id and its one-time API key.
#[derive(Debug, Serialize)]
pub struct TenantCreated {
    pub tenant_id: String,
    pub api_key: String,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    /// A coarse, machine-readable reason. Mirrors the account protocol's
    /// `SignupReason`; never distinguishes more than the store admits.
    error: &'static str,
}

fn error(status: StatusCode, reason: &'static str) -> Response {
    (status, Json(ErrorBody { error: reason })).into_response()
}

/// Build the gateway router over `state`, allowing CORS from `origins` (exact
/// origins, never a wildcard — the browser sends credentials-free JSON but the
/// origin allow-list keeps the API off arbitrary pages).
pub fn app(state: GatewayState, origins: &[String]) -> Router {
    use axum::http::{HeaderValue, Method};
    use tower_http::cors::CorsLayer;

    let allowed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| o.parse::<HeaderValue>().ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(allowed)
        // GET for the service document, which a browser-side client will read.
        .allow_methods([Method::POST, Method::GET])
        .allow_headers([axum::http::header::CONTENT_TYPE]);

    Router::new()
        .route(tacenta_discovery::WELL_KNOWN_PATH, get(service))
        .route("/v1/ws/{service}", get(ws_service))
        .route("/v1/tenants", post(create_tenant))
        .route("/v1/tenants/keys/create", post(create_key))
        .route("/v1/tenants/keys/list", post(list_keys))
        .route("/v1/tenants/keys/revoke", post(revoke_key))
        .route("/v1/account/delete", post(delete_account))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            accounts_are_shared_and_deletion_is_on,
        ))
        .layer(cors)
        .with_state(state)
}

/// Every request about tenants or accounts is refused by a gateway whose
/// accounts the server does not share ([`GatewayState::without_accounts`]).
/// Where accounts are not deleted, the path for it is as any other that is not
/// there.
async fn accounts_are_shared_and_deletion_is_on(
    State(state): State<GatewayState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = request.uri().path();
    let deletion = path.starts_with("/v1/account/");
    if deletion && !state.deletes_accounts {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.shares_accounts && (deletion || path.starts_with("/v1/tenants")) {
        return error(StatusCode::SERVICE_UNAVAILABLE, "no_shared_accounts");
    }
    next.run(request).await
}

/// Record a request against the per-IP throttle; `true` means over the ceiling
/// and the caller should return `429`. Shared by signup and key management —
/// both are sensitive control-plane operations from an IP.
fn throttled(state: &GatewayState, headers: &HeaderMap) -> bool {
    let ip = client_ip(headers);
    let mut limiter = state.limiter.lock().expect("gateway limiter poisoned");
    limiter.check_and_record(&ip)
}

/// The client IP for rate-limiting: the rightmost `X-Forwarded-For` entry,
/// the one the trusted front proxy added, or a single shared bucket if the
/// header is absent (no proxy in front; blunt, and the safe default).
///
/// **`x-forwarded-for` is written by the client, and this used to trust the
/// first element of it.** Caddy *appends* the peer it saw rather than replacing
/// the header, so a request arriving with `x-forwarded-for: 10.0.0.1` reaches
/// the gateway as `10.0.0.1, <real client>` and the first element is whatever
/// the attacker chose. Two consequences, both reachable without
/// authenticating on a public endpoint: the throttle could be bypassed
/// entirely by varying the header per request, and every distinct value added a
/// permanent entry to the limiter's map. Internal audit, 2026-08-06.
///
/// **The rightmost element is the trustworthy one**, because it is the one the
/// nearest proxy added; everything to its left is hearsay from further out.
/// Taking the last entry means an attacker can only prepend, which changes
/// nothing.
///
/// A caller that cannot supply the header at all still gets throttled together
/// under `shared`, which is the conservative direction: it over-groups rather
/// than under-groups.
fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "shared".to_owned())
}

/// Emit one funnel event to stderr (captured durably by journald under
/// systemd). **Aggregate signal only** — never an email, IP, username, key, or
/// any other field from the request. The whole line is `event` + `outcome`, so
/// counting conversions and drop-offs is a `journalctl | grep 'funnel '` away
/// without the instrumentation ever touching a user's data. This is the
/// first-party, no-third-party, no-cookie funnel visibility the site's privacy
/// posture requires (the browser sends nothing to anyone; the server counts its
/// own outcomes). Counts are the process's stderr history, not a persisted
/// metric — restart-durable only via the log, which is the honest first cut.
fn funnel(event: &str, outcome: &str) {
    eprintln!("funnel event={event} outcome={outcome}");
}

/// The coarse outcome label for a signup result — the single source of truth for
/// both the client-facing reason and the funnel event, so the two cannot drift.
fn signup_outcome(e: &SignupError) -> &'static str {
    match e {
        SignupError::UsernameTaken => "username_taken",
        SignupError::EmailTaken => "email_taken",
        SignupError::InvalidUsername => "invalid_username",
        SignupError::InvalidEmail => "invalid_email",
        SignupError::WeakPassword => "weak_password",
        SignupError::UnknownTenant => "server_error",
        SignupError::RateLimited => "rate_limited",
    }
}

async fn create_tenant(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(body): Json<CreateTenant>,
) -> Response {
    if throttled(&state, &headers) {
        funnel("signup", "rate_limited");
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }

    match state
        .store
        .sign_up_tenant(&body.username, &body.email, &body.password)
        .await
    {
        Ok((tenant, api_key)) => {
            funnel("signup", "created");
            (
                StatusCode::CREATED,
                Json(TenantCreated {
                    tenant_id: tenant.id.as_str().to_owned(),
                    api_key: api_key.as_str().to_owned(),
                }),
            )
                .into_response()
        }
        Err(StoreError::Signup(e)) => {
            funnel("signup", signup_outcome(&e));
            signup_error(e)
        }
        Err(_) => {
            funnel("signup", "server_error");
            error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

/// Map a signup failure to an HTTP status + coarse reason. `409` for a taken
/// identifier, `422` for invalid input; `UnknownTenant` cannot occur here
/// (tenant signup has no parent tenant). The reason string is `signup_outcome`,
/// shared with the funnel event.
fn signup_error(e: SignupError) -> Response {
    let status = match e {
        SignupError::UsernameTaken | SignupError::EmailTaken => StatusCode::CONFLICT,
        SignupError::InvalidUsername | SignupError::InvalidEmail | SignupError::WeakPassword => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        SignupError::UnknownTenant => StatusCode::INTERNAL_SERVER_ERROR,
        SignupError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
    };
    error(status, signup_outcome(&e))
}

// --- API-key management ------------------------------------------------------

/// Credentials shared by every key-management request (there is no tenant
/// session yet, so each call re-authenticates).
#[derive(Debug, Deserialize)]
struct KeyAuth {
    email: String,
    password: String,
}

/// `POST /v1/tenants/keys/create` body.
#[derive(Debug, Deserialize)]
struct CreateKey {
    email: String,
    password: String,
    #[serde(default)]
    label: Option<String>,
}

/// `POST /v1/tenants/keys/revoke` body.
#[derive(Debug, Deserialize)]
struct RevokeKey {
    email: String,
    password: String,
    prefix: String,
}

#[derive(Debug, Serialize)]
struct KeyCreated {
    api_key: String,
    key_prefix: String,
}

#[derive(Debug, Serialize)]
struct KeyList {
    keys: Vec<KeyEntry>,
}

#[derive(Debug, Serialize)]
struct KeyEntry {
    prefix: String,
    label: Option<String>,
    created_at: u64,
}

#[derive(Debug, Serialize)]
struct KeyRevoked {
    revoked: bool,
}

/// Resolve the tenant from email/username + password, or return the error
/// response to send: `401` for bad credentials (coarse — never distinguishes no
/// such tenant from wrong password), `500` for a backend failure.
async fn authenticate(
    state: &GatewayState,
    email: &str,
    password: &str,
) -> Result<TenantId, Box<Response>> {
    match state.store.authenticate_tenant(email, password).await {
        Ok(tenant) => Ok(tenant),
        Err(StoreError::Auth(_)) => Err(Box::new(error(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
        ))),
        Err(_) => Err(Box::new(error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
        ))),
    }
}

async fn create_key(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(body): Json<CreateKey>,
) -> Response {
    if throttled(&state, &headers) {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let tenant = match authenticate(&state, &body.email, &body.password).await {
        Ok(tenant) => tenant,
        Err(resp) => return *resp,
    };
    let label = body.label.filter(|l| !l.trim().is_empty());
    match state.store.create_api_key(&tenant, label).await {
        Ok(key) => {
            // Activation: a signed-up tenant is now minting a key to use, the
            // funnel step past signup that matters most.
            funnel("activation", "key_created");
            (
                StatusCode::CREATED,
                Json(KeyCreated {
                    key_prefix: key.prefix(),
                    api_key: key.as_str().to_owned(),
                }),
            )
                .into_response()
        }
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

async fn list_keys(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(body): Json<KeyAuth>,
) -> Response {
    if throttled(&state, &headers) {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let tenant = match authenticate(&state, &body.email, &body.password).await {
        Ok(tenant) => tenant,
        Err(resp) => return *resp,
    };
    match state.store.list_api_keys(&tenant).await {
        Ok(keys) => (
            StatusCode::OK,
            Json(KeyList {
                keys: keys
                    .into_iter()
                    .map(|k| KeyEntry {
                        prefix: k.prefix,
                        label: k.label,
                        created_at: k.created_at,
                    })
                    .collect(),
            }),
        )
            .into_response(),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

async fn revoke_key(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(body): Json<RevokeKey>,
) -> Response {
    if throttled(&state, &headers) {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let tenant = match authenticate(&state, &body.email, &body.password).await {
        Ok(tenant) => tenant,
        Err(resp) => return *resp,
    };
    match state.store.revoke_api_key(&tenant, &body.prefix).await {
        Ok(revoked) => (StatusCode::OK, Json(KeyRevoked { revoked })).into_response(),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

// --- Deleting an account -----------------------------------------------------

/// `POST /v1/account/delete` body. No `Debug`: it holds a password.
#[derive(Deserialize)]
struct DeleteAccount {
    organisation: String,
    username: String,
    password: String,
}

#[derive(Serialize)]
struct DeletionDue {
    /// The day the account is deleted, unless its person opens the app
    /// before.
    due: String,
    /// Whether an earlier request had been stopped.
    was_stopped: bool,
}

/// The longest names and password that are looked at: far past any that can
/// exist (32 characters, and 1024 bytes).
const MAX_NAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Ask for an account to be deleted (decision 0177), for a person whose phone
/// is gone. One answer for whatever is wrong, and nothing is logged: that
/// someone asked says something about them.
async fn delete_account(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(body): Json<DeleteAccount>,
) -> Response {
    if throttled(&state, &headers) {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let refused = || error(StatusCode::UNAUTHORIZED, "invalid_credentials");
    if body.organisation.len() > MAX_NAME_BYTES
        || body.username.len() > MAX_NAME_BYTES
        || body.password.len() > MAX_PASSWORD_BYTES
    {
        return refused();
    }
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / (24 * 60 * 60));
    match state
        .store
        .request_deletion(&body.organisation, &body.username, &body.password, today)
        .await
    {
        Ok(asked) => Json(DeletionDue {
            due: date(asked.due),
            was_stopped: asked.was_stopped,
        })
        .into_response(),
        Err(StoreError::Auth(AuthError::RateLimited)) => {
            error(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
        }
        Err(StoreError::Auth(_)) => refused(),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

/// `YYYY-MM-DD` for a count of days since 1970-01-01, as the client writes
/// one (the civil-from-days calculation, valid for every date here).
fn date(days: u64) -> String {
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _; // oneshot

    fn state() -> GatewayState {
        GatewayState::new(Arc::new(AccountStore::memory(
            tacenta_accounts::Accounts::new(),
        )))
    }

    async fn post_json(
        app: Router,
        path: &str,
        xff: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", xff)
                    .body(Body::from(body.to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    async fn post_tenants(app: Router, xff: &str, body: &str) -> (StatusCode, serde_json::Value) {
        post_json(app, "/v1/tenants", xff, body).await
    }

    #[tokio::test]
    async fn the_service_document_is_served_at_the_well_known_path() {
        let st = GatewayState::with_service(
            Arc::new(AccountStore::memory(tacenta_accounts::Accounts::new())),
            ServiceDocument::hosted("tacenta.example"),
        )
        .unwrap();
        let res = app(st.clone(), &[])
            .oneshot(
                Request::builder()
                    .uri("/.well-known/tacenta")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["cache-control"], "public, max-age=300");
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let doc: ServiceDocument = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc, ServiceDocument::hosted("tacenta.example"));
        assert_eq!(doc.accounts, "tacenta.example:4722");
        assert_eq!(doc.tls, Tls::WebPki);

        // No alias: the well-known path is the one the decision names.
        let res = app(st, &[])
            .oneshot(
                Request::builder()
                    .uri("/v1/service")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn the_upstream_follows_the_document_with_an_internal_host() {
        let doc = ServiceDocument::hosted("tacenta.example");
        let up = Upstream::from_document(&doc, Some("server")).unwrap();
        assert_eq!(up.address("relay"), Some("server:4721"));
        assert_eq!(up.address("provisioning"), Some("server:4723"));
        assert_eq!(up.address("mailbox"), None);
        assert_eq!(up.directory, "server:4720");
        assert_eq!(
            up.trust.as_ref().map(|(n, _)| n.as_str()),
            Some("tacenta.example")
        );
        let up = Upstream::from_document(&ServiceDocument::local("127.0.0.1"), None).unwrap();
        assert_eq!(up.address("accounts"), Some("127.0.0.1:4722"));
        assert!(up.trust.is_none());
        let up = Upstream::from_document(&doc, Some("::1")).unwrap();
        assert_eq!(up.address("directory"), Some("[::1]:4720"));
    }

    /// A service that answers without end; resolves once its connection ends.
    async fn endless_service() -> (u16, tokio::task::JoinHandle<()>) {
        let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let released = tokio::spawn(async move {
            let (mut stream, _) = service.accept().await.unwrap();
            while stream.write_all(&[7; 16 * 1024]).await.is_ok() {}
        });
        (port, released)
    }

    /// Serve `app`, and upgrade at `path` as a client that then reads nothing.
    /// Its receive buffer has a fixed size: one the system lets grow would go
    /// on taking a little.
    async fn deaf_client(app: Router, path: &str) -> TcpStream {
        let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gateway.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(gateway, app).await });
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 * 1024).unwrap();
        let mut deaf = socket.connect(addr).await.unwrap();
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        deaf.write_all(request.as_bytes()).await.unwrap();
        let mut status = [0; 12];
        deaf.read_exact(&mut status).await.unwrap();
        assert_eq!(&status, b"HTTP/1.1 101");
        deaf
    }

    /// A client that upgrades and then reads nothing is let go, so the
    /// service behind the carriage gets its connection back.
    #[tokio::test]
    async fn a_carriage_client_that_reads_nothing_is_let_go() {
        let (port, released) = endless_service().await;
        let doc = ServiceDocument::on("127.0.0.1", "127.0.0.1", [port; 4], Tls::None)
            .with_ws("ws://127.0.0.1/v1/ws");
        let store = AccountStore::memory(tacenta_accounts::Accounts::new());
        let mut st = GatewayState::with_service(Arc::new(store), doc).unwrap();
        st.stall = Duration::from_millis(500);
        let _deaf = deaf_client(app(st, &[]), "/v1/ws/accounts").await;
        tokio::time::timeout(Duration::from_secs(30), released)
            .await
            .expect("the gateway kept the service's connection for a client that reads nothing")
            .unwrap();
    }

    /// Its own connection goes at the same time: no second wait, for a close
    /// frame it would not take either.
    #[tokio::test]
    async fn a_client_that_reads_nothing_is_not_waited_for_twice() {
        let stall = Duration::from_secs(4);
        let (port, released) = endless_service().await;
        let (done, over) = tokio::sync::oneshot::channel();
        let done = Arc::new(Mutex::new(Some(done)));
        let carriage = get(move |ws: WebSocketUpgrade| async move {
            let upstream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            ws.on_upgrade(move |socket| async move {
                let outcome = relay_bytes(socket, upstream, stall).await;
                let done = done.lock().unwrap().take().unwrap();
                done.send(outcome).unwrap();
            })
        });
        let _deaf = deaf_client(Router::new().route("/ws", carriage), "/ws").await;
        released.await.unwrap();
        // Both end together. A second wait shows as a second or more: the
        // system may take the close frame before the whole bound is over.
        let outcome = tokio::time::timeout(Duration::from_millis(500), over)
            .await
            .expect("the gateway waited again for a client that reads nothing")
            .unwrap();
        assert_eq!(
            outcome.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut,
            "the client was let go for another reason"
        );
    }

    /// A service whose connection timed out, as when its host is gone.
    struct TimedOutService;
    impl AsyncRead for TimedOutService {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
        }
    }
    impl AsyncWrite for TimedOutService {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// The service's timeout is not the client's: a client that reads is still
    /// told, with a close frame.
    #[tokio::test]
    async fn a_client_is_told_when_the_service_times_out() {
        let carriage = get(|ws: WebSocketUpgrade| async {
            ws.on_upgrade(|socket| async {
                let _ = relay_bytes(socket, TimedOutService, Duration::from_secs(4)).await;
            })
        });
        let mut client = deaf_client(Router::new().route("/ws", carriage), "/ws").await;
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut byte = [0; 1];
            // The answer's headers, then the first byte of a frame.
            while !rest.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).await.unwrap();
                rest.push(byte[0]);
            }
            client
                .read_exact(&mut byte)
                .await
                .expect("the connection ended with no close frame");
            assert_eq!(byte[0], 0x88, "not a close frame");
        })
        .await
        .unwrap();
    }

    #[test]
    fn the_default_state_publishes_a_plaintext_loopback_server() {
        let st = state();
        assert_eq!(*st.service, ServiceDocument::local("127.0.0.1"));
        assert_eq!(st.service.tls, Tls::None);
        assert_eq!(st.service.directory, "127.0.0.1:4720");
    }

    #[tokio::test]
    async fn creating_a_tenant_returns_an_id_and_key() {
        let app = app(state(), &["http://localhost:4321".to_string()]);
        let (status, json) = post_tenants(
            app,
            "1.2.3.4",
            r#"{"username":"acme","email":"admin@acme.example","password":"correct horse"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(json["tenant_id"].as_str().unwrap().starts_with("ten_"));
        assert!(json["api_key"].as_str().unwrap().starts_with("tct_"));
    }

    #[tokio::test]
    async fn a_taken_username_is_a_conflict() {
        let st = state();
        let app1 = app(st.clone(), &[]);
        let _ = post_tenants(
            app1,
            "1.2.3.4",
            r#"{"username":"acme","email":"a@acme.example","password":"correct horse"}"#,
        )
        .await;
        // Same username, different IP so the rate limit does not mask it.
        let app2 = app(st, &[]);
        let (status, json) = post_tenants(
            app2,
            "5.6.7.8",
            r#"{"username":"acme","email":"other@acme.example","password":"correct horse"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json["error"], "username_taken");
    }

    #[tokio::test]
    async fn invalid_input_is_unprocessable() {
        let app = app(state(), &[]);
        let (status, json) = post_tenants(
            app,
            "1.2.3.4",
            r#"{"username":"acme","email":"not-an-email","password":"correct horse"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["error"], "invalid_email");
    }

    #[tokio::test]
    async fn one_ip_is_throttled_after_the_ceiling() {
        let st = state();
        // The default ceiling is small; exhaust it from one IP with invalid
        // bodies (cheap — they never reach argon2) and confirm the next is 429.
        let ip = "9.9.9.9";
        let mut last = StatusCode::OK;
        for _ in 0..10 {
            let app = app(st.clone(), &[]);
            let (status, _) = post_tenants(
                app,
                ip,
                r#"{"username":"ab","email":"x","password":"short"}"#,
            )
            .await;
            last = status;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        // A different IP is unaffected.
        let app = app(st, &[]);
        let (status, _) = post_tenants(
            app,
            "8.8.8.8",
            r#"{"username":"ab","email":"x","password":"short"}"#,
        )
        .await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    /// A gateway that takes deletions, over a store with `acme/alice`.
    async fn deleting() -> GatewayState {
        let st = state().with_account_deletion();
        let (acme, _) = st
            .store
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap();
        for user in ["alice", "bob"] {
            st.store
                .sign_up_user(&acme.id, user, "correct horse")
                .await
                .unwrap();
        }
        st
    }

    async fn ask_deletion(
        st: &GatewayState,
        ip: &str,
        who: [&str; 3],
    ) -> (StatusCode, serde_json::Value) {
        let [organisation, username, password] = who;
        let body = serde_json::json!({
            "organisation": organisation,
            "username": username,
            "password": password,
        });
        let app = app(st.clone(), &[]);
        post_json(app, "/v1/account/delete", ip, &body.to_string()).await
    }

    #[tokio::test]
    async fn a_request_to_delete_says_the_day_and_whether_one_was_stopped() {
        let st = deleting().await;
        let right = ["acme", "alice", "correct horse"];
        let today = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / (24 * 60 * 60);
        let (status, json) = ask_deletion(&st, "1.1.1.1", right).await;
        assert_eq!(status, StatusCode::OK);
        // The test may run across midnight.
        let due = json["due"].as_str().unwrap().to_owned();
        assert!([date(today + 31), date(today + 32)].contains(&due), "{due}");
        assert_eq!(json["was_stopped"], false);
        assert_eq!(json.as_object().unwrap().len(), 2, "{json}");

        let acme = st.store.tenant_by_username("acme").await.unwrap().unwrap();
        assert!(st.store.opened(&acme, "alice").await.unwrap());
        let (status, json) = ask_deletion(&st, "1.1.1.2", right).await;
        assert_eq!(
            (status, &json["was_stopped"]),
            (StatusCode::OK, &true.into())
        );
        st.store
            .sign_in(&acme, "alice", "correct horse")
            .await
            .unwrap();
    }

    /// One answer, whatever is wrong; then the store's own throttle, whatever
    /// address the tries come from.
    #[tokio::test]
    async fn a_wrong_request_to_delete_says_nothing_more() {
        let st = deleting().await;
        let long = "a".repeat(1025);
        for (n, who) in [
            ["acme", "alice", "wrong horse"],
            ["acme", "nobody", "correct horse"],
            ["nowhere", "alice", "correct horse"],
            ["", "", ""],
            ["acme", "alice\0", "correct horse"],
            [&long, "alice", "correct horse"],
            ["acme", &long, "correct horse"],
            ["acme", "alice", &long],
        ]
        .into_iter()
        .enumerate()
        {
            let answer = ask_deletion(&st, &format!("2.2.2.{n}"), who).await;
            let refused = serde_json::json!({ "error": "invalid_credentials" });
            assert_eq!(answer, (StatusCode::UNAUTHORIZED, refused), "case {n}");
        }
        // A password too long to be one was not tried, so four are left.
        for n in 0..4 {
            let who = ["acme", "alice", "wrong horse"];
            let (status, _) = ask_deletion(&st, &format!("3.3.3.{n}"), who).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let right = ["acme", "alice", "correct horse"];
        let limited = serde_json::json!({ "error": "rate_limited" });
        let answer = ask_deletion(&st, "4.4.4.4", right).await;
        assert_eq!(answer, (StatusCode::TOO_MANY_REQUESTS, limited.clone()));
        assert!(st.store.pending_deletions().await.unwrap().is_empty());

        // One address, however many names it tries.
        for n in 0..5 {
            let who = ["acme", &format!("user{n}"), "wrong horse"];
            let (status, _) = ask_deletion(&st, "5.5.5.5", who).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let bob = ["acme", "bob", "correct horse"];
        let answer = ask_deletion(&st, "5.5.5.5", bob).await;
        assert_eq!(answer, (StatusCode::TOO_MANY_REQUESTS, limited));
        assert_eq!(ask_deletion(&st, "5.5.5.6", bob).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn no_request_to_delete_is_taken_unless_it_is_on_and_shared() {
        let right = ["acme", "alice", "correct horse"];
        let mut st = deleting().await;
        st.deletes_accounts = false;
        assert_eq!(
            ask_deletion(&st, "1.1.1.1", right).await,
            (StatusCode::NOT_FOUND, serde_json::Value::Null)
        );
        // As a path that is not there.
        let nowhere = post_json(app(st.clone(), &[]), "/v1/nowhere", "1.1.1.1", "{}").await;
        assert_eq!(nowhere, (StatusCode::NOT_FOUND, serde_json::Value::Null));
        let unshared = st.clone().without_accounts();
        let (status, _) = ask_deletion(&unshared, "1.1.1.1", right).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "off comes first");

        let unshared = unshared.with_account_deletion();
        let (status, json) = ask_deletion(&unshared, "1.1.1.1", right).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["error"], "no_shared_accounts");
        assert!(st.store.pending_deletions().await.unwrap().is_empty());
    }

    /// A page of an allowed origin may ask, as for the other paths.
    #[tokio::test]
    async fn a_deletion_is_open_to_the_allowed_origins_only() {
        let st = deleting().await;
        for (origin, allowed) in [
            ("https://tacenta.com", true),
            ("https://evil.example", false),
        ] {
            let res = app(st.clone(), &["https://tacenta.com".to_owned()])
                .oneshot(
                    Request::builder()
                        .method("OPTIONS")
                        .uri("/v1/account/delete")
                        .header("origin", origin)
                        .header("access-control-request-method", "POST")
                        .header("access-control-request-headers", "content-type")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let header = res.headers().get("access-control-allow-origin");
            assert_eq!(header.is_some(), allowed, "{origin}");
        }
    }

    #[test]
    fn a_day_is_written_as_a_date() {
        for (days, text) in [
            (0, "1970-01-01"),
            (59, "1970-03-01"),
            (11_016, "2000-02-29"),
            (20_437, "2025-12-15"),
            (20_818, "2026-12-31"),
            (20_819, "2027-01-01"),
        ] {
            assert_eq!(date(days), text);
        }
    }

    // Each request uses a distinct IP so the shared per-IP throttle never masks
    // an assertion. Credentials are the tenant's email + password.
    #[tokio::test]
    async fn a_tenant_creates_lists_and_revokes_keys() {
        let st = state();
        let creds = r#""email":"admin@acme.example","password":"correct horse""#;
        let (s, _) = post_tenants(
            app(st.clone(), &[]),
            "10.0.0.1",
            r#"{"username":"acme","email":"admin@acme.example","password":"correct horse"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);

        // Mint a second key.
        let (s, created) = post_json(
            app(st.clone(), &[]),
            "/v1/tenants/keys/create",
            "10.0.0.2",
            &format!("{{{creds},\"label\":\"ci\"}}"),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let key = created["api_key"].as_str().unwrap();
        let prefix = created["key_prefix"].as_str().unwrap();
        assert!(key.starts_with("tct_"));
        assert!(key.starts_with(prefix), "the key carries its prefix");
        let prefix = prefix.to_owned();

        // Both keys are listed (signup key + the new one), never the secret.
        let (s, listed) = post_json(
            app(st.clone(), &[]),
            "/v1/tenants/keys/list",
            "10.0.0.3",
            &format!("{{{creds}}}"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(listed["keys"].as_array().unwrap().len(), 2);
        assert!(listed.to_string().contains(&prefix));
        assert!(
            !listed.to_string().contains(key),
            "list never carries the secret"
        );

        // Revoke the new key by prefix.
        let (s, revoked) = post_json(
            app(st.clone(), &[]),
            "/v1/tenants/keys/revoke",
            "10.0.0.4",
            &format!("{{{creds},\"prefix\":\"{prefix}\"}}"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(revoked["revoked"], true);

        // One key remains.
        let (s, listed) = post_json(
            app(st, &[]),
            "/v1/tenants/keys/list",
            "10.0.0.5",
            &format!("{{{creds}}}"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(listed["keys"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn key_management_rejects_a_wrong_password() {
        let st = state();
        let _ = post_tenants(
            app(st.clone(), &[]),
            "10.1.0.1",
            r#"{"username":"acme","email":"admin@acme.example","password":"correct horse"}"#,
        )
        .await;
        let (s, json) = post_json(
            app(st, &[]),
            "/v1/tenants/keys/list",
            "10.1.0.2",
            r#"{"email":"admin@acme.example","password":"wrong"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(json["error"], "invalid_credentials");
    }
}

/// No tenant route sets a user's password (decision 0162, increment 15): a
/// user's password is set only by the user, through the account service
/// (the current one) or the phone (its keys). Axum cannot list a router's
/// routes, so this is a tripwire on the source, not a proof: it fails when
/// a route is added or changed, so the new route is read against that rule
/// before this list is updated. It does not see a route added by other
/// means than `.route(` in `router`.
#[cfg(test)]
mod route_tests {
    #[test]
    fn the_routes_are_the_seven_reviewed_ones() {
        let source = include_str!("lib.rs");
        let start = source.find("    Router::new()\n").expect("the router");
        let end = start + source[start..].find(".with_state(state)").expect("its end");
        let routes: Vec<&str> = source[start..end]
            .lines()
            .filter_map(|l| l.trim().strip_prefix(".route("))
            .map(|l| l.split(',').next().unwrap_or_default())
            .collect();
        assert_eq!(
            routes,
            [
                "tacenta_discovery::WELL_KNOWN_PATH",
                "\"/v1/ws/{service}\"",
                "\"/v1/tenants\"",
                "\"/v1/tenants/keys/create\"",
                "\"/v1/tenants/keys/list\"",
                "\"/v1/tenants/keys/revoke\"",
                "\"/v1/account/delete\"",
            ],
            "a route changed: check it lets no tenant set a user's password"
        );
    }
}

#[cfg(test)]
mod client_ip_tests {
    use super::*;

    fn headers(xff: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", xff.parse().unwrap());
        h
    }

    /// **The bypass, as it worked until 2026-08-06.** Caddy appends the peer it
    /// saw, so a client that sends its own `x-forwarded-for` puts a value of its
    /// choosing to the *left* of the real one. Reading the first element let a
    /// caller pick a fresh throttle bucket per request.
    #[test]
    fn a_client_supplied_prefix_cannot_choose_the_bucket() {
        let spoofed = client_ip(&headers("1.2.3.4, 203.0.113.7"));
        let also_spoofed = client_ip(&headers("9.9.9.9, 203.0.113.7"));
        assert_eq!(
            spoofed, also_spoofed,
            "varying the prepended value must not change the bucket"
        );
        assert_eq!(
            spoofed, "203.0.113.7",
            "the proxy-appended value is the one"
        );
    }

    #[test]
    fn a_single_element_is_used_as_is() {
        assert_eq!(client_ip(&headers("203.0.113.7")), "203.0.113.7");
    }

    /// No header at all groups callers together rather than giving each its own
    /// bucket: over-grouping is the conservative direction for a throttle.
    #[test]
    fn a_missing_header_falls_back_to_a_shared_bucket() {
        assert_eq!(client_ip(&HeaderMap::new()), "shared");
    }
}
