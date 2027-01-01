//! The push sinks over HTTP/2 against a local stand-in for Apple's and
//! Google's services (decision 0162, increment 16): the request each sends
//! is the one `push::apns_request` / `push::fcm_request` build, under a JWT
//! whose signature verifies with the key's public half; and the answers
//! that mean the token is gone are read as gone, and nothing else is; and a
//! service that takes no wakes is told of, with no secret in it.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    RSA_PKCS1_2048_8192_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use std::sync::{Arc, Mutex};
use tacenta_server::push::{APNS_BODY, PushSink, Sent, apns_request, fcm_request};
use tacenta_server::push_http::{Apns, Fcm};

#[derive(Clone, Default)]
struct Seen {
    /// Each request: its path, headers and body.
    requests: Arc<Mutex<Vec<(String, HeaderMap, Bytes)>>>,
}

/// Check `jwt`'s signature with `verify`; its header and claims as text.
fn check_jwt(jwt: &str, verify: impl FnOnce(&[u8], &[u8]) -> bool) -> (String, String) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let signed = format!("{}.{}", parts[0], parts[1]);
    let sig = B64URL.decode(parts[2]).unwrap();
    assert!(
        verify(signed.as_bytes(), &sig),
        "the JWT's signature verifies"
    );
    let text = |p: &str| String::from_utf8(B64URL.decode(p).unwrap()).unwrap();
    (text(parts[0]), text(parts[1]))
}

/// Serve `app` over HTTP/2 with no TLS on a local port; its address.
async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// A service that gives `answers` in turn, whatever it is asked.
async fn answering(answers: &[(u16, &str)]) -> String {
    let answers: Vec<_> = answers
        .iter()
        .map(|(status, body)| (StatusCode::from_u16(*status).unwrap(), body.to_string()))
        .collect();
    let answers = Arc::new(Mutex::new(answers.into_iter()));
    serve(Router::new().fallback(move || {
        let next = answers.lock().unwrap().next();
        async move { next.expect("asked once too often") }
    }))
    .await
}

/// An address where nothing listens.
async fn nowhere() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

type Lines = Arc<Mutex<Vec<String>>>;

/// A log that adds each line to `lines`.
fn log_to(lines: &Lines) -> Arc<dyn Fn(&str) + Send + Sync> {
    let lines = lines.clone();
    Arc::new(move |line| lines.lock().unwrap().push(line.to_owned()))
}

/// Answer by how the token starts: gone, bad, busy, a wrong topic (two
/// ways), else taken.
async fn apns(
    State(seen): State<Seen>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, &'static str) {
    seen.requests
        .lock()
        .unwrap()
        .push((format!("/3/device/{token}"), headers, body));
    match &token[..4] {
        "0000" => (StatusCode::GONE, r#"{"reason":"Unregistered"}"#),
        "baad" => (StatusCode::BAD_REQUEST, r#"{"reason":"BadDeviceToken"}"#),
        "1111" => (
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"reason":"TooManyRequests"}"#,
        ),
        "2222" => (StatusCode::BAD_REQUEST, r#"{"reason":"BadTopic"}"#),
        "3333" => (
            StatusCode::BAD_REQUEST,
            r#"{"reason":"DeviceTokenNotForTopic"}"#,
        ),
        _ => (StatusCode::OK, ""),
    }
}

/// A new signing key as Apple's `.p8` file has it, and its public half.
fn p8_key() -> (String, Vec<u8>) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let public = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let p8 = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
    );
    (p8, public)
}

#[tokio::test]
async fn apple_gets_the_built_request_under_a_signed_token() {
    let (p8, public) = p8_key();
    let seen = Seen::default();
    let base = serve(
        Router::new()
            .route("/3/device/{token}", post(apns))
            .with_state(seen.clone()),
    )
    .await;
    let sink = Apns::new(&base, "com.example.chat", "KEY123", "TEAM45", &p8).unwrap();

    let ok = "ab".repeat(32);
    assert_eq!(sink.send(&ok).await, Sent::Delivered);
    assert_eq!(sink.send(&ok).await, Sent::Delivered);
    assert_eq!(sink.send(&"00".repeat(32)).await, Sent::Gone);
    assert_eq!(
        sink.send(&format!("baad{}", "0".repeat(60))).await,
        Sent::Gone
    );
    assert_eq!(sink.send(&"11".repeat(32)).await, Sent::Failed);
    assert_eq!(sink.send(&"22".repeat(32)).await, Sent::Failed);
    assert_eq!(
        sink.send(&"33".repeat(32)).await,
        Sent::Failed,
        "a wrong topic must not drop everyone's tokens"
    );

    let requests = seen.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 7);
    let (path, headers, body) = &requests[0];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let want = apns_request(&base, "com.example.chat", &ok, now);
    assert_eq!(format!("{base}{path}"), want.url);
    // What Apple gets, written out: a background push, low priority, one
    // collapse id, kept a day.
    let fixed: Vec<(&str, String)> = want.headers.iter().map(|(n, v)| (*n, v.clone())).collect();
    assert_eq!(
        fixed[..4],
        [
            ("apns-push-type", "background".to_owned()),
            ("apns-priority", "5".to_owned()),
            ("apns-collapse-id", "tacenta".to_owned()),
            ("apns-topic", "com.example.chat".to_owned()),
        ]
    );
    assert_eq!(fixed[4], ("apns-expiration", (now + 86_400).to_string()));
    assert_eq!(fixed.len(), 5);
    assert_eq!(body.as_ref(), APNS_BODY);
    for (name, value) in &want.headers {
        let got = headers.get(*name).unwrap().to_str().unwrap();
        if *name == "apns-expiration" {
            let got: u64 = got.parse().unwrap();
            let want: u64 = value.parse().unwrap();
            assert!(got.abs_diff(want) <= 5);
        } else {
            assert_eq!(got, value, "{name}");
        }
    }
    let bearer = |h: &HeaderMap| {
        h.get("authorization")
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("bearer ")
            .unwrap()
            .to_owned()
    };
    let jwt = bearer(headers);
    let (header, claims) = check_jwt(&jwt, |m, s| {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public)
            .verify(m, s)
            .is_ok()
    });
    assert_eq!(header, r#"{"alg":"ES256","kid":"KEY123"}"#);
    assert!(claims.starts_with(r#"{"iss":"TEAM45","iat":"#));
    // One provider token for every request within the hour.
    assert!(requests.iter().all(|(_, h, _)| bearer(h) == jwt));
}

#[derive(Clone)]
struct Google {
    seen: Seen,
    public: Arc<Vec<u8>>,
    tokens_issued: Arc<Mutex<usize>>,
}

async fn oauth(State(g): State<Google>, body: String) -> (StatusCode, String) {
    let assertion = body
        .split('&')
        .find_map(|kv| kv.strip_prefix("assertion="))
        .unwrap();
    assert!(body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
    let (header, claims) = check_jwt(assertion, |m, s| {
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, g.public.as_slice())
            .verify(m, s)
            .is_ok()
    });
    assert_eq!(header, r#"{"alg":"RS256","typ":"JWT"}"#);
    assert!(claims.contains(r#""iss":"push@example.iam.gserviceaccount.com""#));
    assert!(claims.contains(r#""scope":"https://www.googleapis.com/auth/firebase.messaging""#));
    *g.tokens_issued.lock().unwrap() += 1;
    (
        StatusCode::OK,
        r#"{"access_token":"ya29.local","expires_in":3599,"token_type":"Bearer"}"#.into(),
    )
}

async fn fcm(
    State(g): State<Google>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, &'static str) {
    assert_eq!(
        headers.get("authorization").unwrap(),
        "Bearer ya29.local",
        "the access token from the exchange, after the word as Google reads it: with a small b it is no sign-in"
    );
    let text = String::from_utf8(body.to_vec()).unwrap();
    g.seen.requests.lock().unwrap().push((
        "/v1/projects/example-project/messages:send".into(),
        headers,
        body,
    ));
    if text.contains(r#""token":"gone"#) {
        (
            StatusCode::NOT_FOUND,
            r#"{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#,
        )
    } else if text.contains(r#""token":"nowhere"#) {
        // The project or the address is wrong, not the phone's token.
        (StatusCode::NOT_FOUND, r#"{"error":{"status":"NOT_FOUND"}}"#)
    } else if text.contains(r#""token":"bad-field"#) {
        (
            StatusCode::BAD_REQUEST,
            r#"{"error":{"status":"INVALID_ARGUMENT","details":[{"errorCode":"INVALID_ARGUMENT"},{"fieldViolations":[{"field":"message.token","description":"Invalid"}]}]}}"#,
        )
    } else if text.contains(r#""token":"bad-words"#) {
        // As Google's page of errors has it.
        (
            StatusCode::BAD_REQUEST,
            r#"{"error":{"code":400,"message":"The registration token is not a valid FCM registration token","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"INVALID_ARGUMENT"}]}}"#,
        )
    } else if text.contains(r#""token":"other-field"#) {
        (
            StatusCode::BAD_REQUEST,
            r#"{"error":{"code":400,"message":"Invalid value at 'message.data[0].value' (TYPE_STRING), 12","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"message.data[0].value","description":"Invalid value at 'message.data[0].value' (TYPE_STRING), 12"}]}]}}"#,
        )
    } else if text.contains(r#""token":"busy"#) {
        (StatusCode::SERVICE_UNAVAILABLE, "")
    } else {
        (
            StatusCode::OK,
            r#"{"name":"projects/example-project/messages/1"}"#,
        )
    }
}

/// A 2048-bit RSA key in PKCS#8 PEM, made now by `openssl` (ring makes no
/// RSA keys), so no key is kept in the tree.
fn rsa_pkcs8_pem() -> String {
    let out = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl makes the test's RSA key");
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

/// A service account's key file, with its key exchange at `base`.
fn account(base: &str, pem: &str) -> String {
    serde_json::json!({
        "type": "service_account",
        "project_id": "example-project",
        "client_email": "push@example.iam.gserviceaccount.com",
        "private_key": pem,
        "token_uri": format!("{base}/token"),
    })
    .to_string()
}

#[tokio::test]
async fn google_gets_the_built_request_under_an_exchanged_token() {
    let pem = rsa_pkcs8_pem();
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            pem.lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
    let public = RsaKeyPair::from_pkcs8(&der)
        .unwrap()
        .public()
        .as_ref()
        .to_vec();
    let g = Google {
        seen: Seen::default(),
        public: Arc::new(public),
        tokens_issued: Arc::default(),
    };
    let base = serve(
        Router::new()
            .route("/token", post(oauth))
            .route("/v1/projects/example-project/messages:send", post(fcm))
            .with_state(g.clone()),
    )
    .await;
    let sink = Fcm::new(&base, &account(&base, &pem)).unwrap();

    assert_eq!(sink.send("fcm-token:1").await, Sent::Delivered);
    assert_eq!(sink.send("fcm-token:2").await, Sent::Delivered);
    assert_eq!(sink.send("gone").await, Sent::Gone);
    assert_eq!(sink.send("bad-field").await, Sent::Gone);
    assert_eq!(sink.send("bad-words").await, Sent::Gone);
    assert_eq!(
        sink.send("other-field").await,
        Sent::Failed,
        "a wrong message must not drop everyone's tokens"
    );
    assert_eq!(sink.send("busy").await, Sent::Failed);
    assert_eq!(
        sink.send("nowhere").await,
        Sent::Failed,
        "a wrong project must not drop everyone's tokens"
    );
    assert_eq!(*g.tokens_issued.lock().unwrap(), 1, "one exchange per hour");

    let requests = g.seen.requests.lock().unwrap().clone();
    let (_, _, body) = &requests[0];
    let want = fcm_request(&base, "example-project", "fcm-token:1");
    assert_eq!(body.as_ref(), want.body.as_slice());
    assert_eq!(
        String::from_utf8(want.body).unwrap(),
        r#"{"message":{"token":"fcm-token:1","data":{"w":"1"},"android":{"priority":"HIGH","ttl":"86400s","collapse_key":"tacenta"}}}"#
    );
}

/// Whatever is wrong is said as it first comes, whether or not a wake went
/// between, and the same line not again within the hour. The lines are
/// compared whole: no token, key or account is in them, not even one that the
/// service repeats as its reason.
#[tokio::test]
async fn a_service_that_takes_no_wakes_is_told_of() {
    let token = "ab".repeat(32);
    let repeats = format!(r#"{{"reason":"{token}"}}"#);
    let long = format!(r#"{{"reason":"{}"}}"#, "a".repeat(41));
    let (p8, _) = p8_key();
    let answers = [
        (410, r#"{"reason":"Unregistered"}"#),
        (400, r#"{"reason":"BadDeviceToken"}"#),
        (403, r#"{"reason":"InvalidProviderToken"}"#),
        (403, r#"{"reason":"InvalidProviderToken"}"#),
        (400, r#"{"reason":"DeviceTokenNotForTopic"}"#),
        (200, ""),
        (400, r#"{"reason":"DeviceTokenNotForTopic"}"#),
        (403, &repeats),
        (400, &long),
        (503, r#"{"reason":"ServiceUnavailable"}"#),
    ];
    let base = answering(&answers).await;
    let apple = |base: &str| Apns::new(base, "com.example.chat", "KEY123", "TEAM45", &p8).unwrap();
    let said = Lines::default();
    let sink = apple(&base);
    sink.set_log(log_to(&said));
    for _ in answers {
        sink.send(&token).await;
    }
    let sink = apple(&nowhere().await);
    sink.set_log(log_to(&said));
    sink.send(&token).await;
    sink.send(&token).await;
    assert_eq!(
        *said.lock().unwrap(),
        [
            "Apple refused a wake: 403 InvalidProviderToken",
            "Apple refused a wake: 400 DeviceTokenNotForTopic",
            "Apple refused a wake: 403",
            "Apple refused a wake: 400",
            "Apple could not take a wake: 503 ServiceUnavailable",
            "a wake got no answer from Apple: a network failure",
        ]
    );

    let pem = rsa_pkcs8_pem();
    let answers = [
        // The key exchange, twice.
        (401, r#"{"error":"unauthorized_client"}"#),
        (200, r#"{"access_token":"ya29.local","expires_in":3599}"#),
        (200, ""),
        (
            404,
            r#"{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#,
        ),
        (401, r#"{"error":{"status":"UNAUTHENTICATED"}}"#),
        (
            403,
            r#"{"error":{"status":"PERMISSION_DENIED","details":[{"@type":"other"},{"errorCode":"SENDER_ID_MISMATCH"}]}}"#,
        ),
        (200, ""),
        (
            403,
            r#"{"error":{"status":"PERMISSION_DENIED","details":[{"errorCode":"SENDER_ID_MISMATCH"}]}}"#,
        ),
        (404, r#"{"error":{"status":"NOT_FOUND"}}"#),
        (403, r#"{"error":{"status":"fcm-token:1"}}"#),
        (503, r#"{"error":{"status":"UNAVAILABLE"}}"#),
    ];
    let base = answering(&answers).await;
    let said = Lines::default();
    let sink = Fcm::new(&base, &account(&base, &pem)).unwrap();
    sink.set_log(log_to(&said));
    // The second exchange and the wake after it are one send.
    for _ in 1..answers.len() {
        sink.send("fcm-token:1").await;
    }
    let base = nowhere().await;
    let sink = Fcm::new(&base, &account(&base, &pem)).unwrap();
    sink.set_log(log_to(&said));
    sink.send("fcm-token:1").await;
    assert_eq!(
        *said.lock().unwrap(),
        [
            "Google refused a wake: 401 unauthorized_client",
            "Google refused a wake: 401 UNAUTHENTICATED",
            "Google refused a wake: 403 SENDER_ID_MISMATCH",
            "Google refused a wake: 404 NOT_FOUND",
            "Google refused a wake: 403",
            "Google could not take a wake: 503 UNAVAILABLE",
            "a wake got no answer from Google: a network failure",
        ]
    );
}

#[test]
fn a_key_that_does_not_read_is_refused() {
    assert!(Apns::new("http://x", "t", "k", "i", "not a key").is_none());
    assert!(Fcm::new("http://x", "{}").is_none());
    assert!(Fcm::new("http://x", "not json").is_none());
}
