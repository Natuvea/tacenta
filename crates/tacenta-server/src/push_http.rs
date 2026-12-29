//! The push services over HTTP/2: Apple's (APNs, a token-signed JWT) and
//! Google's (FCM HTTP v1, an OAuth token from a service account), and a
//! recording sink for tests and the harness. The requests themselves are
//! built in [`crate::push`], so what is sent is what the byte-equality test
//! checks.

use crate::push::{PushRequest, PushSink, Sent, apns_request, fcm_request, token_is_valid};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use tacenta_relay::{Platform, PushToken};

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The DER inside a PEM block (`-----BEGIN ...-----`).
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.trim().chars())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// A JWT: the header and claims, signed by `sign` over `header.claims`.
fn jwt(header: &str, claims: &str, sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Option<String> {
    let signing = format!("{}.{}", B64URL.encode(header), B64URL.encode(claims));
    let sig = sign(signing.as_bytes())?;
    Some(format!("{signing}.{}", B64URL.encode(sig)))
}

/// HTTPS with HTTP/2 negotiated, or HTTP/2 with no TLS for a local test
/// service (`http://`).
fn client(base: &str) -> reqwest::Client {
    let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10));
    let builder = if base.starts_with("http://") {
        builder.http2_prior_knowledge()
    } else {
        builder
    };
    builder.build().expect("an HTTP client builds")
}

async fn post(
    client: &reqwest::Client,
    request: PushRequest,
    bearer: &str,
) -> Option<(u16, String)> {
    let mut builder = client
        .post(&request.url)
        .header("authorization", format!("bearer {bearer}"));
    for (name, value) in request.headers {
        builder = builder.header(name, value);
    }
    let response = builder.body(request.body).send().await.ok()?;
    let status = response.status().as_u16();
    Some((status, response.text().await.unwrap_or_default()))
}

/// Apple's push service, with a token-signing key (`.p8`) from the
/// developer account.
pub struct Apns {
    base: String,
    topic: String,
    key_id: String,
    team_id: String,
    key: EcdsaKeyPair,
    client: reqwest::Client,
    /// The provider token and when it was made: Apple takes one for an
    /// hour and refuses one made again within 20 minutes.
    bearer: Mutex<Option<(String, u64)>>,
}

impl Apns {
    /// `p8` is the key file's PEM; `topic` the app's bundle id; `base`
    /// [`APNS_PRODUCTION`](crate::push::APNS_PRODUCTION) or the sandbox.
    /// `None` if the key does not read.
    pub fn new(base: &str, topic: &str, key_id: &str, team_id: &str, p8: &str) -> Option<Apns> {
        let der = pem_der(p8)?;
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &SystemRandom::new())
                .ok()?;
        Some(Apns {
            base: base.trim_end_matches('/').to_owned(),
            topic: topic.to_owned(),
            key_id: key_id.to_owned(),
            team_id: team_id.to_owned(),
            key,
            client: client(base),
            bearer: Mutex::new(None),
        })
    }

    fn bearer(&self, now: u64) -> Option<String> {
        let mut held = self.bearer.lock().expect("push mutex poisoned");
        if let Some((token, made)) = &*held
            && now.saturating_sub(*made) < 50 * 60
        {
            return Some(token.clone());
        }
        let header = format!(r#"{{"alg":"ES256","kid":"{}"}}"#, self.key_id);
        let claims = format!(r#"{{"iss":"{}","iat":{now}}}"#, self.team_id);
        let token = jwt(&header, &claims, |m| {
            self.key
                .sign(&SystemRandom::new(), m)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })?;
        *held = Some((token.clone(), now));
        Some(token)
    }
}

impl PushSink for Apns {
    fn send<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        Box::pin(async move {
            let now = now_secs();
            let Some(bearer) = self.bearer(now) else {
                return Sent::Failed;
            };
            let request = apns_request(&self.base, &self.topic, token, now);
            match post(&self.client, request, &bearer).await {
                Some((200, _)) => Sent::Delivered,
                Some((410, _)) => Sent::Gone,
                Some((400, body)) if body.contains("BadDeviceToken") => Sent::Gone,
                _ => Sent::Failed,
            }
        })
    }
}

/// Google's push service, with a service account's key file.
pub struct Fcm {
    base: String,
    project: String,
    client_email: String,
    token_uri: String,
    key: RsaKeyPair,
    client: reqwest::Client,
    /// The OAuth access token and when it stops working.
    access: Mutex<Option<(String, u64)>>,
}

impl Fcm {
    /// `service_account` is the JSON key file Firebase gives; `base`
    /// [`FCM`](crate::push::FCM). `None` if it does not read.
    pub fn new(base: &str, service_account: &str) -> Option<Fcm> {
        let account: serde_json::Value = serde_json::from_str(service_account).ok()?;
        let field = |name: &str| account.get(name)?.as_str().map(str::to_owned);
        let key = RsaKeyPair::from_pkcs8(&pem_der(&field("private_key")?)?).ok()?;
        Some(Fcm {
            base: base.trim_end_matches('/').to_owned(),
            project: field("project_id")?,
            client_email: field("client_email")?,
            token_uri: field("token_uri")?,
            key,
            client: client(base),
            access: Mutex::new(None),
        })
    }

    async fn access(&self, now: u64) -> Option<String> {
        if let Some((token, until)) = &*self.access.lock().expect("push mutex poisoned")
            && now + 5 * 60 < *until
        {
            return Some(token.clone());
        }
        let header = r#"{"alg":"RS256","typ":"JWT"}"#;
        let claims = format!(
            r#"{{"iss":"{}","scope":"https://www.googleapis.com/auth/firebase.messaging","aud":"{}","iat":{now},"exp":{}}}"#,
            self.client_email,
            self.token_uri,
            now + 3600
        );
        let assertion = jwt(header, &claims, |m| {
            let mut sig = vec![0; self.key.public().modulus_len()];
            self.key
                .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), m, &mut sig)
                .ok()?;
            Some(sig)
        })?;
        let response = self
            .client
            .post(&self.token_uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
            ))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let answer: serde_json::Value = serde_json::from_str(&response.text().await.ok()?).ok()?;
        let token = answer.get("access_token")?.as_str()?.to_owned();
        let lasts = answer.get("expires_in")?.as_u64()?;
        *self.access.lock().expect("push mutex poisoned") = Some((token.clone(), now + lasts));
        Some(token)
    }
}

impl PushSink for Fcm {
    fn send<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        Box::pin(async move {
            let Some(access) = self.access(now_secs()).await else {
                return Sent::Failed;
            };
            let request = fcm_request(&self.base, &self.project, token);
            match post(&self.client, request, &access).await {
                Some((200, _)) => Sent::Delivered,
                Some((404, body)) if body.contains("UNREGISTERED") => Sent::Gone,
                _ => Sent::Failed,
            }
        })
    }
}

/// Keeps each wake instead of sending it: the request Apple's or Google's
/// service would get, for tests, and one JSON line per wake in `file` (the
/// cross-language harness reads it). Never in a deployment that has users.
pub struct Recording {
    platform: Platform,
    file: Option<PathBuf>,
    sent: Mutex<Vec<PushRequest>>,
}

impl Recording {
    pub fn new(platform: Platform, file: Option<PathBuf>) -> Recording {
        Recording {
            platform,
            file,
            sent: Mutex::default(),
        }
    }

    /// The requests so far, oldest first.
    pub fn sent(&self) -> Vec<PushRequest> {
        self.sent.lock().expect("push mutex poisoned").clone()
    }
}

impl PushSink for Recording {
    fn send<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        Box::pin(async move {
            let push = PushToken {
                platform: self.platform,
                token: token.to_owned(),
            };
            if !token_is_valid(&push) {
                return Sent::Gone;
            }
            let request = match self.platform {
                Platform::Apple => apns_request(
                    crate::push::APNS_PRODUCTION,
                    "com.example.app",
                    token,
                    now_secs(),
                ),
                Platform::Google => fcm_request(crate::push::FCM, "example", token),
            };
            if let Some(file) = &self.file {
                use std::io::Write as _;
                let line = serde_json::json!({
                    "platform": match self.platform {
                        Platform::Apple => "apple",
                        Platform::Google => "google",
                    },
                    "token": token,
                    "body": String::from_utf8_lossy(&request.body),
                });
                let written = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(file)
                    .and_then(|mut f| writeln!(f, "{line}"));
                if written.is_err() {
                    return Sent::Failed;
                }
            }
            self.sent.lock().expect("push mutex poisoned").push(request);
            Sent::Delivered
        })
    }
}
