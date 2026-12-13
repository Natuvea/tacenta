//! What a message carries (decision 0159): text, a location, a payment
//! request, an app's own named data, or, on receipt, content this version
//! cannot read. Encoded inside the encryption as the body of the message
//! frame (decision 0156), so the server sees no kind.

/// What a message carries.
#[derive(Clone, Debug, PartialEq)]
pub enum Content {
    Text(String),
    Location(Location),
    PaymentRequest(PaymentRequest),
    /// An app's own kind of message, under a name it picks (`a`-`z`,
    /// `0`-`9`, `.`, `-`, `_`; 1 to 64 bytes), such as `"com.example.poll"`.
    Custom {
        name: String,
        data: Vec<u8>,
    },
    /// Content this version cannot read: a kind from a newer client, or
    /// a body that breaks the rules. Show it as a message this version
    /// cannot display. Never sent.
    Unsupported,
}

/// A place, for the app to show on a map.
#[derive(Clone, Debug, PartialEq)]
pub struct Location {
    /// Degrees, -90 to 90. Carried to 1e-7 degree (about 1 cm).
    pub latitude: f64,
    /// Degrees, -180 to 180. Carried to 1e-7 degree.
    pub longitude: f64,
    /// How far off the position may be, in metres.
    pub accuracy_meters: Option<u32>,
    /// At most 256 bytes.
    pub label: Option<String>,
}

/// A request for payment. Data only: the SDK moves no money and talks to
/// no payment provider; the app handles any payment itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequest {
    /// In the currency's minor unit (cents for USD), 1 to 2^53 - 1.
    pub amount: u64,
    /// Three letters, `A` to `Z`, such as `"USD"`.
    pub currency: String,
    /// At most 1024 bytes.
    pub memo: Option<String>,
    /// The app's own reference for the request, at most 256 bytes.
    pub reference: Option<String>,
}

impl From<&str> for Content {
    fn from(text: &str) -> Content {
        Content::Text(text.to_owned())
    }
}

impl From<String> for Content {
    fn from(text: String) -> Content {
        Content::Text(text)
    }
}

impl From<Location> for Content {
    fn from(location: Location) -> Content {
        Content::Location(location)
    }
}

impl From<PaymentRequest> for Content {
    fn from(request: PaymentRequest) -> Content {
        Content::PaymentRequest(request)
    }
}

const KIND_TEXT: u8 = 1;
const KIND_LOCATION: u8 = 2;
const KIND_PAYMENT_REQUEST: u8 = 3;
const KIND_CUSTOM: u8 = 4;

pub(crate) const LABEL_MAX: usize = 256;
pub(crate) const MEMO_MAX: usize = 1024;
pub(crate) const REFERENCE_MAX: usize = 256;
pub(crate) const NAME_MAX: usize = 64;
/// 2^53 - 1: the largest integer every head holds exactly.
pub(crate) const AMOUNT_MAX: u64 = (1 << 53) - 1;

const E7: f64 = 1e7;
const LATITUDE_E7_MAX: i32 = 900_000_000;
const LONGITUDE_E7_MAX: i32 = 1_800_000_000;

/// Degrees to 1e-7 degree, rounding half away from zero; `None` outside
/// `[-limit, limit]` or not finite.
fn to_e7(degrees: f64, limit: i32) -> Option<i32> {
    if !degrees.is_finite() {
        return None;
    }
    let scaled = (degrees * E7).round();
    if scaled.abs() > f64::from(limit) {
        return None;
    }
    // In range of i32 by the check above.
    Some(scaled as i32)
}

fn name_ok(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn currency_ok(currency: &[u8]) -> bool {
    currency.len() == 3 && currency.iter().all(u8::is_ascii_uppercase)
}

fn put_optional_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            // Callers check the length first, well under u16::MAX.
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
    }
}

fn longer(value: Option<&String>, max: usize) -> bool {
    value.is_some_and(|s| s.len() > max)
}

/// The frame body for `content`, or why it cannot be sent.
pub(crate) fn encode(content: &Content) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    match content {
        Content::Text(text) => {
            out.push(KIND_TEXT);
            out.extend_from_slice(text.as_bytes());
        }
        Content::Location(l) => {
            let latitude = to_e7(l.latitude, LATITUDE_E7_MAX)
                .ok_or("a latitude is a finite number of degrees from -90 to 90")?;
            let longitude = to_e7(l.longitude, LONGITUDE_E7_MAX)
                .ok_or("a longitude is a finite number of degrees from -180 to 180")?;
            if longer(l.label.as_ref(), LABEL_MAX) {
                return Err("a location's label is at most 256 bytes");
            }
            out.push(KIND_LOCATION);
            out.extend_from_slice(&latitude.to_be_bytes());
            out.extend_from_slice(&longitude.to_be_bytes());
            match l.accuracy_meters {
                None => out.push(0),
                Some(metres) => {
                    out.push(1);
                    out.extend_from_slice(&metres.to_be_bytes());
                }
            }
            put_optional_str(&mut out, l.label.as_deref());
        }
        Content::PaymentRequest(p) => {
            if !(1..=AMOUNT_MAX).contains(&p.amount) {
                return Err("a payment request's amount is from 1 to 2^53 - 1 minor units");
            }
            if !currency_ok(p.currency.as_bytes()) {
                return Err("a currency is three letters A to Z, such as USD");
            }
            if longer(p.memo.as_ref(), MEMO_MAX) {
                return Err("a payment request's memo is at most 1024 bytes");
            }
            if longer(p.reference.as_ref(), REFERENCE_MAX) {
                return Err("a payment request's reference is at most 256 bytes");
            }
            out.push(KIND_PAYMENT_REQUEST);
            out.extend_from_slice(&p.amount.to_be_bytes());
            out.extend_from_slice(p.currency.as_bytes());
            put_optional_str(&mut out, p.memo.as_deref());
            put_optional_str(&mut out, p.reference.as_deref());
        }
        Content::Custom { name, data } => {
            if !name_ok(name) {
                return Err(
                    "a custom content's name is 1 to 64 bytes of a to z, 0 to 9, '.', '-' and '_'",
                );
            }
            out.push(KIND_CUSTOM);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        }
        Content::Unsupported => return Err("unsupported content cannot be sent"),
    }
    Ok(out)
}

/// A cursor over a body; every read is checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }
    fn present(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    /// An optional `u16`-length string of at most `max` bytes. `Some(None)`
    /// when absent; `None` when malformed.
    fn optional_str(&mut self, max: usize) -> Option<Option<String>> {
        if !self.present()? {
            return Some(None);
        }
        let len = usize::from(u16::from_be_bytes(self.array()?));
        if len > max {
            return None;
        }
        let s = std::str::from_utf8(self.bytes(len)?).ok()?;
        Some(Some(s.to_owned()))
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

/// Read a frame body. Anything that breaks a rule is `Unsupported`.
/// Panic-free on any input.
pub(crate) fn decode(body: &[u8]) -> Content {
    decode_checked(body).unwrap_or(Content::Unsupported)
}

fn decode_checked(body: &[u8]) -> Option<Content> {
    let mut r = Reader(body);
    let content = match r.byte()? {
        KIND_TEXT => Content::Text(std::str::from_utf8(r.rest()).ok()?.to_owned()),
        KIND_LOCATION => {
            let latitude = i32::from_be_bytes(r.array()?);
            let longitude = i32::from_be_bytes(r.array()?);
            if latitude.unsigned_abs() > LATITUDE_E7_MAX.unsigned_abs()
                || longitude.unsigned_abs() > LONGITUDE_E7_MAX.unsigned_abs()
            {
                return None;
            }
            let accuracy_meters = if r.present()? {
                Some(u32::from_be_bytes(r.array()?))
            } else {
                None
            };
            let label = r.optional_str(LABEL_MAX)?;
            Content::Location(Location {
                latitude: f64::from(latitude) / E7,
                longitude: f64::from(longitude) / E7,
                accuracy_meters,
                label,
            })
        }
        KIND_PAYMENT_REQUEST => {
            let amount = u64::from_be_bytes(r.array()?);
            let currency = r.array::<3>()?;
            if !(1..=AMOUNT_MAX).contains(&amount) || !currency_ok(&currency) {
                return None;
            }
            let memo = r.optional_str(MEMO_MAX)?;
            let reference = r.optional_str(REFERENCE_MAX)?;
            Content::PaymentRequest(PaymentRequest {
                amount,
                // Checked ASCII above.
                currency: String::from_utf8(currency.to_vec()).ok()?,
                memo,
                reference,
            })
        }
        KIND_CUSTOM => {
            let len = usize::from(r.byte()?);
            let name = std::str::from_utf8(r.bytes(len)?).ok()?;
            if !name_ok(name) {
                return None;
            }
            Content::Custom {
                name: name.to_owned(),
                data: r.rest().to_vec(),
            }
        }
        _ => return None,
    };
    // Nothing may be left over.
    r.0.is_empty().then_some(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(content: Content) -> Content {
        decode(&encode(&content).expect("valid content"))
    }

    fn location(latitude: f64, longitude: f64) -> Location {
        Location {
            latitude,
            longitude,
            accuracy_meters: None,
            label: None,
        }
    }

    fn request(amount: u64, currency: &str) -> PaymentRequest {
        PaymentRequest {
            amount,
            currency: currency.into(),
            memo: None,
            reference: None,
        }
    }

    #[test]
    fn every_kind_round_trips() {
        let all = [
            Content::Text("hello, 世界".into()),
            Content::Text(String::new()),
            Content::Location(Location {
                latitude: 51.5007292,
                longitude: -0.1246254,
                accuracy_meters: Some(12),
                label: Some("Westminster".into()),
            }),
            Content::Location(location(-90.0, 180.0)),
            Content::PaymentRequest(PaymentRequest {
                amount: 1250,
                currency: "EUR".into(),
                memo: Some("dinner".into()),
                reference: Some("inv-42".into()),
            }),
            Content::PaymentRequest(request(AMOUNT_MAX, "JPY")),
            Content::Custom {
                name: "com.example.poll_v2-a".into(),
                data: vec![0, 1, 2, 255],
            },
            Content::Custom {
                name: "x".into(),
                data: Vec::new(),
            },
        ];
        for content in all {
            assert_eq!(round_trip(content.clone()), content);
        }
    }

    #[test]
    fn a_location_is_carried_to_a_ten_millionth_of_a_degree() {
        let Content::Location(got) = round_trip(location(12.345678949, -0.000000051).into()) else {
            panic!("not a location");
        };
        assert_eq!(got.latitude, 12.3456789);
        // Half away from zero: -0.51e-7 rounds to -1e-7.
        assert_eq!(got.longitude, -0.0000001);
    }

    #[test]
    fn content_that_breaks_a_rule_is_refused_on_send() {
        let label = |n: usize| Location {
            label: Some("a".repeat(n)),
            ..location(0.0, 0.0)
        };
        let memo = |n: usize| PaymentRequest {
            memo: Some("m".repeat(n)),
            ..request(1, "USD")
        };
        let reference = |n: usize| PaymentRequest {
            reference: Some("r".repeat(n)),
            ..request(1, "USD")
        };
        let custom = |name: &str| Content::Custom {
            name: name.into(),
            data: Vec::new(),
        };
        let refused: Vec<Content> = vec![
            location(90.00000006, 0.0).into(),
            location(0.0, -180.00000006).into(),
            location(f64::NAN, 0.0).into(),
            location(0.0, f64::INFINITY).into(),
            label(LABEL_MAX + 1).into(),
            request(0, "USD").into(),
            request(AMOUNT_MAX + 1, "USD").into(),
            request(1, "usd").into(),
            request(1, "US").into(),
            request(1, "USDT").into(),
            request(1, "ÜSD").into(),
            memo(MEMO_MAX + 1).into(),
            reference(REFERENCE_MAX + 1).into(),
            custom(""),
            custom(&"a".repeat(NAME_MAX + 1)),
            custom("Com.Example"),
            custom("with space"),
            custom("é"),
            Content::Unsupported,
        ];
        for content in refused {
            assert!(encode(&content).is_err(), "{content:?} was accepted");
        }
        // And the limits themselves are accepted.
        let accepted: Vec<Content> = vec![
            location(90.00000004, -180.00000004).into(),
            label(LABEL_MAX).into(),
            memo(MEMO_MAX).into(),
            reference(REFERENCE_MAX).into(),
            custom(&"a".repeat(NAME_MAX)),
        ];
        for content in accepted {
            assert!(encode(&content).is_ok(), "{content:?} was refused");
        }
    }

    #[test]
    fn a_body_that_breaks_a_rule_reads_as_unsupported() {
        let ok = encode(&Content::PaymentRequest(PaymentRequest {
            amount: 5,
            currency: "GBP".into(),
            memo: Some("m".into()),
            reference: None,
        }))
        .unwrap();
        let mut trailing = ok.clone();
        trailing.push(0);
        let mut bad_flag = ok.clone();
        bad_flag[12] = 2;
        let lat_out = {
            let mut b = vec![KIND_LOCATION];
            b.extend_from_slice(&(LATITUDE_E7_MAX + 1).to_be_bytes());
            b.extend_from_slice(&0i32.to_be_bytes());
            b.extend_from_slice(&[0, 0]);
            b
        };
        let long_label = {
            let mut b = vec![KIND_LOCATION];
            b.extend_from_slice(&[0; 8]);
            b.push(0);
            b.push(1);
            b.extend_from_slice(&((LABEL_MAX + 1) as u16).to_be_bytes());
            b.extend(std::iter::repeat_n(b'a', LABEL_MAX + 1));
            b
        };
        let bodies: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0],
            vec![5, 1, 2],
            vec![KIND_TEXT, 0xff, 0xfe],
            trailing,
            bad_flag,
            ok[..ok.len() - 1].to_vec(),
            lat_out,
            long_label,
            vec![
                KIND_PAYMENT_REQUEST,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                b'U',
                b'S',
                b'D',
                0,
                0,
            ],
            vec![KIND_CUSTOM, 0],
            vec![KIND_CUSTOM, 3, b'A', b'B', b'C'],
            vec![KIND_CUSTOM, 9, b'a'],
        ];
        for body in bodies {
            assert_eq!(decode(&body), Content::Unsupported, "{body:?}");
        }
    }

    /// Every prefix and every single-byte change of a valid body decodes
    /// without a panic.
    #[test]
    fn decoding_is_total() {
        for content in [
            Content::Location(Location {
                latitude: 1.0,
                longitude: 2.0,
                accuracy_meters: Some(3),
                label: Some("x".into()),
            }),
            Content::PaymentRequest(PaymentRequest {
                amount: 9,
                currency: "USD".into(),
                memo: Some("m".into()),
                reference: Some("r".into()),
            }),
            Content::Custom {
                name: "a.b".into(),
                data: vec![1, 2],
            },
        ] {
            let body = encode(&content).unwrap();
            for n in 0..=body.len() {
                let _ = decode(&body[..n]);
            }
            for i in 0..body.len() {
                for b in [0u8, 1, 2, 0x7f, 0x80, 0xff] {
                    let mut changed = body.clone();
                    changed[i] = b;
                    let _ = decode(&changed);
                }
            }
        }
    }
}
