//! The 13 secret words and the recovery key they make (decision 0162, §6).
//!
//! Sixteen random bytes (the seed) and a 15-bit check, 143 bits, are written
//! as 13 words of 11 bits each from the BIP-39 English list, most significant
//! bit first. The check is the first 15 bits of
//! `SHA-256("tacenta:recovery-check:v1" || account || seed)`, so a wrong set
//! of words is caught 32,767 times in 32,768, and words made for one account
//! do not pass for another. The recovery key is the P-256 key whose secret is
//! `(HKDF-SHA-256(seed, salt = account, info = "tacenta:recovery-key:v1",
//! L = 48) mod (n - 1)) + 1`; 48 bytes keep the reduction's bias below
//! 2^-128.
//!
//! A new account's id is made from its seed too (increment 12): the first
//! 16 bytes of `HKDF-SHA-256(seed, info = "tacenta:account-id:v1")`. So the
//! words alone name the account, and a new phone needs nothing else to
//! find it ([`RecoveryWords::parse_alone`]). The id is public (it is in
//! every list); HKDF gives nothing of the seed back, and the recovery key
//! in every list already lets anyone test a guess of the seed, which 128
//! bits put out of reach.
//!
//! The seed comes from the caller (the phone's random source): this crate has
//! none. Seeds and secrets are wiped when dropped.

use crypto_bigint::{NonZero, U384};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::list::{ACCOUNT_LEN, KEY_LEN};
use crate::sig::{Label, SIG_LEN, Signer};
use crate::wordlist::WORDS;

/// How many words.
pub const WORD_COUNT: usize = 13;
/// Bytes in a seed.
pub const SEED_LEN: usize = 16;

const CHECK_LABEL: &[u8] = b"tacenta:recovery-check:v1";
const KEY_INFO: &[u8] = b"tacenta:recovery-key:v1";
const ACCOUNT_INFO: &[u8] = b"tacenta:account-id:v1";

/// The account id a seed makes.
fn account_of(seed: &[u8; SEED_LEN]) -> [u8; ACCOUNT_LEN] {
    let mut account = [0u8; ACCOUNT_LEN];
    Hkdf::<Sha256>::new(None, seed)
        .expand(ACCOUNT_INFO, &mut account)
        .expect("16 bytes is a valid HKDF-SHA-256 length");
    account
}

/// The P-256 group order minus one, as 48 big-endian bytes.
const ORDER_MINUS_ONE: &str = "00000000000000000000000000000000\
     ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";

/// Why typed words were refused. Word numbers count from 1, as shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordsError {
    /// Not 13 words.
    Count(usize),
    /// This word is neither on the list nor the start (four letters or more)
    /// of exactly one word on it.
    NotOnList(usize),
    /// Every word is on the list, but they are not this account's words.
    Check,
}

/// An account's seed: the secret the words write down.
pub struct RecoveryWords {
    account: [u8; ACCOUNT_LEN],
    seed: Zeroizing<[u8; SEED_LEN]>,
}

fn check_bits(account: &[u8; ACCOUNT_LEN], seed: &[u8; SEED_LEN]) -> u16 {
    let mut h = Sha256::new();
    h.update(CHECK_LABEL);
    h.update(account);
    h.update(seed);
    let d = h.finalize();
    u16::from_be_bytes([d[0], d[1]]) >> 1
}

/// Find one typed word: any case, an exact match first, then the start of
/// exactly one word, at least four letters long.
fn lookup(typed: &str) -> Option<u16> {
    let t = typed.trim().to_ascii_lowercase();
    if let Ok(i) = WORDS.binary_search(&t.as_str()) {
        return Some(i as u16);
    }
    if t.len() < 4 {
        return None;
    }
    let mut found = WORDS
        .iter()
        .enumerate()
        .filter(|(_, w)| w.starts_with(t.as_str()));
    match (found.next(), found.next()) {
        (Some((i, _)), None) => Some(i as u16),
        _ => None,
    }
}

impl RecoveryWords {
    /// The words for `seed` on `account`. The seed must be 16 bytes from a
    /// cryptographic random source.
    pub fn from_seed(account: &[u8; ACCOUNT_LEN], seed: [u8; SEED_LEN]) -> RecoveryWords {
        RecoveryWords {
            account: *account,
            seed: Zeroizing::new(seed),
        }
    }

    /// A new account's words for `seed`, with the account id the seed
    /// makes ([`account`](Self::account)). The seed must be 16 bytes from a
    /// cryptographic random source.
    pub fn new_account(seed: [u8; SEED_LEN]) -> RecoveryWords {
        RecoveryWords {
            account: account_of(&seed),
            seed: Zeroizing::new(seed),
        }
    }

    /// The account these words are for.
    pub fn account(&self) -> [u8; ACCOUNT_LEN] {
        self.account
    }

    /// Read typed words back. Each may be in any case and may be cut to its
    /// first four letters or more.
    pub fn parse<S: AsRef<str>>(
        account: &[u8; ACCOUNT_LEN],
        typed: &[S],
    ) -> Result<RecoveryWords, WordsError> {
        let (seed, check) = Self::read(typed)?;
        if check_bits(account, &seed) != check {
            return Err(WordsError::Check);
        }
        Ok(RecoveryWords {
            account: *account,
            seed,
        })
    }

    /// Read typed words back with no account to hand, on a new phone: the
    /// account is the one the seed makes ([`new_account`](Self::new_account)).
    /// Words of an account whose id was not made this way fail the check.
    pub fn parse_alone<S: AsRef<str>>(typed: &[S]) -> Result<RecoveryWords, WordsError> {
        let (seed, check) = Self::read(typed)?;
        let account = account_of(&seed);
        if check_bits(&account, &seed) != check {
            return Err(WordsError::Check);
        }
        Ok(RecoveryWords { account, seed })
    }

    /// The seed and the check the typed words write.
    fn read<S: AsRef<str>>(typed: &[S]) -> Result<(Zeroizing<[u8; SEED_LEN]>, u16), WordsError> {
        if typed.len() != WORD_COUNT {
            return Err(WordsError::Count(typed.len()));
        }
        let mut bits = Zeroizing::new(0u128);
        let mut check = 0u16;
        for (i, w) in typed.iter().enumerate() {
            let v = lookup(w.as_ref()).ok_or(WordsError::NotOnList(i + 1))? as u128;
            // 143 bits: the first 128 are the seed, the last 15 the check.
            let start = i * 11;
            if start + 11 <= 128 {
                *bits |= v << (128 - start - 11);
            } else if start >= 128 {
                check |= (v as u16) << (143 - start - 11);
            } else {
                let in_seed = 128 - start;
                *bits |= v >> (11 - in_seed);
                check |= ((v & ((1 << (11 - in_seed)) - 1)) as u16) << (15 - (11 - in_seed));
            }
        }
        Ok((Zeroizing::new(bits.to_be_bytes()), check))
    }

    /// The 13 words, in order.
    pub fn words(&self) -> [&'static str; WORD_COUNT] {
        let bits = Zeroizing::new(u128::from_be_bytes(*self.seed));
        let check = check_bits(&self.account, &self.seed) as u128;
        // 143 bits in a u128 pair: seed (128) then check (15).
        let mut out = [""; WORD_COUNT];
        for (i, slot) in out.iter_mut().enumerate() {
            let start = i * 11;
            let v = if start + 11 <= 128 {
                (*bits >> (128 - start - 11)) & 0x7ff
            } else if start >= 128 {
                (check >> (143 - start - 11)) & 0x7ff
            } else {
                let in_seed = 128 - start;
                let hi = *bits & ((1u128 << in_seed) - 1);
                (hi << (11 - in_seed)) | (check >> (15 - (11 - in_seed)))
            };
            *slot = WORDS[v as usize];
        }
        out
    }

    /// The recovery key these words make.
    pub fn recovery_key(&self) -> RecoveryKey {
        let hk = Hkdf::<Sha256>::new(Some(&self.account), &self.seed[..]);
        let mut okm = Zeroizing::new([0u8; 48]);
        hk.expand(KEY_INFO, &mut okm[..])
            .expect("48 bytes is a valid HKDF-SHA-256 length");
        let x = U384::from_be_slice(&okm[..]);
        let modulus = NonZero::new(U384::from_be_hex(ORDER_MINUS_ONE)).expect("n - 1 is not zero");
        let mut scalar = x.rem(&modulus).wrapping_add(&U384::ONE);
        let mut wide = scalar.to_be_bytes();
        scalar.zeroize();
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&wide[16..]);
        wide.zeroize();
        // In [1, n - 1]: always a valid secret.
        let key = p256::ecdsa::SigningKey::from_bytes((&*secret).into())
            .expect("a scalar in [1, n - 1] is a valid secret");
        RecoveryKey(key)
    }
}

/// The recovery key, derived from the words on the phone while they are
/// typed, and dropped (wiped) as soon as it has signed.
pub struct RecoveryKey(p256::ecdsa::SigningKey);

impl Signer for RecoveryKey {
    fn public(&self) -> [u8; KEY_LEN] {
        crate::sig::compressed(self.0.verifying_key())
    }

    fn sign(&self, label: Label, body: &[u8]) -> Result<[u8; SIG_LEN], crate::SignError> {
        Ok(crate::sig::sign_low_s(&self.0, label, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [0x11; 16];

    #[test]
    fn the_list_is_bip39_english() {
        let mut h = Sha256::new();
        for w in WORDS {
            h.update(w.as_bytes());
            h.update(b"\n");
        }
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert!(WORDS.windows(2).all(|p| p[0] < p[1]));
        let mut prefixes: Vec<&str> = WORDS.iter().map(|w| &w[..w.len().min(4)]).collect();
        prefixes.dedup();
        assert_eq!(prefixes.len(), 2048);
    }

    fn unhex<const N: usize>(h: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// Known answers from an independent reference, not from this code:
    /// `tests/reference/recovery_words.py` (hashlib, hmac and affine P-256).
    #[test]
    fn known_answers() {
        let cases = [
            (
                "11111111111111111111111111111111",
                "42424242424242424242424242424242",
                "drastic bamboo mountain loyal category cancel animal embark drastic bamboo \
                 mountain lunch fix",
                "0369505839476e7725c9f16cf4e9325020aaf7034250f3bbb22c2fb17f40c649b9",
            ),
            (
                "00112233445566778899aabbccddeeff",
                "000102030405060708090a0b0c0d0e0f",
                "abandon amount liar amount expire adjust cage candy arch gather drum bus wrong",
                "02603a57f97827259a418cb06a22ae28cacf9d29d9a1ea88418dc099aba7966a2c",
            ),
            (
                "ffffffffffffffffffffffffffffffff",
                "ffffffffffffffffffffffffffffffff",
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo you hen",
                "03b075ea35b6b80945d864f98a8c838f7920101801ca8815ce45aa64f9429f3d11",
            ),
        ];
        for (account, seed, words, public) in cases {
            let account = unhex::<16>(account);
            let w = RecoveryWords::from_seed(&account, unhex::<16>(seed));
            assert_eq!(w.words().join(" "), words);
            assert_eq!(w.recovery_key().public(), unhex::<33>(public));
            let typed: Vec<&str> = words.split(' ').collect();
            let back = RecoveryWords::parse(&account, &typed).unwrap();
            assert_eq!(back.recovery_key().public(), unhex::<33>(public));
        }
    }

    #[test]
    fn words_round_trip_for_many_seeds() {
        for i in 0..512u32 {
            let mut seed = [0u8; 16];
            seed[..4].copy_from_slice(&i.to_be_bytes());
            seed[4..8].copy_from_slice(&i.wrapping_mul(0x9e37_79b9).to_be_bytes());
            seed[15] = (i * 7) as u8;
            let w = RecoveryWords::from_seed(&ACCOUNT, seed);
            let back = RecoveryWords::parse(&ACCOUNT, &w.words()).unwrap();
            assert_eq!(*back.seed, seed);
            assert_eq!(back.recovery_key().public(), w.recovery_key().public());
        }
        for seed in [[0u8; 16], [0xff; 16]] {
            let w = RecoveryWords::from_seed(&ACCOUNT, seed);
            assert_eq!(
                *RecoveryWords::parse(&ACCOUNT, &w.words()).unwrap().seed,
                seed
            );
        }
    }

    #[test]
    fn typing_is_forgiving_but_exact() {
        let w = RecoveryWords::from_seed(&ACCOUNT, [0x5a; 16]);
        let words = w.words();
        let typed: Vec<String> = words
            .iter()
            .enumerate()
            .map(|(i, w)| match i % 3 {
                0 => w.to_uppercase(),
                1 if w.len() > 4 => format!("  {} ", &w[..4]),
                _ => w.to_string(),
            })
            .collect();
        assert!(RecoveryWords::parse(&ACCOUNT, &typed).is_ok());

        assert_eq!(
            lookup("act"),
            WORDS.binary_search(&"act").ok().map(|i| i as u16)
        );
        assert_eq!(
            lookup("acto"),
            WORDS.binary_search(&"actor").ok().map(|i| i as u16)
        );
        assert_eq!(lookup("ac"), None);
        // Three letters are not enough, even when only one word starts so.
        assert_eq!(lookup("aba"), None);
        assert_eq!(lookup("abandon"), Some(0));
        assert_eq!(lookup("zzzz"), None);

        let mut bad: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        bad[6] = "qqqq".into();
        assert_eq!(
            RecoveryWords::parse(&ACCOUNT, &bad).err(),
            Some(WordsError::NotOnList(7))
        );
        assert_eq!(
            RecoveryWords::parse(&ACCOUNT, &words[..12]).err(),
            Some(WordsError::Count(12))
        );
    }

    #[test]
    fn the_check_catches_a_changed_word_and_another_account() {
        let w = RecoveryWords::from_seed(&ACCOUNT, [0x33; 16]);
        let words = w.words();
        assert_eq!(
            RecoveryWords::parse(&[0x12; 16], &words).err(),
            Some(WordsError::Check)
        );
        let mut caught = 0;
        let mut tried = 0;
        for pos in 0..WORD_COUNT {
            for alt in ["abandon", "zoo", "kitten", "orbit"] {
                if words[pos] == alt {
                    continue;
                }
                let mut m = words;
                m[pos] = alt;
                tried += 1;
                if RecoveryWords::parse(&ACCOUNT, &m).err() == Some(WordsError::Check) {
                    caught += 1;
                }
            }
        }
        // A changed word passes the 15-bit check about once in 32,768.
        assert!(caught >= tried - 1, "{caught} of {tried}");
    }

    #[test]
    fn the_recovery_key_signs_and_differs_per_account() {
        let w = RecoveryWords::from_seed(&ACCOUNT, [0x42; 16]);
        let k = w.recovery_key();
        let sig = k.sign(Label::Rotate, b"body").unwrap();
        assert!(crate::verify(&k.public(), Label::Rotate, b"body", &sig));
        let other = RecoveryWords::from_seed(&[0x12; 16], [0x42; 16]).recovery_key();
        assert_ne!(other.public(), k.public());
    }

    /// Increment 12: a new account's words name it, so a new phone reads
    /// them back with nothing else; the same words for an account whose id
    /// was made another way fail the check.
    #[test]
    fn a_new_accounts_words_name_the_account() {
        let w = RecoveryWords::new_account([7; SEED_LEN]);
        let typed: Vec<String> = w.words().iter().map(|s| s.to_string()).collect();
        let back = RecoveryWords::parse_alone(&typed).unwrap();
        assert_eq!(back.account(), w.account());
        assert_eq!(back.recovery_key().public(), w.recovery_key().public());
        assert_eq!(
            RecoveryWords::parse(&w.account(), &typed)
                .unwrap()
                .account(),
            w.account()
        );
        assert_ne!(
            RecoveryWords::new_account([8; SEED_LEN]).account(),
            w.account()
        );
        let random = RecoveryWords::from_seed(&[3; ACCOUNT_LEN], [7; SEED_LEN]);
        let typed: Vec<String> = random.words().iter().map(|s| s.to_string()).collect();
        assert!(
            matches!(
                RecoveryWords::parse_alone(&typed).err(),
                Some(WordsError::Check)
            ) || RecoveryWords::parse_alone(&typed).unwrap().account() != [3; ACCOUNT_LEN]
        );
    }
}
