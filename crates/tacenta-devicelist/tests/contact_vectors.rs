//! Replays every trace in `contracts/vectors/contact-v1.json`, which the Lean
//! model prints (`lake exe vectors contact`), through this crate.
//!
//! The model's keys, devices and accounts are numbers; here each becomes a
//! concrete value: key `n` is the P-256 key with secret scalar `n + 1`,
//! device `n` is the identity `0x05` then `n` in 32 bytes, user `n` is
//! `acme/user<n>`. A model signature `{signer, msg}` becomes a real signature
//! by key `signer` over `msg`'s encoding under `msg`'s label, so a signature
//! the model calls invalid (wrong signer, wrong message, wrong label) is
//! invalid here for the same reason. After every event the test compares the
//! result and the whole contact, and which devices it talks with at each
//! probe clock.

use serde_json::Value;
use tacenta_devicelist::{
    Contact, Device, Handover, HandoverBody, KEY_LEN, Label, ListBody, Recover, RecoverBody,
    Refusal, Role, SIG_LEN, SignedList, Signer, SoftwareAccountKey, Status,
};

const DEVICES: [u64; 4] = [100, 101, 200, 666];

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn be<const N: usize>(x: u64) -> [u8; N] {
    let mut out = [0u8; N];
    out[N - 8..].copy_from_slice(&x.to_be_bytes());
    out
}

fn signer(k: u64) -> SoftwareAccountKey {
    SoftwareAccountKey::from_scalar(&be::<32>(k + 1)).unwrap()
}

fn key(k: u64) -> [u8; KEY_LEN] {
    signer(k).public()
}

fn ident(d: u64) -> [u8; 33] {
    let mut i = be::<33>(d);
    i[0] = 0x05;
    i
}

fn user(u: u64) -> String {
    format!("acme/user{u}")
}

/// A model list body, or `None` if its version does not fit in 64 bits
/// (the model's `versionOutOfRange`: such a list cannot be encoded).
fn body(v: &Value) -> Option<ListBody> {
    Some(ListBody {
        deployment: be(n(&v["deployment"])),
        account: be(n(&v["account"])),
        user: user(n(&v["user"])),
        version: v["version"].as_u64()?,
        issued: n(&v["issued"]),
        account_key: key(n(&v["account_key"])),
        recovery: key(n(&v["recovery"])),
        devices: v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| Device {
                ident: ident(n(&d["ident"])),
                role: match d["role"].as_str().unwrap() {
                    "phone" => Role::Phone,
                    "computer" => Role::Computer,
                    r => panic!("role {r}"),
                },
            })
            .collect(),
    })
}

fn handover_body(v: &Value) -> HandoverBody {
    HandoverBody {
        deployment: be(n(&v["deployment"])),
        account: be(n(&v["account"])),
        user: user(n(&v["user"])),
        old_key: key(n(&v["old_key"])),
        new_key: key(n(&v["new_key"])),
        new_list: body(&v["new_list"]).unwrap().digest().unwrap(),
    }
}

fn recover_body(v: &Value) -> RecoverBody {
    RecoverBody {
        deployment: be(n(&v["deployment"])),
        account: be(n(&v["account"])),
        user: user(n(&v["user"])),
        old_key: key(n(&v["old_key"])),
        new_list: body(&v["new_list"]).unwrap().digest().unwrap(),
    }
}

fn sig(v: &Value) -> [u8; SIG_LEN] {
    let msg = &v["msg"];
    let (label, bytes) = match msg["label"].as_str().unwrap() {
        "list" => (Label::List, body(&msg["body"]).unwrap().encode().unwrap()),
        "rotate" => (Label::Rotate, body(&msg["body"]).unwrap().encode().unwrap()),
        "handover" => (
            Label::Handover,
            handover_body(&msg["body"]).encode().unwrap(),
        ),
        "recover" => (Label::Recover, recover_body(&msg["body"]).encode().unwrap()),
        l => panic!("label {l}"),
    };
    signer(n(&v["signer"])).sign(label, &bytes).unwrap()
}

fn list(v: &Value) -> Option<SignedList> {
    Some(SignedList {
        body: body(&v["body"])?,
        sig: sig(&v["sig"]),
    })
}

fn refusal_name(r: Refusal) -> &'static str {
    match r {
        Refusal::OtherAccount => "otherAccount",
        Refusal::BadShape => "badShape",
        Refusal::StaleVersion => "staleVersion",
        Refusal::BadListSignature => "badListSignature",
        Refusal::BadRotate => "badRotate",
        Refusal::UnknownKey => "unknownKey",
        Refusal::BadRecover => "badRecover",
        Refusal::HandoverUnchecked => "handoverUnchecked",
        Refusal::BadHandover => "badHandover",
        Refusal::RecoveryChanged => "recoveryChanged",
        Refusal::Malformed => "malformed",
    }
}

fn expect_contact(c: &Contact, want: &Value, at: &str) {
    assert_eq!(
        c.account_key(),
        &key(n(&want["account_key"])),
        "{at}: account key"
    );
    assert_eq!(
        c.recovery(),
        &key(n(&want["recovery"])),
        "{at}: recovery key"
    );
    assert_eq!(
        c.held().body.version,
        n(&want["held_version"]),
        "{at}: held version"
    );
    assert_eq!(
        c.rec_issued(),
        n(&want["rec_issued"]),
        "{at}: recorded issued"
    );
    assert_eq!(
        c.received_at(),
        n(&want["received_at"]),
        "{at}: received at"
    );
    let status = match c.status() {
        Status::Ok => "ok",
        Status::Held => "held",
    };
    assert_eq!(status, want["status"].as_str().unwrap(), "{at}: status");
    let pending = c.pending().map(|l| l.body.version);
    assert_eq!(pending, want["pending_version"].as_u64(), "{at}: pending");
    for probe in want["talks"].as_array().unwrap() {
        let clk = n(&probe["clock"]);
        let got: Vec<u64> = DEVICES
            .iter()
            .copied()
            .filter(|&d| c.talks_with(clk, &ident(d)))
            .collect();
        let want: Vec<u64> = probe["devices"].as_array().unwrap().iter().map(n).collect();
        assert_eq!(got, want, "{at}: talks at {clk}");
    }
}

fn run_event(c: &mut Contact, e: &Value) -> String {
    let clk = n(&e["clock"]);
    let Some(l) = list(&e["list"]) else {
        // The model refuses a version above 2^64 - 1; here it cannot be
        // represented at all, so the contact cannot see it.
        return "versionOutOfRange".into();
    };
    let r = match e["event"].as_str().unwrap() {
        "list" => {
            let rot = (!e["rotate"].is_null()).then(|| sig(&e["rotate"]));
            c.accept_list(l, rot.as_ref().map(|s| &s[..]), clk)
        }
        "handover" => {
            let h = &e["handover"];
            let h = Handover {
                body: handover_body(&h["body"]),
                acc_sig: sig(&h["acc_sig"]),
                rec_sig: sig(&h["rec_sig"]),
            };
            c.accept_handover(l, &h, clk)
        }
        "recover" => {
            let r = &e["recover"];
            let r = Recover {
                body: recover_body(&r["body"]),
                sig: sig(&r["sig"]),
            };
            c.accept_recover(l, &r, clk)
        }
        "check" => c.check(l, clk),
        k => panic!("event {k}"),
    };
    match r {
        Ok(()) => "accepted".into(),
        Err(r) => refusal_name(r).into(),
    }
}

#[test]
fn every_model_trace_replays_exactly() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/contact-v1.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(doc["format"], "contact-v1");
    assert_eq!(n(&doc["lapse_minutes"]), tacenta_devicelist::LAPSE_MINUTES);
    let traces = doc["traces"].as_array().unwrap();
    assert!(traces.len() >= 10);
    let mut events = 0;
    let mut refusals = std::collections::BTreeSet::new();
    for t in traces {
        let name = t["name"].as_str().unwrap();
        let start = &t["start"];
        let mut c = Contact::of_check(list(&start["check"]).unwrap(), n(&start["clock"]))
            .unwrap_or_else(|r| panic!("{name}: start refused: {r:?}"));
        expect_contact(&c, &start["contact"], &format!("{name}, start"));
        for (i, e) in t["events"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name}, event {i}");
            let before = c.clone();
            let got = run_event(&mut c, &e["input"]);
            assert_eq!(got, e["result"].as_str().unwrap(), "{at}: result");
            if got != "accepted" {
                assert_eq!(c, before, "{at}: a refusal changed the contact");
                refusals.insert(got);
            }
            expect_contact(&c, &e["after"], &at);
            events += 1;
        }
        expect_contact(&c, &t["final"], &format!("{name}, final"));
    }
    assert!(events >= 25, "{events} events");
    // Every refusal a contact can give is exercised by some trace.
    for r in [
        "otherAccount",
        "badShape",
        "versionOutOfRange",
        "staleVersion",
        "badListSignature",
        "badRotate",
        "unknownKey",
        "badRecover",
        "handoverUnchecked",
        "badHandover",
        "recoveryChanged",
    ] {
        assert!(refusals.contains(r), "no trace refuses with {r}");
    }
}
