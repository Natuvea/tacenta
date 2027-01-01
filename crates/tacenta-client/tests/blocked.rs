//! Blocking a checked person (decision 0176), against the in-process
//! server: nothing of theirs is shown on either device, nothing goes to
//! them, and nothing tells them so.

use std::sync::Arc;

use tacenta_client::{DefaultClient, Error, ErrorKind, RestoreOutcome};
use tacenta_relay::Response;

mod world;
use world::*;

fn kind<T>(answer: Result<T, Error>) -> Option<ErrorKind> {
    answer.err().map(|e| e.kind())
}

/// Whom `who` lists, and whether each is blocked.
fn listed(who: &DefaultClient) -> Vec<(String, bool)> {
    who.checked()
        .into_iter()
        .map(|c| (c.user, c.blocked))
        .collect()
}

/// What a blocked person sends is not shown, not reported, and gets no
/// receipt: they see what they would see if the phone were off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_person_is_not_heard_and_not_told() {
    let mut w = World::new().await;
    w.phone.set_blocked(BOB, true).unwrap();
    assert_eq!(listed(&w.phone), [(BOB.to_owned(), true)]);
    // The computer hears of it.
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert_eq!(listed(&w.computer), []);
    w.bob.tap.forget();

    w.bob.send(&alice_at(), b"are you there").await.unwrap();
    for _ in 0..3 {
        assert!(read(&mut w.phone).await.is_empty());
        assert!(read(&mut w.computer).await.is_empty());
        assert!(read(&mut w.bob).await.is_empty());
    }
    assert!(missing(&mut w.phone).is_empty() && missing(&mut w.computer).is_empty());
    assert_eq!(w.bob.delivered(), [], "a receipt told Bob");
    assert!(w.bob.unconfirmed_sends() > 0);
}

/// Nothing goes to them from either device, however it is asked for, and
/// only the phone can block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_goes_to_a_blocked_person() {
    let mut w = World::new().await;
    assert_eq!(
        kind(w.computer.set_blocked(BOB, true)),
        Some(ErrorKind::NeedsPhone)
    );
    // One is on its way when they are blocked, from each device.
    w.phone.send(&bob_at(), b"never mind").await.unwrap();
    w.computer.send(&bob_at(), b"never mind").await.unwrap();
    w.phone.set_blocked(BOB, true).unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert_eq!(w.phone.unconfirmed_sends(), 0);
    assert_eq!(w.computer.unconfirmed_sends(), 0);
    w.phone.tap.forget();
    w.computer.tap.forget();

    assert_eq!(
        kind(w.phone.send(&bob_at(), b"hi").await),
        Some(ErrorKind::InvalidArgument)
    );
    assert_eq!(
        kind(w.computer.send(&bob_at(), b"hi").await),
        Some(ErrorKind::NotChecked)
    );
    assert_eq!(
        kind(w.phone.start_call_check(BOB).await),
        Some(ErrorKind::InvalidArgument)
    );
    let code = w.bob.verify_code().unwrap();
    assert_eq!(
        kind(w.phone.check_by_scan(&code, BOB)),
        Some(ErrorKind::InvalidArgument)
    );
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert!(w.phone.tap.sent_to(&bob_at()).is_empty());
    assert!(w.computer.tap.sent_to(&bob_at()).is_empty());
}

/// Blocked stays blocked when the app starts again, and unblocked is as
/// before, on both devices, with no new scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_is_kept_and_it_can_be_undone() {
    let mut w = World::new().await;
    w.phone.set_blocked(BOB, true).unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    let state = w.phone.export_state_sealed().await.unwrap();
    w.phone = w.phone.restart(&state, w.clock).await;
    assert_eq!(listed(&w.phone), [(BOB.to_owned(), true)]);
    w.bob.send(&alice_at(), b"lost").await.unwrap();
    assert!(read(&mut w.phone).await.is_empty());

    w.phone.set_blocked(BOB, false).unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert_eq!(listed(&w.phone), [(BOB.to_owned(), false)]);
    assert_eq!(listed(&w.computer), [(BOB.to_owned(), false)]);
    w.phone.send(&bob_at(), b"back").await.unwrap();
    w.computer.send(&bob_at(), b"here too").await.unwrap();
    let got = texts(&w.bob_reads().await);
    assert!(
        got.contains(&"back".into()) && got.contains(&"here too".into()),
        "{got:?}"
    );
    let id = w.bob.send(&alice_at(), b"good").await.unwrap();
    assert!(texts(&read(&mut w.phone).await).contains(&"good".into()));
    assert!(texts(&read(&mut w.computer).await).contains(&"good".into()));
    let _ = read(&mut w.bob).await;
    assert!(w.bob.delivered().iter().any(|(_, d)| *d == id));
}

/// Blocking someone else changes nothing for a friend, and someone nobody
/// checked cannot be blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_person_named_is_blocked() {
    let mut w = World::new().await;
    let mut carol = Dev::new(&w.run, "carol", 1).await;
    sign_up(&mut carol, 3, w.clock).await;
    assert_eq!(
        kind(w.phone.set_blocked("acme/carol", true)),
        Some(ErrorKind::NotChecked)
    );
    let code = carol.verify_code().unwrap();
    w.phone.check_by_scan(&code, "acme/carol").unwrap();
    w.phone.set_blocked("acme/carol", true).unwrap();
    w.bob.send(&alice_at(), b"still me").await.unwrap();
    assert_eq!(texts(&read(&mut w.phone).await), ["still me"]);
}

/// A new phone does not take a blocked person along: there they are as
/// someone nobody checked, and so still not heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_phone_does_not_hear_them_either() {
    let mut w = World::unlinked().await;
    w.phone.set_blocked(BOB, true).unwrap();
    let mut new = w.move_alice().await;
    assert_eq!(listed(&new), []);
    let _ = w.bob.send(&alice_at(), b"hello?").await;
    assert!(read(&mut new).await.is_empty());
}

/// A person removed is as one nobody checked, on both devices, blocked or
/// not, until they check each other again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_person_is_gone_until_checked_again() {
    for blocked in [false, true] {
        let mut w = World::new().await;
        assert_eq!(
            kind(w.computer.forget_contact(BOB)),
            Some(ErrorKind::NeedsPhone)
        );
        w.phone.set_blocked(BOB, blocked).unwrap();
        w.phone.forget_contact(BOB).unwrap();
        w.phone.forget_contact(BOB).unwrap();
        settle(&mut [&mut w.phone, &mut w.computer]).await;
        for d in [&mut w.phone, &mut w.computer] {
            assert_eq!(listed(d), []);
            assert_eq!(
                kind(d.send(&bob_at(), b"hi").await),
                Some(ErrorKind::NotChecked)
            );
        }
        let state = w.phone.export_state_sealed().await.unwrap();
        w.phone = w.phone.restart(&state, w.clock).await;
        w.bob.send(&alice_at(), b"hello?").await.unwrap();
        assert!(read(&mut w.phone).await.is_empty());
        assert!(read(&mut w.computer).await.is_empty());
        assert_eq!(w.bob.delivered(), []);

        let code = w.bob.verify_code().unwrap();
        w.phone.check_by_scan(&code, BOB).unwrap();
        settle(&mut [&mut w.phone, &mut w.computer]).await;
        assert_eq!(listed(&w.phone), [(BOB.to_owned(), false)]);
        w.phone.send(&bob_at(), b"again").await.unwrap();
        assert!(texts(&w.bob_reads().await).contains(&"again".into()));
        w.bob.send(&alice_at(), b"good").await.unwrap();
        assert!(texts(&read(&mut w.phone).await).contains(&"good".into()));
        assert!(texts(&read(&mut w.computer).await).contains(&"good".into()));
    }
}

/// An alert about a blocked person waits until they are unblocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alert_about_a_blocked_person_waits() {
    let mut w = World::unlinked().await;
    w.bob.set_blocked(ALICE, true).unwrap();
    link(&mut w.phone, &mut w.computer, 1).await;
    w.phone.send(&bob_at(), b"hello").await.unwrap();
    assert!(read(&mut w.bob).await.is_empty());
    assert!(w.bob.alerts().is_empty());
    w.bob.set_blocked(ALICE, false).unwrap();
    let _ = read(&mut w.bob).await;
    assert_eq!(w.bob.alerts().len(), 1);
}

/// The server keeps back the friends the phone sent, and gives them to the
/// computer after the block: older ones are not taken, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_friends_do_not_bring_a_blocked_person_back() {
    for moves in [false, true] {
        let mut w = World::new().await;
        let at = w.computer_at();
        // A phone started again sends them anew.
        let state = w.phone.export_state_sealed().await.unwrap();
        w.phone = w.phone.restart(&state, w.clock).await;
        w.phone.tap.answer(&at, Response::Ok);
        let _ = read(&mut w.phone).await;
        let kept_back = w.phone.tap.sent_to(&at);
        assert!(!kept_back.is_empty());
        w.phone.tap.pass();

        if moves {
            // A new phone numbers its records from the start: far below the
            // old one's, which the computer has let go by then.
            for on in [true, false, true, false, true, false, true] {
                for _ in 0..10 {
                    w.phone.set_blocked(BOB, !on).unwrap();
                    w.phone.set_blocked(BOB, on).unwrap();
                }
                settle(&mut [&mut w.phone, &mut w.computer]).await;
            }
            let mut new = w.move_alice().await;
            w.computer.set_contact_clock(Some(w.clock + 60));
            settle(&mut [&mut new, &mut w.computer]).await;
            let code = w.bob.verify_code().unwrap();
            new.check_by_scan(&code, BOB).unwrap();
            settle(&mut [&mut new, &mut w.computer]).await;
            assert_eq!(listed(&w.computer), [(BOB.to_owned(), false)]);
            continue;
        }
        w.phone.set_blocked(BOB, true).unwrap();
        settle(&mut [&mut w.phone, &mut w.computer]).await;
        assert_eq!(listed(&w.computer), []);
        let state = w.computer.export_state_sealed().await.unwrap();
        w.computer = w.computer.restart(&state, w.clock).await;
        made_up_polls(&mut w.computer).await;
        for old in kept_back {
            w.computer.tap.state.lock().unwrap().inject = stored(&alice_at(), old);
            let _ = read(&mut w.computer).await;
        }
        assert_eq!(listed(&w.computer), []);
        w.bob.send(&alice_at(), b"back?").await.unwrap();
        assert!(read(&mut w.computer).await.is_empty());
        // A newer list is still taken.
        w.phone.set_blocked(BOB, false).unwrap();
        settle(&mut [&mut w.phone, &mut w.computer]).await;
        assert_eq!(listed(&w.computer), [(BOB.to_owned(), false)]);
    }
}

/// What was handed over last stays in the saved state until the next poll:
/// an app started from it does not show the message of someone let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_does_not_hand_over_their_last_message_again() {
    for remove in [false, true] {
        let mut w = World::unlinked().await;
        let disk = Arc::new(Disk::default());
        w.phone.set_state_sink(disk.clone()).await.unwrap();
        w.bob.send(&alice_at(), b"secret").await.unwrap();
        assert_eq!(texts(&poll(&mut w.phone).await), ["secret"]);
        if remove {
            w.phone.forget_contact(BOB).unwrap();
        } else {
            w.phone.set_blocked(BOB, true).unwrap();
        }
        w.phone.save_now().await.unwrap();
        w.phone = w.phone.restart(&disk.read(), w.clock).await;
        assert!(read(&mut w.phone).await.is_empty(), "{remove}");
    }
}

/// The computer drops an alert about someone the phone let go. A copy still
/// on its way to the phone then is no loss to tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_more_is_said_about_a_person_let_go() {
    let mut w = World::new().await;
    // Bob's new computer is an alert on both of Alice's devices.
    let mut bobs = Dev::new(&w.run, "bob", 2).await;
    bobs.set_contact_clock(Some(w.clock));
    link(&mut w.bob, &mut bobs, 2).await;
    w.bob.send(&alice_at(), b"look").await.unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert_eq!((w.phone.alerts().len(), w.computer.alerts().len()), (1, 1));
    w.computer.send(&bob_at(), b"bye").await.unwrap();
    w.phone.forget_contact(BOB).unwrap();
    for _ in 0..3 {
        let _ = poll(&mut w.computer).await;
        let _ = poll(&mut w.phone).await;
        assert!(missing(&mut w.phone).is_empty());
    }
    assert_eq!((w.phone.alerts().len(), w.computer.alerts().len()), (0, 0));
}

/// A phone started from an older copy of its state still has its next block
/// reach the computer, which took much from it since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_after_an_older_copy_reaches_the_computer() {
    let mut w = World::new().await;
    let copy = w.phone.export_state_sealed().await.unwrap();
    for _ in 0..6 {
        for on in [true, false] {
            w.phone.set_blocked(BOB, on).unwrap();
            settle(&mut [&mut w.phone, &mut w.computer]).await;
        }
    }
    assert_eq!(listed(&w.computer), [(BOB.to_owned(), false)]);
    w.phone = w.phone.restart(&copy, w.clock).await;
    assert_eq!(w.phone.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    w.phone.set_blocked(BOB, true).unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert_eq!(listed(&w.computer), []);
    w.phone.set_blocked(BOB, false).unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert_eq!(listed(&w.computer), [(BOB.to_owned(), false)]);
}
