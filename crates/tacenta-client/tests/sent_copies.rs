//! Copies of sent messages (decision 0162), against the in-process server:
//! what a person sends from one of their two devices appears on the other,
//! once, for the right friend, and nobody else can put anything there.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tacenta_client::{
    ComputerState, DefaultClient, DeviceAddr, FrameTamper, MAX_MESSAGE_BYTES, RestoreOutcome,
    SecureStore, StateSink,
};
use tacenta_devicelist::deployment_id;
use tacenta_relay::{Envelope, Response, StoredMessage};

mod world;
use world::*;

const DAY: u64 = 24 * 60;

/// A frame as a copy's sender makes it.
fn copy_frame(run: u8, number: u64, id: [u8; 16], user: &str, text: &[u8]) -> Vec<u8> {
    let mut f = b"\x00tacenta-frame\x00\x01\x04".to_vec();
    f.extend_from_slice(&[run; 8]);
    f.extend_from_slice(&number.to_be_bytes());
    f.extend_from_slice(&id);
    f.push(user.len() as u8);
    f.extend_from_slice(user.as_bytes());
    f.extend_from_slice(text);
    f
}

// ---- The tests, numbered as in the design.

/// 1 and 5. Both ways: once, for the right friend, with the text and the id
/// `send` gave. Only the friend's receipt says "delivered".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_one_device_sends_appears_on_the_other_once() {
    let mut w = World::new().await;
    let bob = bob_at();
    let id = w.phone.send(&bob, b"from the phone").await.unwrap();
    let got = read(&mut w.phone).await;
    assert!(got.is_empty(), "{got:?}");
    let got = read(&mut w.computer).await;
    assert_eq!(got, [Got::copy(&w.phone, BOB, b"from the phone", &id)]);
    // The computer's receipt alone is no delivery to Bob.
    let _ = read(&mut w.phone).await;
    assert_eq!(w.phone.delivered(), []);
    assert_eq!(texts(&w.bob_reads().await), ["from the phone"]);
    assert_eq!(w.phone.delivered(), [(bob.clone(), id)]);

    let id = w.computer.send(&bob, b"from the computer").await.unwrap();
    let _ = read(&mut w.computer).await;
    let got = read(&mut w.phone).await;
    assert_eq!(
        got,
        [Got::copy(&w.computer, BOB, b"from the computer", &id)]
    );
    assert_eq!(texts(&read(&mut w.bob).await), ["from the computer"]);
    // Nothing is copied that is not to a friend, or without another device.
    w.bob.send(&alice_at(), b"hi").await.unwrap();
    assert!(w.bob.waiting_copies().is_empty());
    assert!(missing(&mut w.phone).is_empty() && missing(&mut w.computer).is_empty());
}

/// 2. A friend's frame that says "you sent this": nothing shown, and no
/// answer to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_cannot_put_words_in_your_mouth() {
    let mut w = World::new().await;
    let alice = alice_at();
    let frame = copy_frame(1, 1, [7; 16], BOB, b"I owe Bob money");
    w.bob.send_frame_for_tests(&alice, &frame).await.unwrap();
    let got = read(&mut w.phone).await;
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(w.phone.tap.sent_to(&bob_at()).len(), 0, "no receipt");
    assert!(missing(&mut w.phone).is_empty(), "and nothing is missing");
    // It did arrive: Bob's next message does.
    w.bob.send(&alice, b"hi").await.unwrap();
    assert_eq!(texts(&read(&mut w.phone).await), ["hi"]);
}

/// 4. A copy that names someone not checked here, or this account itself:
/// not shown, and told once that something is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_for_someone_not_checked_here_is_not_shown() {
    let mut w = World::new().await;
    let at = w.computer_at();
    for (n, user) in [(1, "acme/carol"), (2, "acme/carol"), (3, ALICE)] {
        let frame = copy_frame(1, n, [n as u8; 16], user, b"never said");
        w.phone.send_frame_for_tests(&at, &frame).await.unwrap();
    }
    let got = read(&mut w.computer).await;
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(missing(&mut w.computer), [ALICE]);
}

/// 6. The phone stops right after its save, or just after Bob's message
/// went. Started again, Bob and the computer each get it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_after_the_save_loses_neither_the_message_nor_its_copy() {
    for reached_bob in [true, false] {
        let mut w = World::new().await;
        let (bob, at) = (bob_at(), w.computer_at());
        let disk = Arc::new(Disk::default());
        w.phone.set_state_sink(disk.clone()).await.unwrap();
        if !reached_bob {
            w.phone.tap.answer(&bob, Response::Ok);
        }
        let id = w.phone.send(&bob, b"once").await.unwrap();
        let saved = disk.read();
        w.phone.tap.pass();
        assert_eq!(w.phone.tap.sent_to(&at).len(), 0, "the copy had not gone");
        w.phone = w.phone.restart(&saved, w.clock).await;
        assert_eq!(w.phone.restore_outcome(), RestoreOutcome::Resumed);
        let _ = read(&mut w.phone).await;
        assert_eq!(texts(&read(&mut w.bob).await), ["once"], "{reached_bob}");
        let got = read(&mut w.computer).await;
        assert_eq!(got, [Got::copy(&w.phone, BOB, b"once", &id)]);
        // Stopped again before the next save: the copy goes a second time,
        // the same bytes, and is shown no second time.
        w.phone = w.phone.restart(&saved, w.clock).await;
        let _ = read(&mut w.phone).await;
        assert!(w.phone.tap.sent_to(&at).len() >= 2);
        assert!(read(&mut w.computer).await.is_empty());
        assert!(read(&mut w.bob).await.is_empty());
    }
}

/// 7. A send dropped part-way keeps the message and its copy, or neither,
/// wherever it is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_send_keeps_both_or_neither() {
    let mut w = World::new().await;
    let bob = bob_at();
    let mut kept = std::collections::BTreeSet::new();
    let mut last = 0;
    for polls in 1..40 {
        let ended = {
            let send = w.phone.send_saving(&bob, b"maybe", |_| async {
                for _ in 0..3 {
                    tokio::task::yield_now().await;
                }
                Ok(())
            });
            let mut send = std::pin::pin!(send);
            let mut left = polls;
            std::future::poll_fn(|cx| {
                left -= 1;
                match send.as_mut().poll(cx) {
                    std::task::Poll::Ready(sent) => std::task::Poll::Ready(sent.is_ok()),
                    _ if left == 0 => std::task::Poll::Ready(false),
                    _ => std::task::Poll::Pending,
                }
            })
            .await
        };
        let now = (w.phone.unconfirmed_sends(), w.phone.waiting_copies().len());
        assert_eq!(now.0, now.1, "after {polls} polls");
        kept.insert(now.0 - last);
        last = now.0;
        if ended {
            break;
        }
    }
    assert!(kept.contains(&1), "some were kept: {kept:?}");
}

/// 8. The server refuses every device: no copy, also after a restart, and
/// the computer is not told that anything is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_nobody_got_leaves_no_copy() {
    let mut w = World::new().await;
    let bob = bob_at();
    let disk = Arc::new(Disk::default());
    w.phone.set_state_sink(disk.clone()).await.unwrap();
    let (first, second) = (b"first", b"second");
    w.phone.send(&bob, first).await.unwrap();
    let _ = read(&mut w.phone).await;
    w.phone.tap.answer(&bob, Response::QueueFull);
    assert!(w.phone.send(&bob, b"refused").await.is_err());
    assert!(w.phone.waiting_copies().is_empty());
    w.phone.tap.pass();
    w.phone = w.phone.restart(&disk.read(), w.clock).await;
    assert!(w.phone.waiting_copies().is_empty());
    let id = w.phone.send(&bob, second).await.unwrap();
    let _ = read(&mut w.phone).await;
    let got = read(&mut w.computer).await;
    assert_eq!(texts(&got), ["first", "second"]);
    assert_eq!(got[1].id, id);
    assert!(missing(&mut w.computer).is_empty(), "no false gap");
}

/// 9. The server refuses Bob's phone and takes his computer's: one copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_copy_when_only_the_second_device_takes_the_message() {
    let mut w = World::new().await;
    let mut laptop = Dev::new(&w.run, "bob", 0).await;
    laptop.set_contact_clock(Some(w.clock));
    link(&mut w.bob, &mut laptop, 2).await;
    w.bob.send(&alice_at(), b"I have a laptop").await.unwrap();
    settle(&mut [&mut w.phone, &mut w.computer, &mut w.bob, &mut laptop]).await;
    let bob = bob_at();
    w.phone.tap.answer(&bob, Response::UnknownRecipient);
    w.phone.tap.forget();
    let id = w.phone.send(&bob, b"hi").await.unwrap();
    assert_eq!(w.phone.tap.sent_to(&bob).len(), 1, "the phone was tried");
    assert_eq!(w.phone.waiting_copies().len(), 1);
    w.phone.tap.pass();
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut laptop).await), ["hi"]);
    let got = read(&mut w.computer).await;
    assert_eq!(got, [Got::copy(&w.phone, BOB, b"hi", &id)]);
    assert!(missing(&mut w.computer).is_empty());
}

/// 10 and 25. A copy that cannot be made, for want of room, does not stop
/// the message, and the computer learns that one is missing. With no session
/// yet the copy waits for one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_that_cannot_be_made_does_not_stop_the_message() {
    let mut w = World::new().await;
    let bob = bob_at();
    // Four megabytes hold four of these.
    let big = vec![b'x'; 600 * 1024];
    for i in 0..5 {
        w.phone.send(&bob, &big).await.unwrap();
        assert_eq!(w.phone.waiting_copies().len(), (i + 1).min(4));
        let _ = read(&mut w.bob).await;
    }
    let _ = read(&mut w.phone).await;
    assert_eq!(read(&mut w.computer).await.len(), 4);
    assert!(missing(&mut w.computer).is_empty(), "nothing told it yet");
    w.phone.send(&bob, b"small").await.unwrap();
    // The very largest message has no room for what a copy adds.
    let largest = vec![b'y'; MAX_MESSAGE_BYTES];
    w.phone.send(&bob, &largest).await.unwrap();
    assert_eq!(w.phone.waiting_copies().len(), 1);
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.computer).await), ["small"]);
    assert_eq!(missing(&mut w.computer), [ALICE], "told once");

    // Sent before the friends' records reached the computer, which open the
    // session: it waits, and is shown once they did.
    let mut w = World::unlinked().await;
    w.phone.tamper_frames(FrameTamper {
        refuse_records: 1,
        ..FrameTamper::default()
    });
    link(&mut w.phone, &mut w.computer, 1).await;
    let early = w.phone.send(&bob_at(), b"early").await.unwrap();
    assert_eq!(w.phone.waiting_copies().len(), 1);
    assert_eq!(texts(&w.bob_reads().await), ["early"]);
    for _ in 0..12 {
        poll(&mut w.phone).await;
    }
    let later = w.phone.send(&bob_at(), b"later").await.unwrap();
    let _ = read(&mut w.phone).await;
    assert_eq!(
        read(&mut w.computer).await,
        [
            Got::copy(&w.phone, BOB, b"early", &early),
            Got::copy(&w.phone, BOB, b"later", &later)
        ]
    );
    assert!(missing(&mut w.computer).is_empty());
}

/// 11. Copies wait and the app starts: what a friend wrote is handed over
/// before any of them goes, and then they go a few at a time, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_arrived_comes_before_the_copies() {
    let mut w = World::new().await;
    let (bob, at) = (bob_at(), w.computer_at());
    for i in 0..40 {
        let text = format!("{i}");
        w.phone.send(&bob, text.as_bytes()).await.unwrap();
    }
    let copies = w.phone.waiting_copies();
    assert_eq!(copies.len(), 40);
    let saved = w.phone.export_state_sealed().await.unwrap();
    w.phone = w.phone.restart(&saved, w.clock).await;
    w.bob.send(&alice_at(), b"are you there?").await.unwrap();
    w.phone.tap.forget();
    let gone = |tap: &Tap| {
        let sent = tap.sent_to(&at);
        let sent: Vec<_> = sent.into_iter().filter(|c| copies.contains(c)).collect();
        assert_eq!(sent, copies[..sent.len()], "in order");
        sent.len()
    };
    assert_eq!(texts(&poll(&mut w.phone).await), ["are you there?"]);
    assert_eq!(gone(&w.phone.tap), 0);
    for n in [16, 32, 40] {
        poll(&mut w.phone).await;
        assert_eq!(gone(&w.phone.tap), n);
    }
    let mut want = vec!["are you there?".to_owned()];
    want.extend((0..40).map(|i| i.to_string()));
    assert_eq!(texts(&read(&mut w.computer).await), want);
}

/// 12. The computer's queue is full 12 times: the same bytes wait, in
/// order, the 2-second timer stops after 10, and room lets them go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_queue_holds_the_copies_in_order() {
    let mut w = World::new().await;
    let (bob, at) = (bob_at(), w.computer_at());
    w.phone.send(&bob, b"one").await.unwrap();
    w.phone.send(&bob, b"two").await.unwrap();
    let copies = w.phone.waiting_copies();
    w.phone.tap.answer(&at, Response::QueueFull);
    poll(&mut w.phone).await;
    w.bob_reads().await;
    assert_eq!(w.phone.unconfirmed_sends(), 0);
    assert!(w.phone.resends_wait(), "copies wait to go");
    let mut timer_stopped_after = 0;
    for _ in 0..6000 {
        let tries = w.phone.tap.sent_to(&at).len();
        if !w.phone.resends_wait() && timer_stopped_after == 0 {
            timer_stopped_after = tries;
        }
        if tries == 12 {
            break;
        }
        poll(&mut w.phone).await;
    }
    assert_eq!(timer_stopped_after, 10);
    assert_eq!(
        w.phone.tap.sent_to(&at),
        vec![copies[0].clone(); 12],
        "the first, unchanged, and nothing past it"
    );
    w.phone.tap.pass();
    w.phone.tap.forget();
    for _ in 0..600 {
        poll(&mut w.phone).await;
    }
    assert_eq!(w.phone.tap.sent_to(&at), copies);
    assert_eq!(texts(&read(&mut w.computer).await), ["one", "two"]);
}

/// 13. The connection ends as a copy goes: the poll still succeeds, and the
/// next one sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_does_not_fail_for_a_copy() {
    let mut w = World::new().await;
    let at = w.computer_at();
    w.phone.send(&bob_at(), b"hi").await.unwrap();
    let cut = at.clone();
    w.phone.tap.rule(move |to, _| match *to == cut {
        true => Act::Cut,
        false => Act::Pass,
    });
    let polled = w.phone.drain().await;
    assert!(polled.is_ok(), "{polled:?}");
    assert_eq!(w.phone.tap.sent_to(&at).len(), 1, "it was tried");
    assert_eq!(w.phone.waiting_copies().len(), 1);
    w.phone.tap.pass();
    poll(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.computer).await), ["hi"]);
}

/// 14. The app is closed right after a send: the copy went first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_right_after_a_send_sends_the_copy() {
    let mut w = World::new().await;
    w.phone.send(&bob_at(), b"bye").await.unwrap();
    w.phone.close_relay().await;
    assert_eq!(texts(&read(&mut w.computer).await), ["bye"]);
    // A server that does not answer holds the close up for two seconds only.
    let silent = w.computer_at();
    w.phone.tap.rule(move |to, _| match *to == silent {
        true => Act::Silent,
        false => Act::Pass,
    });
    w.phone.send(&bob_at(), b"bye again").await.unwrap();
    tokio::time::timeout(Duration::from_secs(4), w.phone.close_relay())
        .await
        .expect("closed all the same");
}

/// 19. Copies wait for a computer that is then removed, that lapses, or
/// whose session a restore dropped: nothing more goes to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_do_not_go_to_a_device_that_is_gone() {
    // Removed.
    let mut w = World::new().await;
    let (bob, at) = (bob_at(), w.computer_at());
    w.phone.send(&bob, b"one").await.unwrap();
    w.phone.remove_computer(&chip(1)).await.unwrap();
    w.phone.tap.forget();
    w.phone.send(&bob, b"two").await.unwrap();
    let _ = read(&mut w.phone).await;
    assert!(w.phone.tap.sent_to(&at).is_empty());
    assert!(w.phone.waiting_copies().is_empty());

    // Lapsed: 14 days after the list.
    let mut w = World::new().await;
    let (bob, at) = (bob_at(), w.computer_at());
    w.phone.send(&bob, b"one").await.unwrap();
    assert_eq!(w.phone.waiting_copies().len(), 1);
    w.phone.set_contact_clock(Some(w.clock + 14 * DAY));
    w.phone.tap.forget();
    let _ = read(&mut w.phone).await;
    assert!(w.phone.tap.sent_to(&at).is_empty());
    assert!(w.phone.waiting_copies().is_empty());
    // Nor is one kept for it, for as long as nobody keeps it signed in.
    w.phone.send(&bob, b"two").await.unwrap();
    assert!(w.phone.waiting_copies().is_empty());

    // The account moved to another phone: what waits for the old one stays
    // here, and the new one gets what is sent after.
    let mut w = World::new().await;
    w.computer.send(&bob, b"one").await.unwrap();
    let mut new = w.move_alice().await;
    w.computer.set_contact_clock(Some(w.clock + 1));
    w.computer.tap.forget();
    let _ = read(&mut w.computer).await;
    assert_eq!(w.computer.own_list(), new.own_list(), "it follows");
    assert!(w.computer.tap.sent_to(&alice_at()).is_empty());
    assert!(w.computer.waiting_copies().is_empty());
    settle(&mut [&mut new, &mut w.computer]).await;
    let id = w.computer.send(&bob, b"two").await.unwrap();
    let _ = read(&mut w.computer).await;
    let got = read(&mut new).await;
    assert_eq!(got, [Got::copy(&w.computer, BOB, b"two", &id)]);
}

/// 19. A phone started from an older state drops its sessions. What waited
/// then goes only once there is a session with the same computer again,
/// and is shown there once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_that_drops_the_sessions_sends_copies_to_the_same_computer_only() {
    let mut w = World::new().await;
    let bob = bob_at();
    w.phone.send(&bob, b"one").await.unwrap();
    let old = w.phone.export_state_sealed().await.unwrap();
    w.phone.send(&bob, b"two").await.unwrap();
    w.phone = w.phone.restart(&old, w.clock).await;
    assert_eq!(w.phone.restore_outcome(), RestoreOutcome::SessionsDiscarded);
    // Its first poll, without the records that would open a session.
    w.phone.tamper_frames(FrameTamper {
        refuse_records: 1,
        ..FrameTamper::default()
    });
    w.phone.tap.forget();
    poll(&mut w.phone).await;
    assert!(w.phone.tap.sent_to(&w.computer_at()).is_empty());
    for _ in 0..12 {
        poll(&mut w.phone).await;
    }
    assert_eq!(texts(&read(&mut w.computer).await), ["one"]);
}

/// 20. The account moved to a new phone, the old one lost, and the app on
/// the computer never asks: a minute of polling signs it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_signs_out_by_polling_alone() {
    let mut w = World::new().await;
    w.computer.send(&bob_at(), b"waits").await.unwrap();
    assert_eq!(w.computer.waiting_copies().len(), 1);
    let (mut new, card) = w.bound_by_words("alice", &w.alices_words).await;
    new.recover_here(deployment_id("test.example"), &card, &chip(9))
        .await
        .unwrap();
    w.computer.set_contact_clock(Some(w.clock + 1));
    w.computer.tap.forget();
    let _ = read(&mut w.computer).await;
    assert_eq!(w.computer.computer_state(), Some(ComputerState::Removed));
    assert!(w.computer.waiting_copies().is_empty());
    let sent = w.computer.tap.sent_to(&alice_at());
    assert!(sent.is_empty(), "nothing to a phone it cannot be sure of");
}

/// 21. The server hides everything: the computer's copies stop on day 13.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computers_copies_stop_on_day_13() {
    let mut w = World::new().await;
    let alice = alice_at();
    w.computer.send(&bob_at(), b"waits").await.unwrap();
    // Dated the start of the day the computer was linked.
    let listed = w.computer.own_list().unwrap().body.issued;
    w.computer.set_contact_clock(Some(listed + 13 * DAY));
    let _ = read(&mut w.computer).await;
    assert!(w.computer.tap.sent_to(&alice).is_empty());
    assert!(!w.computer.resends_wait() || w.computer.unconfirmed_sends() > 0);
    // The minute before, it goes.
    w.computer.set_contact_clock(Some(listed + 13 * DAY - 1));
    let _ = read(&mut w.computer).await;
    assert_eq!(w.computer.tap.sent_to(&alice).len(), 1);
}

/// 22. The computer starts from an old state, so its sessions are gone, and
/// only the phone writes: the computer says at once that something could not
/// be read, opens a new one, and later copies appear.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_that_lost_its_session_gets_copies_again() {
    let mut w = World::new().await;
    let bob = bob_at();
    let old = w.computer.export_state_sealed().await.unwrap();
    w.computer
        .send(&bob, b"moves the counter on")
        .await
        .unwrap();
    w.computer = w.computer.restart(&old, w.clock).await;
    assert_eq!(
        w.computer.restore_outcome(),
        RestoreOutcome::SessionsDiscarded
    );
    w.phone.send(&bob, b"lost").await.unwrap();
    let _ = read(&mut w.phone).await;
    assert!(read(&mut w.computer).await.is_empty(), "it cannot be read");
    assert_eq!(missing(&mut w.computer), [ALICE], "and that is told");
    // The computer's new session reaches the phone.
    let _ = read(&mut w.phone).await;
    let id = w.phone.send(&bob, b"found").await.unwrap();
    let _ = read(&mut w.phone).await;
    let got = read(&mut w.computer).await;
    assert_eq!(got, [Got::copy(&w.phone, BOB, b"found", &id)]);
    assert_eq!(missing(&mut w.computer), [ALICE]);
}

/// 23. A server says "taken" and drops more copies than a session can skip.
/// Once it is honest again, copies and the phone's records go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_go_on_after_more_were_dropped_than_a_session_can_skip() {
    let mut w = World::new().await;
    let (bob, at) = (bob_at(), w.computer_at());
    w.phone.tap.answer(&at, Response::Ok);
    for i in 0..1100 {
        w.phone.send(&bob, b"dropped").await.unwrap();
        poll(&mut w.phone).await;
        if i % 100 == 99 {
            w.bob_reads().await;
        }
    }
    assert!(w.phone.tap.sent_to(&at).len() >= 1100);
    w.phone.tap.pass();
    w.phone.send(&bob, b"not readable").await.unwrap();
    settle(&mut [&mut w.phone]).await;
    assert!(read(&mut w.computer).await.is_empty());
    let _ = read(&mut w.phone).await;
    // The records, sent on the broken session too, come again as well.
    let mut carol = Dev::new(&w.run, "carol", 1).await;
    sign_up(&mut carol, 3, w.clock).await;
    w.phone
        .check_by_scan(&carol.verify_code().unwrap(), "acme/carol")
        .unwrap();
    let _ = read(&mut w.phone).await;
    w.phone.send(&bob, b"readable").await.unwrap();
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.computer).await), ["readable"]);
    assert!(w.computer.checked_users().contains(&"acme/carol".into()));
}

/// The records that went with a session the computer lost go again,
/// though nothing in them changed since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_records_go_again_after_a_lost_session() {
    let mut w = World::new().await;
    let old = w.computer.export_state_sealed().await.unwrap();
    w.computer
        .send(&bob_at(), b"moves the counter on")
        .await
        .unwrap();
    w.computer = w.computer.restart(&old, w.clock).await;
    let mut carol = Dev::new(&w.run, "carol", 1).await;
    sign_up(&mut carol, 3, w.clock).await;
    w.phone
        .check_by_scan(&carol.verify_code().unwrap(), "acme/carol")
        .unwrap();
    settle(&mut [&mut w.phone, &mut w.computer]).await;
    assert!(w.computer.checked_users().contains(&"acme/carol".into()));
}

/// 24. A server hands over 100 broken messages "from the phone": the
/// computer opens one new session an hour for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broken_messages_open_one_session_an_hour() {
    let mut w = World::new().await;
    let (alice, at) = (alice_at(), w.computer_at());
    // The tap makes up what a poll gives, which needs a relay that does
    // not seal.
    w.computer.tap.state.lock().unwrap().plain = true;
    w.computer.reconnect().await.unwrap();
    // A real copy, changed 100 ways.
    w.phone.send(&bob_at(), b"real").await.unwrap();
    w.phone.tap.answer(&at, Response::Ok);
    let _ = read(&mut w.phone).await;
    let real = w.phone.tap.sent_to(&at).pop().unwrap();
    let broken = |from: u8| -> Vec<StoredMessage> {
        (from..from + 50)
            .map(|i| {
                let mut payload = real.clone();
                *payload.last_mut().unwrap() ^= i;
                StoredMessage {
                    from: alice.clone(),
                    envelope: Envelope {
                        kind: tacenta_wire::Kind::Dm,
                        payload,
                    },
                }
            })
            .collect()
    };
    let inject = |tap: &Tap, m: Vec<StoredMessage>| tap.state.lock().unwrap().inject = m;
    w.computer.tap.forget();
    for from in [1, 51] {
        inject(&w.computer.tap, broken(from));
        assert!(read(&mut w.computer).await.is_empty());
    }
    assert_eq!(w.computer.tap.sent_to(&alice).len(), 1);
    w.computer.set_contact_clock(Some(w.clock + 60));
    inject(&w.computer.tap, broken(101));
    let _ = read(&mut w.computer).await;
    assert_eq!(w.computer.tap.sent_to(&alice).len(), 2);
}

/// 25. The server drops the second of three copies: told once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_copy_is_noticed() {
    let mut w = World::new().await;
    let (bob, at) = (bob_at(), w.computer_at());
    let mut n = 0;
    w.phone.tap.rule(move |to, _| {
        n += usize::from(*to == at);
        match *to == at && n == 2 {
            true => Act::Answer(Response::Ok),
            false => Act::Pass,
        }
    });
    for text in [b"one", b"two", b"six"] {
        w.phone.send(&bob, text).await.unwrap();
    }
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.computer).await), ["one", "six"]);
    assert_eq!(missing(&mut w.computer), [ALICE]);
}

/// 26. The computer's app stops before it stored a copy: started again, it
/// is handed over again, still as something this person sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_not_stored_is_handed_over_again_as_a_copy() {
    let mut w = World::new().await;
    let id = w.phone.send(&bob_at(), b"twice").await.unwrap();
    let _ = read(&mut w.phone).await;
    w.bob.send(&alice_at(), b"to alice").await.unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        got = poll(&mut w.computer).await;
    }
    let copy = Got::copy(&w.phone, BOB, b"twice", &id);
    assert_eq!(got[0], copy);
    assert_eq!(got[1].sent_to, None);
    let saved = w.computer.state_for_sink().await.unwrap();
    w.computer = w.computer.restart(&saved, w.clock).await;
    assert_eq!(read(&mut w.computer).await, got);
}

/// 28. A message and its copy change size at the same lengths, so the
/// server cannot tell from the sizes which of the two it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_and_its_copy_grow_together() {
    let mut w = World::new().await;
    for len in 150..260 {
        w.phone.send(&bob_at(), &vec![b'x'; len]).await.unwrap();
    }
    let steps = |sizes: Vec<usize>| -> Vec<usize> {
        let at = |i: &usize| sizes[*i] > sizes[*i - 1];
        (1..sizes.len()).filter(at).collect()
    };
    let copies = w.phone.waiting_copies().iter().map(Vec::len).collect();
    let copies = steps(copies);
    assert_eq!(copies.len(), 1, "one step in this range: {copies:?}");
    assert_eq!(steps(w.phone.outbox_sizes()), copies);
}

/// 29. Bob moved to a new phone and is held: what Alice types for him is
/// copied when it goes, not before, under the id she was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_for_a_held_friend_is_copied_when_it_goes() {
    let mut w = World::new().await;
    let (mut new, card) = w.bound_by_words("bob", &w.bobs_words).await;
    new.recover_here(deployment_id("test.example"), &card, &chip(9))
        .await
        .unwrap();
    let id = w.phone.send(&bob_at(), b"held").await.unwrap();
    assert!(w.phone.checked().iter().any(|c| c.held));
    let _ = read(&mut w.phone).await;
    assert!(w.phone.waiting_copies().is_empty());
    assert!(read(&mut w.computer).await.is_empty());

    w.phone
        .check_by_scan(&new.verify_code().unwrap(), BOB)
        .unwrap();
    new.check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
        .unwrap();
    // Sent as the check is confirmed: a waiting receive is woken for it.
    let mail = w.phone.mail();
    let _ = tokio::time::timeout(Duration::from_millis(50), mail.wait()).await;
    w.phone.send_waiting().await;
    assert_eq!(w.phone.waiting_copies().len(), 1);
    tokio::time::timeout(Duration::from_secs(1), mail.wait())
        .await
        .expect("woken to send the copy");
    let _ = read(&mut w.phone).await;
    let got = read(&mut w.computer).await;
    assert_eq!(got, [Got::copy(&w.phone, BOB, b"held", &id)]);
    assert_eq!(texts(&read(&mut new).await), ["held"]);
}

/// 31. The computer is off but the server takes its copies: once Bob has
/// the message, the phone's 2-second timer stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_computer_that_is_off_keeps_no_timer_running() {
    let mut w = World::new().await;
    w.phone.send(&bob_at(), b"hi").await.unwrap();
    assert!(w.phone.resends_wait());
    let _ = read(&mut w.phone).await;
    w.bob_reads().await;
    assert!(!w.phone.resends_wait());
}

// ---- A lost session is opened again, whatever stops the first try.

/// What the computer shows of ten copies, one an hour.
async fn ten_copies_shown(w: &mut World) -> usize {
    let mut shown = 0;
    for hour in 0..10 {
        for d in [&mut w.phone, &mut w.computer] {
            d.set_contact_clock(Some(w.clock + 60 * hour));
        }
        w.phone.send(&bob_at(), b"hi").await.unwrap();
        let _ = read(&mut w.phone).await;
        w.bob_reads().await;
        shown += read(&mut w.computer).await.len();
    }
    shown
}

/// The polls that open the new session are dropped, each at every step in
/// turn. No copy is lost for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_session_survives_a_poll_dropped_at_any_step() {
    // The poll that finds the session broken is number 0; the next ones
    // open the new session and send it.
    for at in 0..4 {
        for steps in 1..40 {
            let mut w = phone_told_its_session_is_broken().await;
            for _ in 0..at {
                poll(&mut w.phone).await;
            }
            let ended = dropped(w.phone.drain(), steps).await.is_some();
            assert_eq!(
                ten_copies_shown(&mut w).await,
                10,
                "poll {at} dropped after {steps} steps"
            );
            if ended {
                break;
            }
        }
    }
}

/// The connection is cut as the new session goes, not at all, once and
/// twice: every copy sent from then on is shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_session_survives_a_cut_connection() {
    for cuts in 0..3 {
        let mut w = computer_that_lost_its_sessions().await;
        w.phone.send(&bob_at(), b"lost").await.unwrap();
        let _ = read(&mut w.phone).await;
        let (alice, mut left) = (alice_at(), cuts);
        w.computer.tap.rule(move |to, _| match *to == alice {
            true if left > 0 => {
                left -= 1;
                Act::Cut
            }
            _ => Act::Pass,
        });
        let _ = read(&mut w.computer).await;
        let sent = w.computer.tap.sent_to(&alice_at());
        assert_eq!(sent.len(), cuts + 1, "tried until it was taken");
        assert!(sent.iter().all(|s| *s == sent[0]), "the same bytes");
        let _ = read(&mut w.phone).await;
        assert_eq!(ten_copies_shown(&mut w).await, 10, "{cuts} cuts");
    }
}

/// The device stops after any of its polls and starts from its last save,
/// while the new session waits to be opened, saved or sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_session_survives_a_restart_from_the_last_save() {
    for polls in 1..6 {
        // The phone, whose session was sound.
        let mut w = phone_told_its_session_is_broken().await;
        let disk = Arc::new(Disk::default());
        w.phone.set_state_sink(disk.clone()).await.unwrap();
        for _ in 0..polls {
            poll(&mut w.phone).await;
        }
        w.phone = w.phone.restart(&disk.read(), w.clock).await;
        assert_eq!(w.phone.restore_outcome(), RestoreOutcome::Resumed);
        assert_eq!(ten_copies_shown(&mut w).await, 10, "the phone, {polls}");

        // The computer, whose sessions are gone, and that the server refuses
        // at first.
        let mut w = computer_that_lost_its_sessions().await;
        let disk = Arc::new(Disk::default());
        w.computer.set_state_sink(disk.clone()).await.unwrap();
        let alice = alice_at();
        // No refusal gives the new session up.
        let refusal = match polls % 2 {
            0 => Response::QueueFull,
            _ => Response::UnknownRecipient,
        };
        w.computer.tap.answer(&alice, refusal);
        for _ in 0..polls {
            poll(&mut w.computer).await;
        }
        w.computer.tap.pass();
        w.computer = w.computer.restart(&disk.read(), w.clock).await;
        assert_eq!(w.computer.restore_outcome(), RestoreOutcome::Resumed);
        let _ = read(&mut w.computer).await;
        let _ = read(&mut w.phone).await;
        assert_eq!(ten_copies_shown(&mut w).await, 10, "the computer, {polls}");
    }
}

/// What the person sends while there is no session waits for the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_made_without_a_session_wait_for_one() {
    let mut w = computer_that_lost_its_sessions().await;
    let bob = bob_at();
    let id = w.computer.send(&bob, b"at once").await.unwrap();
    // The server has no room for the phone for a while, and the computer is
    // started again meanwhile.
    w.computer.tap.answer(&alice_at(), Response::QueueFull);
    let _ = read(&mut w.computer).await;
    let saved = w.computer.state_for_sink().await.unwrap();
    w.computer.tap.pass();
    w.computer = w.computer.restart(&saved, w.clock).await;
    let _ = read(&mut w.computer).await;
    let got = read(&mut w.phone).await;
    assert_eq!(got, [Got::copy(&w.computer, BOB, b"at once", &id)]);
    assert!(missing(&mut w.phone).is_empty());
}

/// A copy that waited for a session is encrypted in one poll and goes in the
/// next, once that is saved. An app stopped between the two shows it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_that_waited_is_saved_before_it_goes() {
    for polls in 1..5 {
        let mut w = computer_that_lost_its_sessions().await;
        let disk = Arc::new(Disk::default());
        w.computer.set_state_sink(disk.clone()).await.unwrap();
        let id = w.computer.send(&bob_at(), b"once").await.unwrap();
        for _ in 0..polls {
            poll(&mut w.computer).await;
        }
        w.computer = w.computer.restart(&disk.read(), w.clock).await;
        let _ = read(&mut w.computer).await;
        let got = read(&mut w.phone).await;
        assert_eq!(got, [Got::copy(&w.computer, BOB, b"once", &id)], "{polls}");
    }
}

/// What shows that the session is broken stays on the server until the new
/// one is saved as owed: an app stopped before that is handed it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_message_is_released_only_once_a_new_session_is_owed_for_good() {
    let mut w = phone_told_its_session_is_broken().await;
    let unreleased = |w: &World| w.phone.tap.state.lock().unwrap().injected;
    poll(&mut w.phone).await;
    assert!(unreleased(&w));
    poll(&mut w.phone).await;
    assert!(
        !unreleased(&w),
        "with the next poll, before which it is saved"
    );
}

/// Junk from a number that is none of this person's devices, again and
/// again: the computer still opens its new session, for the phone, and says
/// what it could not read from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junk_from_another_number_does_not_stop_a_new_session() {
    let mut w = World::new().await;
    made_up_polls(&mut w.computer).await;
    let (alice, at) = (alice_at(), w.computer_at());
    let nobody = DeviceAddr::new(ALICE, 77);
    let junk = |tap: &Tap| {
        tap.state.lock().unwrap().inject = stored(&nobody, b"MD1junk".to_vec());
    };
    w.computer.tap.forget();
    junk(&w.computer.tap);
    let _ = read(&mut w.computer).await;
    assert!(w.computer.tap.sent_to(&alice).is_empty(), "none is needed");
    assert!(missing(&mut w.computer).is_empty(), "it is not the phone's");

    // Nor does a friend's message that does not open need one.
    w.bob.send(&alice, b"from bob").await.unwrap();
    let real = w.bob.tap.sent_to(&at).pop().unwrap();
    w.computer.tap.state.lock().unwrap().inject = stored(&bob_at(), spoiled(real));
    let _ = read(&mut w.computer).await;
    assert_eq!(missing(&mut w.computer), [BOB]);
    assert!(w.computer.tap.sent_to(&alice).is_empty(), "bob's, not ours");

    // Now the session does break, within the hour.
    w.phone.send(&bob_at(), b"real").await.unwrap();
    w.phone.tap.answer(&at, Response::Ok);
    let _ = read(&mut w.phone).await;
    w.phone.tap.pass();
    let real = w.phone.tap.sent_to(&at).pop().unwrap();
    w.computer.tap.state.lock().unwrap().inject = stored(&alice, spoiled(real));
    let _ = read(&mut w.computer).await;
    assert_eq!(missing(&mut w.computer), [ALICE]);
    assert_eq!(w.computer.tap.sent_to(&alice).len(), 1);
    assert!(w.computer.tap.sent_to(&nobody).is_empty());

    // The same with no session left at all.
    let mut w = computer_that_lost_its_sessions().await;
    made_up_polls(&mut w.computer).await;
    let mut shown = Vec::new();
    for i in 0..6 {
        junk(&w.computer.tap);
        poll(&mut w.computer).await;
        let text = i.to_string();
        w.phone.send(&bob_at(), text.as_bytes()).await.unwrap();
        let _ = read(&mut w.phone).await;
        shown.extend(texts(&read(&mut w.computer).await));
        let _ = read(&mut w.phone).await;
    }
    assert!(shown.len() >= 5, "{shown:?}");
    assert_eq!(missing(&mut w.computer), [ALICE], "the first is told");
}

/// Each is told that the other's session is broken, eight hours in a row:
/// both open one at once, and nothing is lost or misplaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_devices_open_a_new_session_at_once() {
    let mut w = World::new().await;
    let (bob, at, alice) = (bob_at(), w.computer_at(), alice_at());
    made_up_polls(&mut w.phone).await;
    made_up_polls(&mut w.computer).await;
    for hour in 0..8 {
        for d in [&mut w.phone, &mut w.computer] {
            d.set_contact_clock(Some(w.clock + 60 * hour));
        }
        w.phone.send(&bob, b"p").await.unwrap();
        w.computer.send(&bob, b"c").await.unwrap();
        let from_phone = spoiled(w.phone.waiting_copies()[0].clone());
        let from_computer = spoiled(w.computer.waiting_copies()[0].clone());
        w.computer.tap.state.lock().unwrap().inject = stored(&alice, from_phone);
        w.phone.tap.state.lock().unwrap().inject = stored(&at, from_computer);
        let (mut phone, mut computer) = (Vec::new(), Vec::new());
        for _ in 0..8 {
            phone.extend(texts(&poll(&mut w.phone).await));
            computer.extend(texts(&poll(&mut w.computer).await));
        }
        assert_eq!((phone, computer), (vec!["c".into()], vec!["p".into()]));
        w.bob_reads().await;
    }
}

// ---- Missing copies are told, whenever they went missing.

/// The server drops the first copies after a computer is linked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_copies_after_linking_are_missed() {
    let mut w = World::unlinked().await;
    link(&mut w.phone, &mut w.computer, 1).await;
    settle(&mut [&mut w.phone, &mut w.computer, &mut w.bob]).await;
    let bob = bob_at();
    w.phone.tap.answer(&w.computer_at(), Response::Ok);
    w.phone.send(&bob, b"one").await.unwrap();
    w.phone.send(&bob, b"two").await.unwrap();
    let _ = read(&mut w.phone).await;
    w.phone.tap.pass();
    w.phone.send(&bob, b"three").await.unwrap();
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.computer).await), ["three"]);
    assert_eq!(missing(&mut w.computer), [ALICE]);
}

/// Copies dropped after the phone was put back to an older state are told
/// like any other, and being put back alone tells nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_dropped_after_a_restore_are_missed() {
    for back in [false, true] {
        let mut w = World::new().await;
        let bob = bob_at();
        let old = w.phone.export_state_sealed().await.unwrap();
        for _ in 0..10 {
            w.phone.send(&bob, b"before").await.unwrap();
            settle(&mut [&mut w.phone, &mut w.computer, &mut w.bob]).await;
        }
        if back {
            w.phone = w.phone.restart(&old, w.clock).await;
            for _ in 0..2 {
                settle(&mut [&mut w.phone, &mut w.computer, &mut w.bob]).await;
            }
        }
        w.phone.send(&bob, b"a").await.unwrap();
        let _ = read(&mut w.phone).await;
        assert_eq!(texts(&read(&mut w.computer).await), ["a"], "{back}");
        assert!(missing(&mut w.computer).is_empty(), "{back}");
        w.phone.tap.answer(&w.computer_at(), Response::Ok);
        for _ in 0..5 {
            w.phone.send(&bob, b"dropped").await.unwrap();
        }
        let _ = read(&mut w.phone).await;
        w.phone.tap.pass();
        w.phone.send(&bob, b"b").await.unwrap();
        let _ = read(&mut w.phone).await;
        assert_eq!(texts(&read(&mut w.computer).await), ["b"], "{back}");
        assert_eq!(missing(&mut w.computer), [ALICE], "restored: {back}");
    }
}

/// The computer's first copy to a new phone is number 1 again: the ones the
/// old phone had are not told as missing there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_phone_misses_nothing_the_old_one_had() {
    let mut w = World::new().await;
    for _ in 0..3 {
        w.computer
            .send(&bob_at(), b"for the old one")
            .await
            .unwrap();
        settle(&mut [&mut w.computer, &mut w.phone]).await;
    }
    let mut new = w.move_alice().await;
    w.computer.set_contact_clock(Some(w.clock + 1));
    settle(&mut [&mut new, &mut w.computer]).await;
    w.computer
        .send(&bob_at(), b"for the new one")
        .await
        .unwrap();
    let _ = read(&mut w.computer).await;
    assert_eq!(texts(&read(&mut new).await), ["for the new one"]);
    assert!(missing(&mut new).is_empty());
}

/// An honest server, connections cut and apps stopped at random: Bob gets
/// each message once, the other device shows it once, under the id `send`
/// gave, and no one is told that something is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_cuts_and_restarts_lose_and_double_nothing() {
    let mut runs = tokio::task::JoinSet::new();
    for seed in 0..12 {
        runs.spawn(random_cuts_and_restarts(seed));
    }
    while let Some(run) = runs.join_next().await {
        run.unwrap();
    }
}

async fn random_cuts_and_restarts(seed: u64) {
    use rand::{Rng as _, SeedableRng as _};
    let mut r = rand::rngs::StdRng::seed_from_u64(seed);
    let mut w = World::new().await;
    let clock = w.clock;
    let disks: [Arc<Disk>; 2] = Default::default();
    w.phone.set_state_sink(disks[0].clone()).await.unwrap();
    w.computer.set_state_sink(disks[1].clone()).await.unwrap();
    for (i, tap) in [&w.phone.tap, &w.computer.tap].into_iter().enumerate() {
        let mut r = rand::rngs::StdRng::seed_from_u64(1000 * (i as u64 + 1) + seed);
        tap.rule(move |_, _| match r.random_range(0..12) {
            0 => Act::Cut,
            _ => Act::Pass,
        });
    }
    // By sender: phone 0, computer 1.
    let mut sent: Vec<(usize, String, String)> = Vec::new();
    // What each app has stored, and what it was handed last. It stores
    // that before it asks again; stopped first, it has not, and is
    // handed it once more.
    let mut got: [Vec<Got>; 2] = Default::default();
    let mut handed: [Vec<Got>; 2] = Default::default();
    let mut bob = Vec::new();
    for step in 0..160 {
        let i = r.random_range(0..2);
        let d = if i == 0 {
            &mut w.phone
        } else {
            &mut w.computer
        };
        match r.random_range(0..10) {
            0..=3 => {
                let text = format!("m{step}");
                if let Ok(id) = d.send(&bob_at(), text.as_bytes()).await {
                    sent.push((i, id, text));
                }
            }
            4..=7 => {
                got[i].append(&mut handed[i]);
                if let Ok(batch) = d.drain().await {
                    handed[i] = batch.into_iter().map(Got::from).collect();
                }
                assert!(missing(d).is_empty(), "seed {seed}, step {step}");
            }
            8 => bob.extend(texts(&poll(&mut w.bob).await)),
            _ => {
                handed[i].clear();
                let state = disks[i].read();
                let dev = if i == 0 {
                    w.phone = w.phone.restart(&state, clock).await;
                    &mut w.phone
                } else {
                    w.computer = w.computer.restart(&state, clock).await;
                    &mut w.computer
                };
                assert_eq!(dev.restore_outcome(), RestoreOutcome::Resumed);
                dev.set_state_sink(disks[i].clone()).await.unwrap();
            }
        }
    }
    w.phone.tap.pass();
    w.computer.tap.pass();
    for _ in 0..12 {
        handed[0].extend(poll(&mut w.phone).await);
        handed[1].extend(poll(&mut w.computer).await);
        bob.extend(texts(&poll(&mut w.bob).await));
    }
    assert!(missing(&mut w.phone).is_empty() && missing(&mut w.computer).is_empty());
    for i in 0..2 {
        got[i].append(&mut handed[i]);
    }
    for (i, id, text) in &sent {
        let copies: Vec<&Got> = got[1 - i].iter().filter(|g| g.id == *id).collect();
        assert_eq!(copies.len(), 1, "seed {seed}: {text}, {copies:?}");
        assert_eq!(copies[0].text, text.as_bytes());
        assert_eq!(copies[0].sent_to.as_deref(), Some(BOB));
        let at_bob = bob.iter().filter(|t| *t == text).count();
        assert_eq!(at_bob, 1, "seed {seed}: {text} at Bob");
    }
    assert_eq!(got[0].len() + got[1].len(), sent.len(), "and nothing else");
}

// ---- A send that fails, and a directory that says nothing.

/// The server refuses a send, or its save fails: a start from what was
/// saved last still has its sessions, and the message is not sent by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_send_costs_no_session_at_the_next_start() {
    let mut w = World::new().await;
    let bob = bob_at();
    let disk = Arc::new(Disk::default());
    w.phone.set_state_sink(disk.clone()).await.unwrap();
    for refusal in [
        Some(Response::QueueFull),
        Some(Response::TooLarge),
        Some(Response::UnknownRecipient),
        None,
    ] {
        // A receive's advance is owed too.
        w.bob.send(&alice_at(), b"hi").await.unwrap();
        while poll(&mut w.phone).await.is_empty() {}
        let failed = match &refusal {
            Some(answer) => {
                w.phone.tap.answer(&bob, answer.clone());
                w.phone.send(&bob, b"no").await
            }
            None => {
                let full = |_| async { Err(tacenta_client::Error::StateSink("full".into())) };
                w.phone.send_saving(&bob, b"no", full).await
            }
        };
        assert!(failed.is_err(), "{refusal:?}");
        w.phone.tap.pass();
        w.phone = w.phone.restart(&disk.read(), w.clock).await;
        let outcome = w.phone.restore_outcome();
        assert_eq!(outcome, RestoreOutcome::Resumed, "{refusal:?}");
        w.phone.set_state_sink(disk.clone()).await.unwrap();
        let _ = read(&mut w.phone).await;
        assert!(read(&mut w.bob).await.is_empty(), "{refusal:?}");
    }
    // Saves that fail add nothing to what the next send counts.
    let before = w.phone.store.rollback_counter().unwrap();
    for _ in 0..3 {
        let full = |_| async { Err(tacenta_client::Error::StateSink("full".into())) };
        assert!(w.phone.send_saving(&bob, b"no", full).await.is_err());
    }
    assert_eq!(w.phone.store.rollback_counter().unwrap(), before);
    w.phone.send(&bob, b"yes").await.unwrap();
    assert_eq!(w.phone.store.rollback_counter().unwrap(), before + 1);
}

/// The directory takes requests and never answers. What was read is handed
/// over all the same, on both devices, and once the directory answers again
/// each of them hears what it has to say.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_directory_holds_back_no_message() {
    let mut w = World::new().await;
    // Bob knows both devices.
    w.bob.send(&alice_at(), b"hi").await.unwrap();
    w.run.gate.silent.store(true, Ordering::SeqCst);
    for d in [&mut w.phone, &mut w.computer] {
        d.set_contact_clock(Some(w.clock + 1));
        let asked = std::time::Instant::now();
        assert_eq!(texts(&poll(d).await), ["hi"]);
        assert!(
            asked.elapsed() < Duration::from_secs(12),
            "within the limit"
        );
        // Not again within the minute.
        let asked = std::time::Instant::now();
        poll(d).await;
        assert!(asked.elapsed() < Duration::from_secs(2));
    }
    // A friend's message that names a newer list, to be asked for.
    w.bob.tamper_frames(FrameTamper {
        strip_list: true,
        claim_version: Some(99),
        ..FrameTamper::default()
    });
    w.bob.send(&alice_at(), b"newer").await.unwrap();
    assert_eq!(texts(&poll(&mut w.phone).await), ["newer"]);
    w.run.gate.silent.store(false, Ordering::SeqCst);
    // The phone's own request goes, though its last was never answered.
    w.phone.remove_computer(&chip(1)).await.unwrap();
    w.computer.set_contact_clock(Some(w.clock + 2));
    poll(&mut w.computer).await;
    assert_eq!(w.computer.computer_state(), Some(ComputerState::Removed));
}

/// A phone that must open a new session and a silent directory: what the
/// person sends still goes to the friend, and its copy goes once there is an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_directory_delays_only_the_copy() {
    let mut w = phone_told_its_session_is_broken().await;
    let _ = read(&mut w.bob).await;
    poll(&mut w.phone).await;
    w.run.gate.silent.store(true, Ordering::SeqCst);
    let id = w.phone.send(&bob_at(), b"hi").await.unwrap();
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.bob).await), ["hi"]);
    assert!(read(&mut w.computer).await.is_empty());
    w.run.gate.silent.store(false, Ordering::SeqCst);
    for _ in 0..20 {
        poll(&mut w.phone).await;
    }
    let got = read(&mut w.computer).await;
    assert_eq!(got, [Got::copy(&w.phone, BOB, b"hi", &id)]);
}

// ---- The new session comes after what was made on the old one.

/// The phone sends eleven messages over fifty minutes. How many the
/// computer shows.
async fn eleven_copies_shown(w: &mut World) -> usize {
    let mut shown = 0;
    for i in 0..11 {
        for d in [&mut w.phone, &mut w.computer] {
            d.set_contact_clock(Some(w.clock + 5 * i));
        }
        w.phone.send(&bob_at(), b"after").await.unwrap();
        let _ = read(&mut w.phone).await;
        w.bob_reads().await;
        shown += read(&mut w.computer).await.len();
        let _ = read(&mut w.phone).await;
    }
    shown
}

/// The server drops more of the phone's copies than a session can skip.
/// The frames it kept from the computer, oldest first.
async fn copies_dropped_past_the_limit(w: &mut World) -> Vec<Vec<u8>> {
    let at = w.computer_at();
    w.phone.tap.answer(&at, Response::Ok);
    for i in 0..1100 {
        w.phone.send(&bob_at(), b"dropped").await.unwrap();
        poll(&mut w.phone).await;
        if i % 100 == 99 {
            w.bob_reads().await;
        }
    }
    w.phone.tap.pass();
    w.phone.tap.sent_to(&at)
}

/// The computer cannot read the phone any more. What was typed there just
/// before it noticed still goes on the old session, and the new one stays
/// the last word: nothing the phone sends after it is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_made_before_the_new_session_does_not_undo_it() {
    for typed in [false, true] {
        let mut w = World::new().await;
        copies_dropped_past_the_limit(&mut w).await;
        w.phone.send(&bob_at(), b"not readable").await.unwrap();
        settle(&mut [&mut w.phone]).await;
        if typed {
            w.computer.send(&bob_at(), b"typed").await.unwrap();
        }
        let _ = read(&mut w.computer).await;
        let got = texts(&read(&mut w.phone).await);
        assert_eq!(got.len(), usize::from(typed), "{got:?}");
        assert_eq!(eleven_copies_shown(&mut w).await, 11, "typed: {typed}");
    }
}

/// The same for a computer started from an old state in which a copy waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_waiting_in_an_old_state_does_not_undo_the_new_session() {
    for waiting in [false, true] {
        let mut w = World::new().await;
        w.computer.tap.answer(&alice_at(), Response::QueueFull);
        if waiting {
            w.computer.send(&bob_at(), b"typed").await.unwrap();
        }
        let old = w.computer.export_state_sealed().await.unwrap();
        w.computer.send(&bob_at(), b"moves on").await.unwrap();
        w.computer.tap.pass();
        w.computer = w.computer.restart(&old, w.clock).await;
        let outcome = w.computer.restore_outcome();
        assert_eq!(outcome, RestoreOutcome::SessionsDiscarded);
        for _ in 0..4 {
            poll(&mut w.computer).await;
            poll(&mut w.phone).await;
        }
        assert_eq!(eleven_copies_shown(&mut w).await, 11, "waiting: {waiting}");
    }
}

/// The server gives the computer a copy it held back, once the computer
/// knows that their session is broken. That one still opens on the old
/// session, and what the computer then sends must not go there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_copy_does_not_bring_the_old_session_back() {
    for late in [false, true] {
        let mut w = World::new().await;
        made_up_polls(&mut w.computer).await;
        let held_back = copies_dropped_past_the_limit(&mut w).await;
        let last = held_back.last().unwrap().clone();
        w.computer.tap.state.lock().unwrap().inject = stored(&alice_at(), last);
        poll(&mut w.computer).await;
        if late {
            let first = held_back[0].clone();
            w.computer.tap.state.lock().unwrap().inject = stored(&alice_at(), first);
            assert_eq!(texts(&poll(&mut w.computer).await), ["dropped"]);
            w.computer.send(&bob_at(), b"typed").await.unwrap();
        }
        let _ = read(&mut w.computer).await;
        let _ = read(&mut w.phone).await;
        let _ = missing(&mut w.computer);
        assert_eq!(eleven_copies_shown(&mut w).await, 11, "late: {late}");
    }
}

/// The server had no room for the phone for a long time, so the computer
/// tries to open the new session only now and then. Once something comes
/// from the phone, it tries at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hearing_from_the_other_device_ends_a_long_wait() {
    for heard in [false, true] {
        let mut w = computer_that_lost_its_sessions().await;
        w.computer.tap.answer(&alice_at(), Response::QueueFull);
        for _ in 0..600 {
            poll(&mut w.computer).await;
        }
        w.computer.tap.pass();
        w.computer.tap.forget();
        if heard {
            w.phone.send(&bob_at(), b"hi").await.unwrap();
            let _ = read(&mut w.phone).await;
        }
        for _ in 0..4 {
            poll(&mut w.computer).await;
        }
        let went = w.computer.tap.sent_to(&alice_at()).len();
        assert_eq!(went, usize::from(heard));
    }
}

// ---- What was read is handed over before anything else is asked.

/// `who` is handed `text`, and only that, within a second.
async fn handed_at_once(who: &mut DefaultClient, text: &str) {
    let got = tokio::time::timeout(Duration::from_secs(1), who.drain())
        .await
        .expect("nothing holds it back")
        .unwrap();
    let got: Vec<Got> = got.into_iter().map(Got::from).collect();
    assert_eq!(texts(&got), [text]);
}

/// The phone must open a new session with its computer, for the friends'
/// records, and the directory says nothing. A friend's message is handed
/// over all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_that_are_due_hold_back_no_message() {
    for silent in [false, true] {
        let mut w = phone_told_its_session_is_broken().await;
        let mut carol = Dev::new(&w.run, "carol", 1).await;
        sign_up(&mut carol, 3, w.clock).await;
        w.phone
            .check_by_scan(&carol.verify_code().unwrap(), "acme/carol")
            .unwrap();
        w.bob.send(&alice_at(), b"urgent").await.unwrap();
        let real = w.bob.tap.sent_to(&alice_at()).pop().unwrap();
        let real = stored(&bob_at(), real);
        w.phone.tap.state.lock().unwrap().inject.extend(real);
        w.run.gate.silent.store(silent, Ordering::SeqCst);
        handed_at_once(&mut w.phone, "urgent").await;
    }
}

/// Bob moved and is held; what Alice typed for him waits. She checks him
/// again, and the directory says nothing about where he is now. Carol's
/// message is handed over, and Bob's goes once the directory answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_kept_for_a_friend_holds_back_no_other() {
    let mut w = World::new().await;
    let (mut new, card) = w.bound_by_words("bob", &w.bobs_words).await;
    new.recover_here(deployment_id("test.example"), &card, &chip(9))
        .await
        .unwrap();
    let mut carol = Dev::new(&w.run, "carol", 1).await;
    sign_up(&mut carol, 3, w.clock).await;
    w.phone
        .check_by_scan(&carol.verify_code().unwrap(), "acme/carol")
        .unwrap();
    carol
        .check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
        .unwrap();
    settle(&mut [&mut w.phone, &mut carol]).await;
    w.phone.send(&bob_at(), b"held").await.unwrap();
    w.phone
        .check_by_scan(&new.verify_code().unwrap(), BOB)
        .unwrap();
    new.check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
        .unwrap();
    carol.send(&alice_at(), b"urgent").await.unwrap();
    w.run.gate.silent.store(true, Ordering::SeqCst);
    handed_at_once(&mut w.phone, "urgent").await;
    w.run.gate.silent.store(false, Ordering::SeqCst);
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut new).await), ["held"]);
}

/// The phone is stopped as a message kept for Bob reaches the server, and
/// started from what it had saved by then. Its sessions are good, and Bob
/// gets the message once. The same if the server refuses it at first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_kept_for_a_friend_is_saved_before_it_goes() {
    for refused in [false, true] {
        let mut w = World::new().await;
        let (mut new, card) = w.bound_by_words("bob", &w.bobs_words).await;
        new.recover_here(deployment_id("test.example"), &card, &chip(9))
            .await
            .unwrap();
        let disk = Arc::new(Disk::default());
        w.phone.set_state_sink(disk.clone()).await.unwrap();
        w.phone.send(&bob_at(), b"kept").await.unwrap();
        w.phone
            .check_by_scan(&new.verify_code().unwrap(), BOB)
            .unwrap();
        new.check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
            .unwrap();
        w.phone.save_now().await.unwrap();
        let to_bob = new.address().clone();
        // What was saved, and the store's count, as it went.
        let at_send = Arc::new(Disk::default());
        let count = Arc::new(Store(AtomicU64::new(0)));
        let (from, kept) = (disk.clone(), at_send.clone());
        let (store, counted) = (w.phone.store.clone(), count.clone());
        w.phone.tap.rule(move |to, _| {
            if *to == to_bob && kept.read().is_empty() {
                kept.save(&from.read()).unwrap();
                counted
                    .0
                    .store(store.0.load(Ordering::SeqCst), Ordering::SeqCst);
                if refused {
                    return Act::Answer(Response::QueueFull);
                }
            }
            Act::Pass
        });
        poll(&mut w.phone).await;
        w.phone.tap.pass();
        let mut state = disk.read();
        if !refused {
            state = at_send.read();
            let count = count.0.load(Ordering::SeqCst);
            w.phone.store.0.store(count, Ordering::SeqCst);
        }
        w.phone = w.phone.restart(&state, w.clock).await;
        assert_eq!(w.phone.restore_outcome(), RestoreOutcome::Resumed);
        for _ in 0..4 {
            let _ = read(&mut w.phone).await;
        }
        let got = texts(&read(&mut new).await);
        assert_eq!(got, ["kept"], "refused: {refused}");
    }
}

/// The same where the app's own language saves the state (`host_saves`):
/// nothing goes while the save fails, and the message is kept for later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_kept_for_a_friend_does_not_go_unsaved() {
    let mut w = World::new().await;
    let (mut new, card) = w.bound_by_words("bob", &w.bobs_words).await;
    new.recover_here(deployment_id("test.example"), &card, &chip(9))
        .await
        .unwrap();
    w.phone.host_saves();
    w.phone.send(&bob_at(), b"kept").await.unwrap();
    w.phone
        .check_by_scan(&new.verify_code().unwrap(), BOB)
        .unwrap();
    new.check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
        .unwrap();
    // A poll cannot save here, so it leaves the message alone.
    let _ = read(&mut w.phone).await;
    assert!(poll(&mut new).await.is_empty());
    let full = |_| async { Err(tacenta_client::Error::StateSink("disk full".into())) };
    w.phone.send_waiting_saving(full).await;
    let _ = read(&mut w.phone).await;
    assert!(poll(&mut new).await.is_empty(), "not saved, so not sent");

    let saves = AtomicU64::new(0);
    let save = |_| async {
        saves.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    w.phone.send_waiting_saving(save).await;
    assert_eq!(saves.load(Ordering::SeqCst), 1);
    assert_eq!(texts(&poll(&mut new).await), ["kept"]);
    w.phone.send_waiting_saving(save).await;
    assert_eq!(saves.load(Ordering::SeqCst), 1, "nothing is left to send");
}

/// One message that does not open, and the app closed before the new session
/// it asks for could be opened. The old session was sound: what the phone
/// sent on it is still shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_message_and_a_restart_lose_no_copy() {
    for restart in [false, true] {
        let mut w = World::new().await;
        let disk = Arc::new(Disk::default());
        w.computer.set_state_sink(disk.clone()).await.unwrap();
        made_up_polls(&mut w.computer).await;
        w.phone.send(&bob_at(), b"one").await.unwrap();
        let real = w.phone.waiting_copies()[0].clone();
        let _ = read(&mut w.phone).await;
        assert_eq!(texts(&read(&mut w.computer).await), ["one"]);
        for text in ["two", "three", "four"] {
            w.phone.send(&bob_at(), text.as_bytes()).await.unwrap();
            let _ = read(&mut w.phone).await;
        }
        w.run.gate.silent.store(true, Ordering::SeqCst);
        w.computer.tap.state.lock().unwrap().inject = stored(&alice_at(), spoiled(real));
        assert!(poll(&mut w.computer).await.is_empty());
        // The next poll saves, and is stopped there. On a busy machine the
        // answer can be there at once, and the poll ends: then the app has the
        // messages, unless it is closed, and they are handed over again.
        let mut got = Vec::new();
        if let Some(ended) = dropped(w.computer.client.drain(), 1).await
            && !restart
        {
            got.extend(ended.unwrap().into_iter().map(Got::from));
        }
        w.run.gate.silent.store(false, Ordering::SeqCst);
        if restart {
            w.computer = w.computer.restart(&disk.read(), w.clock).await;
            assert_eq!(w.computer.restore_outcome(), RestoreOutcome::Resumed);
        }
        got.extend(read(&mut w.computer).await);
        assert_eq!(texts(&got), ["two", "three", "four"], "restart: {restart}");
        // The new session is opened all the same.
        let _ = read(&mut w.phone).await;
        assert_eq!(ten_copies_shown(&mut w).await, 10, "restart: {restart}");
    }
}

/// The same, with the directory silent for longer: a try to open the new
/// session that fails does not cost the old one either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_session_that_cannot_open_yet_keeps_the_old_one() {
    let mut w = World::new().await;
    let disk = Arc::new(Disk::default());
    w.computer.set_state_sink(disk.clone()).await.unwrap();
    made_up_polls(&mut w.computer).await;
    w.phone.send(&bob_at(), b"one").await.unwrap();
    let real = w.phone.waiting_copies()[0].clone();
    let _ = read(&mut w.phone).await;
    assert_eq!(texts(&read(&mut w.computer).await), ["one"]);
    w.run.gate.silent.store(true, Ordering::SeqCst);
    w.computer.tap.state.lock().unwrap().inject = stored(&alice_at(), spoiled(real));
    // The second poll asks and gets no answer. The send saves.
    for _ in 0..2 {
        assert!(poll(&mut w.computer).await.is_empty());
    }
    w.computer.send(&bob_at(), b"typed").await.unwrap();
    w.phone.send(&bob_at(), b"two").await.unwrap();
    let _ = read(&mut w.phone).await;
    w.run.gate.silent.store(false, Ordering::SeqCst);
    w.computer = w.computer.restart(&disk.read(), w.clock).await;
    assert_eq!(w.computer.restore_outcome(), RestoreOutcome::Resumed);
    assert_eq!(texts(&read(&mut w.computer).await), ["two"]);
}

/// Bob on a new phone, with a computer. Alice has checked him again, and
/// what she typed before that, "kept", still waits.
async fn kept_for_bobs_two_devices() -> (World, DefaultClient, Dev) {
    let mut w = World::new().await;
    let (mut new, card) = w.bound_by_words("bob", &w.bobs_words).await;
    new.recover_here(deployment_id("test.example"), &card, &chip(9))
        .await
        .unwrap();
    let mut computer = Dev::new(&w.run, "bob", 0).await;
    computer.set_contact_clock(Some(w.clock));
    link(&mut new, &mut computer, 9).await;
    w.phone.send(&bob_at(), b"kept").await.unwrap();
    w.phone
        .check_by_scan(&new.verify_code().unwrap(), BOB)
        .unwrap();
    new.check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
        .unwrap();
    settle(&mut [&mut new, &mut computer]).await;
    (w, new, computer)
}

/// The app stops, or drops its poll, as a message kept for Bob goes to the
/// first of his two devices. Both get it, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_message_stopped_between_two_devices_reaches_both() {
    for restart in [false, true] {
        let (mut w, mut new, mut computer) = kept_for_bobs_two_devices().await;
        let disk = Arc::new(Disk::default());
        w.phone.set_state_sink(disk.clone()).await.unwrap();
        w.phone.tap.rule(|to, _| match to.user == BOB {
            true => Act::Silent,
            false => Act::Pass,
        });
        let poll = tokio::time::timeout(Duration::from_secs(2), w.phone.client.drain());
        assert!(poll.await.is_err(), "nothing answers");
        w.phone.tap.pass();
        if restart {
            w.phone = w.phone.restart(&disk.read(), w.clock).await;
            assert_eq!(w.phone.restore_outcome(), RestoreOutcome::Resumed);
        } else {
            w.phone.reconnect().await.unwrap();
        }
        for _ in 0..4 {
            let _ = read(&mut w.phone).await;
        }
        assert_eq!(texts(&read(&mut new).await), ["kept"], "{restart}");
        assert_eq!(texts(&read(&mut computer).await), ["kept"], "{restart}");
    }
}

/// A send dropped at any step goes to both of a friend's devices and this
/// person's other one, or to none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_send_goes_to_every_device_or_none() {
    let (mut w, mut new, mut computer) = kept_for_bobs_two_devices().await;
    let _ = read(&mut w.phone).await;
    let mut got_by = [0, 0, 0];
    for steps in 0.. {
        let text = format!("after {steps}");
        let bob = bob_at();
        let send = w.phone.client.send(&bob, text.as_bytes());
        // First, surely after it was kept: as it waits for the relay's answer.
        // How far a number of steps gets depends on how busy the machine is.
        let sent = if steps == 0 {
            w.phone.tap.forget();
            w.phone.tap.rule(|to, _| match to.user == BOB {
                true => Act::Silent,
                false => Act::Pass,
            });
            let sent = tokio::time::timeout(Duration::from_secs(2), send).await;
            assert!(sent.is_err(), "nothing answers");
            let gone = |tap: &TapState| tap.sends.iter().any(|(to, _)| to.user == BOB);
            assert!(gone(&w.phone.tap.state.lock().unwrap()), "it was kept");
            w.phone.tap.pass();
            None
        } else {
            dropped(send, steps).await
        };
        w.phone.reconnect().await.unwrap();
        for _ in 0..3 {
            let _ = read(&mut w.phone).await;
        }
        let own = &mut w.computer.client;
        for (at, who) in [&mut new, &mut computer.client, own]
            .into_iter()
            .enumerate()
        {
            let got = texts(&read(who).await);
            got_by[at] = got.iter().filter(|t| **t == text).count();
        }
        assert!(
            matches!(got_by, [0, 0, 0] | [1, 1, 1]),
            "{text}: {got_by:?}"
        );
        if steps == 0 || sent.is_some() {
            assert_eq!(got_by, [1, 1, 1], "{text}: it was kept");
        }
        if sent.is_some() {
            break;
        }
    }
}
