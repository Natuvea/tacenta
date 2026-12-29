//! A call that an app drops part way (a screen that is closed, say), or that
//! the directory never answers, spoils nothing: the same call made again
//! works. Each call here is dropped at every step in turn.

use std::sync::atomic::Ordering;
use std::time::Duration;

use tacenta_client::{CallOutcome, ComputerState, DefaultClient, ErrorKind, LinkOutcome};
use tacenta_devicelist::{RecoveryWords, SoftwareAccountKey, deployment_id};

mod world;
use world::*;

/// More steps than any call here takes.
const STEPS: std::ops::Range<usize> = 1..200;

/// `phone` and `new` pass their link messages on.
async fn swap(a: &mut DefaultClient, b: &mut DefaultClient) {
    for _ in 0..4 {
        poll(a).await;
        poll(b).await;
    }
}

/// A new phone's first list, signed and not yet published.
async fn dave_signed_up_but_not_published(run: &Running, clock: u64) -> Dev {
    let mut dave = Dev::new(run, "dave", 1).await;
    dave.set_contact_clock(Some(clock));
    let (account, words) = dave.new_account_words();
    let typed: Vec<String> = words.words().iter().map(|w| (*w).to_owned()).collect();
    let again = RecoveryWords::parse(&account, &typed).unwrap();
    let key = SoftwareAccountKey::from_scalar(&[5; 32]).unwrap();
    dave.prepare_first_list(deployment_id("test.example"), account, &again, &key)
        .unwrap();
    dave
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_sign_up_finishes_when_tried_again() {
    for steps in STEPS {
        let run = Running::start(&["dave"]).await;
        let mut dave = dave_signed_up_but_not_published(&run, 30_000_000).await;
        let ended = dropped(dave.client.finish_first_list(), steps).await;
        dave.finish_first_list()
            .await
            .unwrap_or_else(|e| panic!("dropped after {steps} steps: {e:?}"));
        assert!(!dave.first_list_pending());
        if ended.is_some() {
            assert!(steps > 2, "it asks the directory");
            return;
        }
    }
    panic!("it never ended");
}

/// The phone scans the computer's code and types its numbers, the computer
/// waits to be added: each of the three calls dropped once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_link_finishes_when_tried_again() {
    for call in ["start", "confirm", "finish"] {
        let mut ended = false;
        for steps in STEPS {
            let mut w = World::unlinked().await;
            let code = w.computer.begin_link(deployment_id("test.example"));
            let code = code.unwrap();
            if call == "start" {
                ended = dropped(w.phone.client.start_link(&code), steps)
                    .await
                    .is_some();
            }
            let at = format!("{call} dropped after {steps} steps");
            let started = w.phone.start_link(&code).await;
            started.unwrap_or_else(|e| panic!("{at}: {e:?}"));
            swap(&mut w.computer, &mut w.phone).await;
            let digits = w.computer.link_digits().expect(&at);
            if call == "confirm" {
                ended = dropped(w.phone.client.confirm_link(&digits, &chip(1)), steps)
                    .await
                    .is_some();
            }
            // Once it ended, there is no link to type for any more.
            if call != "confirm" || !ended {
                let linked = w.phone.confirm_link(&digits, &chip(1)).await;
                let linked = linked.unwrap_or_else(|e| panic!("{at}: {e:?}"));
                assert_eq!(linked, LinkOutcome::Linked, "{at}");
            }
            if call == "finish" {
                ended = dropped(w.computer.client.finish_link(), steps)
                    .await
                    .is_some();
            }
            let finished = w.computer.finish_link().await;
            let finished = finished.unwrap_or_else(|e| panic!("{at}: {e:?}"));
            assert!(finished, "{at}");
            swap(&mut w.phone, &mut w.computer).await;
            // It has the friends, and what it sends arrives.
            w.computer.send(&bob_at(), b"typed").await.expect(&at);
            if ended {
                break;
            }
        }
        assert!(ended, "{call} never ended");
    }
}

/// The messages of a link, and of a check by a call, are answered in polls.
/// One of those polls is dropped, and the next ones answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_poll_loses_no_answer() {
    for who in ["computer", "phone", "alice", "bob"] {
        let mut ended = false;
        for steps in STEPS {
            let mut w = World::unlinked().await;
            let linking = who == "computer" || who == "phone";
            let (first, second) = match linking {
                true => {
                    let code = w.computer.begin_link(deployment_id("test.example"));
                    w.phone.start_link(&code.unwrap()).await.unwrap();
                    (&mut w.computer, &mut w.phone)
                }
                false => {
                    w.bob.start_call_check(ALICE).await.unwrap();
                    w.phone.start_call_check(BOB).await.unwrap();
                    (&mut w.phone, &mut w.bob)
                }
            };
            if who == "computer" || who == "alice" {
                ended = dropped(first.client.drain(), steps).await.is_some();
            } else {
                poll(first).await;
                ended = dropped(second.client.drain(), steps).await.is_some();
            }
            swap(first, second).await;
            let at = format!("{who} dropped after {steps} steps");
            if linking {
                let digits = first.link_digits().expect(&at);
                let linked = second.confirm_link(&digits, &chip(1)).await;
                assert_eq!(linked.expect(&at), LinkOutcome::Linked, "{at}");
            } else {
                let digits = first.call_check_code(BOB).expect(&at);
                let outcome = second.confirm_call_check(ALICE, &digits);
                assert_eq!(outcome.expect(&at), CallOutcome::Checked, "{at}");
            }
            if ended {
                break;
            }
        }
        assert!(ended, "the poll of {who} never ended");
    }
}

/// A phone just started must ask for the friend's devices and keys before
/// it sends. The dropped message may arrive or not; the one sent after it
/// does, and no message arrives twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_send_does_not_stop_the_next() {
    for steps in STEPS {
        let mut w = World::unlinked().await;
        let ended = dropped(w.phone.client.send(&bob_at(), b"first"), steps).await;
        let sent = w.phone.send(&bob_at(), b"second").await;
        sent.unwrap_or_else(|e| panic!("dropped after {steps} steps: {e:?}"));
        for _ in 0..3 {
            let _ = read(&mut w.phone).await;
        }
        let got = texts(&read(&mut w.bob).await);
        let first = got.iter().filter(|t| *t == "first").count();
        let second = got.iter().filter(|t| *t == "second").count();
        assert!(first <= 1, "dropped after {steps} steps: {got:?}");
        assert_eq!(second, 1, "dropped after {steps} steps: {got:?}");
        if ended.is_some() {
            assert_eq!(first, 1);
            return;
        }
    }
    panic!("it never ended");
}

/// Two polls: one that reads a message, and one with nothing to read that
/// asks for the friend's newer list. Whichever is dropped, the message is
/// handed over once, and the list is taken up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_poll_loses_nothing() {
    for at in 0..2 {
        let mut ended = false;
        for steps in STEPS {
            let mut w = World::new().await;
            for d in [&mut w.phone, &mut w.computer, &mut w.bob] {
                d.set_contact_clock(Some(w.clock + 2));
            }
            // Bob's next message names a list Alice has not seen and does
            // not carry it, so her phone must ask the directory for it.
            w.bob.publish_next_list_by(&chip(2)).await.unwrap();
            let strip = tacenta_client::FrameTamper {
                strip_list: true,
                ..Default::default()
            };
            w.bob.tamper_frames(strip);
            w.bob.send(&alice_at(), b"once").await.unwrap();
            let mut got = Vec::new();
            for _ in 0..at {
                got.extend(poll(&mut w.phone).await);
            }
            if let Some(batch) = dropped(w.phone.client.drain(), steps).await {
                got.extend(batch.unwrap().into_iter().map(Got::from));
                ended = true;
            }
            got.extend(read(&mut w.phone).await);
            let at = format!("poll {at} dropped after {steps} steps");
            assert_eq!(texts(&got), ["once"], "{at}");
            assert!(w.phone.alerts().is_empty(), "{at}: the list is taken up");
            assert_eq!(w.phone.held_list_version(BOB), Some(2), "{at}");
            if ended {
                break;
            }
        }
        assert!(ended, "poll {at} never ended");
    }
}

/// The directory is silent, and the app gives a poll up while it waits. The
/// message already read is handed over by the next poll, at once; and the app
/// is told to poll again, since the server was not asked for more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_read_by_a_dropped_poll_comes_at_once() {
    let mut w = World::unlinked().await;
    w.bob.send(&alice_at(), b"once").await.unwrap();
    w.phone.set_contact_clock(Some(w.clock + 2));
    w.run.gate.silent.store(true, Ordering::SeqCst);
    let second = Duration::from_secs(1);
    let mail = w.phone.mail();
    let given_up = tokio::time::timeout(second, w.phone.client.drain()).await;
    assert!(given_up.is_err(), "it asks the directory");
    let signal = tokio::time::timeout(second, mail.wait()).await;
    signal.expect("the poll that was dropped says so");
    let handed = tokio::time::timeout(second, w.phone.client.drain()).await;
    let handed = handed.expect("at once").unwrap();
    assert_eq!(handed.len(), 1);
    assert_eq!(handed[0].plaintext, b"once");
    let signal = tokio::time::timeout(second, mail.wait()).await;
    signal.expect("and is told to ask again");
}

/// The directory is silent, and the app gives up a poll that waits to hear
/// if this device is still on its person's list. The next poll asks again,
/// and does not first wait a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_look_at_the_own_list_is_taken_again() {
    let mut w = World::new().await;
    let silent = w.run.gate.silent.clone();
    w.phone.remove_computer(&chip(1)).await.unwrap();
    for computer in [true, false] {
        let device = match computer {
            true => &mut w.computer,
            false => {
                let (mut new, card) = w.bound_by_words("alice", &w.alices_words).await;
                new.recover_here(deployment_id("test.example"), &card, &chip(9))
                    .await
                    .unwrap();
                &mut w.phone
            }
        };
        device.set_contact_clock(Some(w.clock + 2));
        silent.store(true, Ordering::SeqCst);
        let poll = device.client.drain();
        let given_up = tokio::time::timeout(Duration::from_secs(1), poll).await;
        assert!(given_up.is_err(), "it asks the directory");
        silent.store(false, Ordering::SeqCst);
        let _ = device.drain().await;
        let over = match computer {
            true => device.computer_state() == Some(ComputerState::Removed),
            false => device.moved_away(),
        };
        assert!(over, "computer: {computer}");
    }
}

/// Bob and Carol both check Alice by a call, and one poll of hers answers
/// both. It is dropped, and neither has to start again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_poll_answers_every_call() {
    for round in 0..3 {
        let mut ended = false;
        for steps in STEPS {
            let run = Running::start(&["alice", "bob", "carol"]).await;
            let mut people = Vec::new();
            for (name, seed) in [("alice", 1), ("bob", 2), ("carol", 3)] {
                let mut dev = Dev::new(&run, name, 1).await;
                sign_up(&mut dev, seed, 30_000_000).await;
                people.push(dev);
            }
            let [alice, bob, carol] = &mut people[..] else {
                unreachable!()
            };
            for friend in [&mut *bob, &mut *carol] {
                let name = friend.address().user.clone();
                alice.start_call_check(&name).await.unwrap();
                friend.start_call_check(ALICE).await.unwrap();
            }
            for _ in 0..round {
                for one in [&mut *alice, &mut *bob, &mut *carol] {
                    poll(one).await;
                }
            }
            ended = dropped(alice.client.drain(), steps).await.is_some();
            for _ in 0..4 {
                for one in [&mut *alice, &mut *bob, &mut *carol] {
                    poll(one).await;
                }
            }
            for friend in [bob, carol] {
                let name = friend.address().user.clone();
                let code = friend.call_check_code(ALICE);
                assert!(
                    code.is_some(),
                    "{name}: round {round} dropped after {steps} steps"
                );
                assert_eq!(alice.call_check_code(&name), code);
            }
            if ended {
                break;
            }
        }
        assert!(ended, "round {round} never ended");
    }
}

/// Alice's new phone: the call that sends its request, and the one that
/// publishes the move, each dropped at every step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_move_finishes_when_tried_again() {
    let deployment = deployment_id("test.example");
    for at in 0..2 {
        let mut ended = false;
        for steps in STEPS {
            let mut w = World::unlinked().await;
            let (mut new, card) = w.bound_by_words("alice", &w.alices_words).await;
            let list = new.list_by_card(deployment, &card).await.unwrap();
            let code = new.begin_move(deployment, list.body.account, card).unwrap();
            w.phone.start_move(&code).await.unwrap();
            swap(&mut new, &mut w.phone).await;
            let said = format!("call {at} dropped after {steps} steps");
            if at == 0 {
                ended = dropped(new.finish_move(&chip(9)), steps).await.is_some();
            }
            if at != 0 || !ended {
                let asked = new.finish_move(&chip(9)).await;
                assert!(!asked.unwrap_or_else(|e| panic!("{said}: {e:?}")));
            }
            swap(&mut new, &mut w.phone).await;
            let digits = new.link_digits().unwrap();
            let approved = w.phone.confirm_link(&digits, &chip(1)).await;
            assert_eq!(approved.expect(&said), LinkOutcome::Linked, "{said}");
            swap(&mut new, &mut w.phone).await;
            if at == 1 {
                ended = dropped(new.finish_move(&chip(9)), steps).await.is_some();
            }
            let moved = new.finish_move(&chip(9)).await;
            assert!(moved.unwrap_or_else(|e| panic!("{said}: {e:?}")), "{said}");
            // The account is here now: Bob takes it from the first message.
            new.send(&bob_at(), b"from the new phone").await.unwrap();
            assert_eq!(texts(&read(&mut w.bob).await), ["from the new phone"]);
            if ended {
                break;
            }
        }
        assert!(ended, "call {at} never ended");
    }
}

/// Bob has a new phone, and Alice has checked him there. The directory does
/// not answer for a while, as her app starts or as she sends. Her message
/// goes, or she is told of the network; never that Bob may be somebody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_directory_gives_no_false_warning() {
    let mut w = World::new().await;
    let (mut new, card) = w.bound_by_words("bob", &w.bobs_words).await;
    new.recover_here(deployment_id("test.example"), &card, &chip(9))
        .await
        .unwrap();
    // She hears of his new phone, and checks him again.
    let _ = w.phone.send(&bob_at(), b"kept").await;
    w.phone
        .check_by_scan(&new.verify_code().unwrap(), BOB)
        .unwrap();
    new.check_by_scan(&w.phone.verify_code().unwrap(), ALICE)
        .unwrap();
    assert_ne!(new.address(), &bob_at());
    let silent = w.run.gate.silent.clone();

    // Nothing here says yet where his new phone is.
    silent.store(true, Ordering::SeqCst);
    let refused = w.phone.send(&bob_at(), b"now").await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Network, "{refused:?}");
    silent.store(false, Ordering::SeqCst);
    settle(&mut [&mut w.phone]).await;
    assert_eq!(texts(&read(&mut new).await), ["kept"]);

    // The first question after a start is not answered.
    let _ = read(&mut w.phone).await;
    let state = w.phone.state_for_sink().await.unwrap();
    w.phone = w.phone.restart(&state, w.clock).await;
    silent.store(true, Ordering::SeqCst);
    poll(&mut w.phone).await;
    silent.store(false, Ordering::SeqCst);
    w.phone.send(&bob_at(), b"after").await.unwrap();
    assert_eq!(texts(&read(&mut new).await), ["after"]);

    // Nor is any while she sends: the session says where he is.
    let _ = read(&mut w.phone).await;
    let state = w.phone.state_for_sink().await.unwrap();
    w.phone = w.phone.restart(&state, w.clock).await;
    silent.store(true, Ordering::SeqCst);
    w.phone.send(&bob_at(), b"silent").await.unwrap();
    assert_eq!(texts(&read(&mut new).await), ["silent"]);
}

/// Alice moved twice, and Bob knows of the first move only. He has no
/// session left, so he goes by a list that is behind: he takes up the new
/// one, and his message goes, with no warning. If he cannot ask for the
/// list, he is told of the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_who_moved_again_gives_no_false_warning() {
    let mut w = World::unlinked().await;
    let mut second = w.move_alice().await;
    second.send(&bob_at(), b"moved").await.unwrap();
    assert_eq!(texts(&read(&mut w.bob).await), ["moved"]);
    let old = w.bob.export_state_sealed().await.unwrap();
    w.bob.send(&alice_at(), b"moves on").await.unwrap();
    settle(&mut [&mut second]).await;
    let new = w.bound_by_words("alice", &w.alices_words).await;
    let mut third = moved(&mut second, 9, new, 10).await;
    w.bob = w.bob.restart(&old, w.clock).await;
    let outcome = w.bob.restore_outcome();
    assert_eq!(outcome, tacenta_client::RestoreOutcome::SessionsDiscarded);

    // The directory stops at each question in turn: where her devices are,
    // the keys of the one there, her newer list, and where that one is.
    for answers in [0, 1, 1, 2] {
        w.run.gate.left.store(answers, Ordering::SeqCst);
        let refused = w.bob.send(&alice_at(), b"hi").await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Network, "{refused:?}");
        assert_eq!(w.run.gate.left.load(Ordering::SeqCst), 0);
    }
    w.run.gate.left.store(usize::MAX, Ordering::SeqCst);
    w.bob.send(&alice_at(), b"hi").await.unwrap();
    assert_eq!(texts(&read(&mut third).await), ["hi"]);
}
