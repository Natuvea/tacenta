//! `tacenta try` and `tacenta chat`: this terminal as the computer of your
//! phone (decision 0162, G6). Every account is a phone's, so the CLI never
//! makes one. It signs in with your name and password, shows a code for the
//! phone app to scan (Me, then Computer, then Add a computer), shows the six
//! numbers to type on the phone, and then chats with a friend your phone has
//! checked.
//!
//! On a computer whose security chip can hold the key, the terminal stays
//! signed in: its state is sealed under the chip (`keep.rs`), opened with a
//! PIN the TPM limits guesses on (Linux and Windows) or with a finger (a Mac
//! with Touch ID), and the next run signs in with the name, the password and
//! that PIN or finger, with no code to scan. Any other
//! computer keeps nothing: each run is a new computer, which takes the place
//! of the computer the phone had (the phone's list holds one), rather than
//! keep its state somewhere weaker (G7). `--fresh` forgets what was kept.
//!
//! `TACENTA_PRINT_CODE=1` also prints the code as text, for a phone
//! simulator, which has no camera and takes the code pasted.

use std::collections::HashSet;
use std::io::{IsTerminal as _, Write as _};
use std::time::{Duration, Instant};

use tacenta_client::{
    Checked, Client, ComputerSignIn, Content, ErrorKind, Incoming, KeepState, Tenant,
};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::keep::{self, Keep};
use crate::{friendly, print_chat_next, print_journey, resolve_key, tenant};

/// How long to wait for the phone to send its checked friends.
const FRIENDS_WAIT: Duration = Duration::from_secs(30);
const CODE_RAN_OUT: &str =
    "the code ran out before your phone scanned it. Run this again for a new one.";

/// What the command line asked for.
#[derive(Debug, Default, PartialEq)]
struct Asked {
    to: Option<String>,
    key: Option<String>,
    fresh: bool,
}

fn read_args(mut args: impl Iterator<Item = String>) -> Result<Asked, String> {
    let mut asked = Asked::default();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--to" => asked.to = Some(args.next().ok_or("--to needs a friend's name")?),
            "--fresh" => asked.fresh = true,
            other if !other.starts_with('-') && asked.key.is_none() => {
                asked.key = Some(other.to_owned());
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
    }
    Ok(asked)
}

/// `tacenta try|chat [<api-key>] [--to <friend>] [--fresh]`; `step` is where this sits
/// on the getting-started path.
pub(crate) async fn link_cmd(
    args: impl Iterator<Item = String>,
    step: usize,
) -> Result<(), String> {
    let Asked { to, key, fresh } = read_args(args)?;
    print_journey(step);
    print_steps();
    if !std::io::stdin().is_terminal() {
        return Err(
            "this needs a terminal: it asks for your name and password, \
                    and shows a code for your phone to scan"
                .into(),
        );
    }
    let api_key = resolve_key(key)?;
    let handle = tenant(&api_key).await?;
    let deployment = handle.deployment_id();
    let tenant = Tenant::from_handle(handle);

    let name = ask("  your name in the app: ")?;
    if name.is_empty() {
        return Err("no name given".into());
    }
    let keep = match keep::open(&deployment, &name, fresh)? {
        Keep::Kept(keep) => Some(keep),
        Keep::Nothing(why) => {
            eprintln!("  this terminal can't stay signed in: {why}.");
            eprintln!("  It signs in for this run only.");
            None
        }
    };
    let kept = keep.is_some();
    let password = rpassword::prompt_password("  your password: ")
        .map_err(|e| format!("could not read the password: {e}"))?;
    let (client, added_now) = sign_in(&tenant, &name, &password, keep, &show_code, &|numbers| {
        eprintln!();
        eprintln!("  type these numbers on your phone:  {numbers}");
    })
    .await?;
    drop(password);
    eprintln!();
    if !added_now {
        eprintln!("  signed in again as your computer.");
    } else if kept {
        let opens = if cfg!(target_os = "macos") {
            "your finger"
        } else {
            "PIN"
        };
        eprintln!("  this terminal is added to your account and stays signed in on this");
        eprintln!("  computer: next time, your name, password and {opens}, and no code.");
    } else {
        eprintln!("  this terminal is added to your account. It keeps nothing, so it can't");
        eprintln!("  come back once you leave.");
    }
    eprintln!("  To take it off your account: on your phone, Me, then Computer, then");
    eprintln!("  Sign the computer out.");

    // What arrives is printed as it comes; the phone's checked friends come
    // the same way, so read before waiting for them.
    let reader = tokio::spawn(read_messages(client.clone(), |line| println!("{line}")));
    let result = chat(&client, to, FRIENDS_WAIT, &ask, typed_lines).await;
    client.shutdown().await;
    reader.abort();
    result?;
    print_chat_next();
    Ok(())
}

/// Sign in as `name`'s computer: `show` gets the code for the phone to scan,
/// if one is needed, and `numbers` the six to type on it. With the client,
/// whether the phone added it just now.
async fn sign_in(
    tenant: &Tenant,
    name: &str,
    password: &str,
    keep: Option<KeepState>,
    show: &(dyn Fn(&str) -> Result<(), String> + Sync),
    show_numbers: &(dyn Fn(&str) + Sync),
) -> Result<(Client, bool), String> {
    let signed_in = tenant
        .sign_in_computer(name, password, keep)
        .await
        .map_err(|e| match e.kind() {
            ErrorKind::SignInRefused => "that name and password don't match an account. \
                                         Make your account in the phone app first."
                .to_owned(),
            _ => friendly(e),
        })?;
    // A kept computer the phone still has is ready; one it removed or
    // replaced, or none kept, shows a code.
    let link = match signed_in {
        ComputerSignIn::Ready(client) => return Ok((client, false)),
        ComputerSignIn::Link(link) => link,
    };
    show(&link.code())?;
    let mut shown: Option<String> = None;
    loop {
        if let Some(numbers) = link.numbers().await.map_err(friendly)?
            && shown.as_deref() != Some(numbers.as_str())
        {
            show_numbers(&numbers);
            shown = Some(numbers);
        }
        let added = link.finish().await.map_err(|e| match e.kind() {
            ErrorKind::InvalidArgument if shown.is_some() => {
                "the numbers didn't match, or it took too long. Run this again.".to_owned()
            }
            // Scanned in its last moments: nothing was compared.
            ErrorKind::InvalidArgument => CODE_RAN_OUT.to_owned(),
            _ => friendly(e),
        })?;
        if let Some(client) = added {
            return Ok((client, true));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn print_steps() {
    eprintln!("  Your Tacenta account lives on your phone. This terminal signs in");
    eprintln!("  as your computer:");
    eprintln!("    1. Get the Tacenta app on your phone, make your account, and");
    eprintln!("       back it up (Me, then Back up your account).");
    eprintln!("    2. Here: type your name and password.");
    eprintln!("    3. On your phone: Me, then Computer, then Add a computer.");
    eprintln!("       Scan the code shown here, then type the six numbers.");
    eprintln!("  If your phone already has a computer, this terminal takes its place.");
    eprintln!();
}

/// The code as a QR code in the terminal: light squares are drawn, dark
/// ones left as the terminal's background, so it reads on a dark terminal.
fn show_code(code: &str) -> Result<(), String> {
    let drawn = crate::qr::draw(code)?;
    eprintln!();
    eprintln!("  on your phone: Me, then Computer, then Add a computer. Scan this:");
    eprintln!();
    for line in drawn.lines() {
        eprintln!("  {line}");
    }
    eprintln!();
    eprintln!("  the code works for five minutes, once. Waiting for your phone...");
    if std::env::var("TACENTA_PRINT_CODE").as_deref() == Ok("1") {
        eprintln!("  the code as text: {code}");
    }
    Ok(())
}

/// Choose the friend, then send each line typed. `lines` starts reading them
/// only once the friend is chosen, since `ask` reads the same terminal.
async fn chat(
    client: &Client,
    to: Option<String>,
    wait: Duration,
    ask: &(dyn Fn(&str) -> Result<String, String> + Sync),
    lines: impl FnOnce() -> UnboundedReceiver<String>,
) -> Result<(), String> {
    let friends = wait_for_friends(client, wait).await?;
    if friends.is_empty() {
        return Err(
            "your phone has no checked friends yet. Add a friend in the \
                    phone app, then run this again."
                .into(),
        );
    }
    let friend = match to {
        Some(to) => find(&friends, &to).ok_or_else(|| {
            format!("{to} isn't one of your checked friends. Add them in the phone app first.")
        })?,
        None if friends.len() == 1 => friends[0].clone(),
        None => {
            eprintln!("  your friends: {}", names(&friends));
            loop {
                let answer = ask("  who do you want to write to? ")?;
                if let Some(f) = find(&friends, &answer) {
                    break f;
                }
                eprintln!("  {answer} isn't one of them.");
            }
        }
    };
    eprintln!();
    eprintln!(
        "  writing to {}. Messages are end-to-end encrypted: the server sees",
        display(&friend.user)
    );
    eprintln!("  only ciphertext. ctrl-d or /quit to leave.");
    eprintln!();

    let mut lines = lines();
    while let Some(line) = lines.recv().await {
        let msg = line.trim_end_matches(['\n', '\r']);
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "/quit" || trimmed == "/exit" {
            break;
        }
        match client.send(&friend.user, msg).await {
            Ok(_) => println!("    → sent (encrypted)"),
            Err(e) => eprintln!("  ! not sent: {}", friendly(e)),
        }
    }
    Ok(())
}

/// Each line typed, until ctrl-d.
fn typed_lines() -> UnboundedReceiver<String> {
    // stdin blocks, so it is read on its own thread.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        loop {
            let mut line = String::new();
            match stdin.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// The phone sends its checked friends once it has added this computer.
async fn wait_for_friends(client: &Client, wait: Duration) -> Result<Vec<Checked>, String> {
    eprintln!("  getting your friends from your phone...");
    let started = Instant::now();
    loop {
        let friends: Vec<Checked> = client
            .contacts()
            .list()
            .await
            .map_err(friendly)?
            .into_iter()
            .filter(|f| !f.held)
            .collect();
        if !friends.is_empty() || started.elapsed() > wait {
            return Ok(friends);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Everything that arrives, as it arrives, until the client stops.
async fn read_messages(client: Client, say: impl Fn(String)) {
    let me = client.address().user.clone();
    // An item may be given again, and a friend with two devices tells of a
    // delivery twice: each id is shown once.
    let mut shown = HashSet::new();
    let mut messages = client.messages();
    while let Some(item) = messages.next().await {
        match item {
            Ok(item) => {
                if let Some(line) = line_for(&item, &me)
                    && id_of(&item).is_none_or(|id| shown.insert(id.to_owned()))
                {
                    say(line);
                }
            }
            Err(e) => {
                let gone = e.kind() == ErrorKind::AccountDeleted;
                eprintln!("  ! {}", friendly(e));
                if gone {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// The id of a message or of its delivery; what else arrives has none.
fn id_of(item: &Incoming) -> Option<&str> {
    match item {
        Incoming::Message(m) => Some(&m.id),
        Incoming::Sent { id, .. } | Incoming::Delivered { id, .. } => Some(id),
        Incoming::Unreadable { .. } | Incoming::SessionsReset => None,
    }
}

/// What to print for one thing that arrived for `me`; `None` for what is not
/// chat.
fn line_for(item: &Incoming, me: &str) -> Option<String> {
    Some(match item {
        // Someone wrote to you.
        Incoming::Message(m) => format!("  ← {}: {}", display(&m.from), words(&m.content)?),
        // You wrote it on your phone.
        Incoming::Sent { to, content, .. } => {
            format!(
                "  → to {} (from your phone): {}",
                display(to),
                words(content)?
            )
        }
        // It arrived.
        Incoming::Delivered { to, .. } => format!("    ✓ delivered to {}", display(to)),
        Incoming::Unreadable { from } if from == me => {
            "  (some messages you sent from your phone may be missing here)".to_owned()
        }
        Incoming::Unreadable { from } => format!(
            "  ({} sent a message this computer can't read)",
            display(from)
        ),
        Incoming::SessionsReset => "  (some earlier messages can't be shown here)".to_owned(),
    })
}

/// What to show for a message, or `None` for app data, which is not chat.
fn words(content: &Content) -> Option<&str> {
    match content {
        Content::Text(text) => Some(text),
        Content::Location(_) => Some("(a location)"),
        Content::PaymentRequest(_) => Some("(a payment request)"),
        Content::Custom { .. } => None,
        Content::Unsupported => Some("(a message this version can't show)"),
    }
}

/// `tenant/name` as the name alone.
fn display(user: &str) -> &str {
    user.rsplit('/').next().unwrap_or(user)
}

fn names(friends: &[Checked]) -> String {
    friends
        .iter()
        .map(|f| display(&f.user))
        .collect::<Vec<_>>()
        .join(", ")
}

fn find(friends: &[Checked], name: &str) -> Option<Checked> {
    let name = name.trim();
    friends
        .iter()
        .find(|f| display(&f.user).eq_ignore_ascii_case(name))
        .cloned()
}

fn ask(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    std::io::stderr()
        .flush()
        .map_err(|e| format!("could not write: {e}"))?;
    let mut line = String::new();
    let read = std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("could not read input: {e}"))?;
    if read == 0 {
        // ctrl-d: no answer will come, so don't ask again.
        return Err("stopped".into());
    }
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tacenta_accounts::AccountResponse;
    use tacenta_client::{
        DeleteWith, Endpoints, FileStateSink, LinkOutcome, Met, SecureStore, SecureStoreError,
        SoftwareAccountSigner, TenantHandle,
    };
    use tacenta_transport::AccountConnection;

    fn args(line: &str) -> Result<Asked, String> {
        read_args(line.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn the_command_line_is_read_strictly() {
        assert_eq!(args("").unwrap(), Asked::default());
        let asked = args("--fresh tct_your_api_key --to bob").unwrap();
        assert_eq!(asked.key.as_deref(), Some("tct_your_api_key"));
        assert_eq!(asked.to.as_deref(), Some("bob"));
        assert!(asked.fresh);
        // `--fresh` deletes a sign-in, so nothing else is taken for it.
        assert!(!args("tct_your_api_key").unwrap().fresh);
        for bad in ["--to", "--frsh", "key another", "-x"] {
            assert!(args(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_arrives_is_said_in_words() {
        let (bob, me) = ("acme/bob".to_owned(), "acme/alice".to_owned());
        for (item, says) in [
            (
                Incoming::Sent {
                    to: bob.clone(),
                    content: Content::Text("hi".into()),
                    id: "1".into(),
                },
                "→ to bob (from your phone): hi",
            ),
            (
                Incoming::Delivered {
                    to: bob.clone(),
                    id: "1".into(),
                },
                "delivered to bob",
            ),
            (Incoming::Unreadable { from: bob }, "bob sent a message"),
            (
                Incoming::Unreadable { from: me.clone() },
                "messages you sent from your phone",
            ),
            (Incoming::SessionsReset, "earlier messages"),
        ] {
            assert!(line_for(&item, &me).unwrap().contains(says), "{says}");
        }
    }

    async fn tenant() -> Tenant {
        let server = tacenta_server::Server::bind(&tacenta_server::Config {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            directory_port: 0,
            relay_port: 0,
            accounts_port: 0,
            provisioning_port: 0,
            database_url: None,
            data_dir: None,
            tls: None,
            snapshot_interval: None,
            relay_max_total_bytes: None,
            registration_max_per_hour: None,
            registration_policy: None,
            close_tenant_lookup: true,
            max_connections: None,
            user_signups_per_tenant_hour: None,
            open_tenant_signup: true,
        })
        .await
        .unwrap();
        let endpoints = Endpoints {
            directory: server.directory_addr().unwrap(),
            relay: server.relay_addr().unwrap(),
            accounts: server.accounts_addr().unwrap(),
            provisioning: server.provisioning_addr().unwrap(),
        };
        server.deletions().allow();
        tokio::spawn(server.serve());
        let mut admin = AccountConnection::connect(endpoints.accounts)
            .await
            .unwrap();
        let AccountResponse::TenantCreated { api_key, .. } = admin
            .sign_up_tenant("acme", "admin@acme.example", "correct horse")
            .await
            .unwrap()
        else {
            panic!("expected a tenant");
        };
        Tenant::from_handle(TenantHandle::from_endpoints(&api_key, endpoints, None))
    }

    fn password(name: &str) -> String {
        format!("{name} correct horse")
    }

    fn key(n: u8) -> SoftwareAccountSigner {
        SoftwareAccountSigner::from_scalar(&[n; 32]).unwrap()
    }

    /// A phone with its words backed up, so it can add a computer.
    async fn phone(tenant: &Tenant, name: &str, n: u8) -> Client {
        let client = tenant
            .sign_up(name, &password(name), None, Arc::new(key(n)))
            .await
            .unwrap();
        let backup = client.devices().back_up(&key(n)).await.unwrap();
        backup.confirm(&backup.words()).await.unwrap();
        client
    }

    /// Read what arrives, as an open app does.
    fn app_open(client: &Client) {
        tokio::spawn(read_messages(client.clone(), |_| ()));
    }

    async fn check_both(a: (&Client, &str), b: (&Client, &str)) {
        let a_checks = a.0.contacts().check(b.1).await.unwrap();
        let b_checks = b.0.contacts().check(a.1).await.unwrap();
        a_checks.scan(b_checks.code()).await.unwrap();
        b_checks.scan(a_checks.code()).await.unwrap();
        a_checks.confirm(Met::InPerson).await.unwrap();
        b_checks.confirm(Met::InPerson).await.unwrap();
    }

    /// A store whose key and counter outlive the clients, as a chip's do.
    struct Chip(AtomicU64);

    impl SecureStore for Chip {
        fn wrap_key(&self) -> Result<[u8; 32], SecureStoreError> {
            Ok([0x5a; 32])
        }
        fn rollback_counter(&self) -> Result<u64, SecureStoreError> {
            Ok(self.0.load(Ordering::SeqCst))
        }
        fn bump_rollback_counter(&self) -> Result<u64, SecureStoreError> {
            Ok(self.0.fetch_add(1, Ordering::SeqCst) + 1)
        }
    }

    /// What `slot` holds, once it holds something.
    async fn once(slot: &Mutex<Option<String>>) -> String {
        loop {
            if let Some(v) = slot.lock().unwrap().clone() {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Sign this terminal in as Alice's computer, her phone scanning the code
    /// and typing the numbers this terminal showed, each as a person would.
    async fn sign_in_with_phone(
        tenant: &Tenant,
        alice: &Client,
        keep: Option<KeepState>,
    ) -> Client {
        let code = Mutex::new(None);
        let numbers = Mutex::new(None);
        let show = |c: &str| {
            *code.lock().unwrap() = Some(c.to_owned());
            Ok(())
        };
        let show_numbers = |n: &str| {
            let before = numbers.lock().unwrap().replace(n.to_owned());
            assert_eq!(before, None, "shown once");
        };
        let password = password("alice");
        let terminal = sign_in(tenant, "alice", &password, keep, &show, &show_numbers);
        let phone = async {
            let pending = alice.devices().add(&once(&code).await).await.unwrap();
            let typed = once(&numbers).await;
            while !pending.ready().await.unwrap() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            pending.confirm(&typed, &key(1)).await.unwrap()
        };
        let both = async { tokio::join!(terminal, phone) };
        let (terminal, outcome) = tokio::time::timeout(Duration::from_secs(30), both)
            .await
            .expect("the sign-in did not finish");
        assert_eq!(outcome, LinkOutcome::Linked);
        let (client, added_now) = terminal.unwrap();
        assert!(added_now);
        client
    }

    /// `lines` as if typed, then ctrl-d.
    fn typing(lines: &[&str]) -> impl FnOnce() -> UnboundedReceiver<String> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        for l in lines {
            tx.send(format!("{l}\n")).unwrap();
        }
        move || rx
    }

    fn not_asked(q: &str) -> Result<String, String> {
        panic!("asked {q}")
    }

    /// The next `n` texts that reach `client`.
    async fn texts(client: &Client, n: usize) -> Vec<String> {
        let mut out = Vec::new();
        while out.len() < n {
            let item = tokio::time::timeout(Duration::from_secs(20), client.messages().next())
                .await
                .expect("nothing arrived in time")
                .expect("shut down")
                .expect("receiving failed");
            if let Incoming::Message(m) = item
                && let Content::Text(t) = m.content
            {
                out.push(t);
            }
        }
        out
    }

    /// The whole of `tacenta chat` but the typing: a code and six numbers,
    /// the phone's friends, a line each way, and the next run with no code.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_terminal_is_the_phones_computer_and_chats() {
        const WAIT: Duration = Duration::from_secs(20);
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1).await;
        let bob = phone(&tenant, "bob", 2).await;
        check_both((&alice, "alice"), (&bob, "bob")).await;
        app_open(&alice);

        let dir = std::env::temp_dir().join(format!("tacenta-cli-phone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Chip(AtomicU64::new(0)));
        let keep = || {
            Some(KeepState {
                sink: Arc::new(FileStateSink::new(dir.join("state"))),
                store: store.clone(),
            })
        };
        let computer = sign_in_with_phone(&tenant, &alice, keep()).await;
        let said = Arc::new(Mutex::new(Vec::new()));
        let hears = said.clone();
        let reader = tokio::spawn(read_messages(computer.clone(), move |line| {
            hears.lock().unwrap().push(line);
        }));

        // One friend, so nobody is asked who; nothing after /quit is sent.
        chat(
            &computer,
            None,
            WAIT,
            &not_asked,
            typing(&["  hi bob ", "", "   ", " /quit ", "not this"]),
        )
        .await
        .unwrap();
        // By name, however it is typed.
        chat(
            &computer,
            Some(" BOB ".into()),
            WAIT,
            &not_asked,
            typing(&["second", "/exit", "nor this"]),
        )
        .await
        .unwrap();
        assert_eq!(texts(&bob, 2).await, ["  hi bob ", "second"]);
        app_open(&bob);
        // Someone the phone hasn't checked is never written to.
        let unknown = chat(
            &computer,
            Some("carol".into()),
            WAIT,
            &not_asked,
            typing(&["secret"]),
        )
        .await;
        assert!(unknown.is_err_and(|e| e.contains("carol isn't one of your checked friends")));

        bob.send("alice", "hello computer").await.unwrap();
        alice.send("bob", "from the phone").await.unwrap();
        let heard = |what: &str| said.lock().unwrap().iter().any(|l| l.contains(what));
        for _ in 0..200 {
            if heard("← bob: hello computer")
                && heard("delivered to bob")
                && heard("→ to bob (from your phone): from the phone")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(heard("← bob: hello computer"), "{:?}", said.lock().unwrap());
        assert!(heard("delivered to bob"), "{:?}", said.lock().unwrap());
        assert!(
            heard("→ to bob (from your phone): from the phone"),
            "{:?}",
            said.lock().unwrap()
        );

        // A second friend: now it asks, and again after a name it can't find.
        let carol = phone(&tenant, "carol", 3).await;
        check_both((&alice, "alice"), (&carol, "carol")).await;
        for _ in 0..200 {
            if computer.contacts().list().await.unwrap().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let asked = AtomicUsize::new(0);
        let answers = |_: &str| {
            let n = asked.fetch_add(1, Ordering::SeqCst);
            Ok(["dave", "Carol"][n].to_owned())
        };
        chat(&computer, None, WAIT, &answers, typing(&["hi carol"]))
            .await
            .unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert_eq!(texts(&carol, 1).await, ["hi carol"]);
        // ctrl-d at that question ends it.
        let gone = |_: &str| Err("stopped".to_owned());
        assert!(
            chat(&computer, None, WAIT, &gone, typing(&[]))
                .await
                .is_err()
        );
        computer.shutdown().await;
        reader.abort();

        // The next run: the same computer, no code.
        let no_code = |_: &str| panic!("a kept computer shows no code");
        let (again, added_now) = sign_in(
            &tenant,
            "alice",
            &password("alice"),
            keep(),
            &no_code,
            &|_| (),
        )
        .await
        .unwrap();
        assert!(!added_now);
        assert_eq!(again.address(), computer.address());
        again.shutdown().await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Two wrong tries stop the link on the phone: someone may be between the
    /// two devices. The terminal says so and ends, rather than show numbers
    /// nobody will take.
    #[tokio::test(flavor = "multi_thread")]
    async fn numbers_that_do_not_match_end_the_terminals_wait() {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1).await;
        app_open(&alice);
        let code = Mutex::new(None);
        let numbers = Mutex::new(None);
        let show = |c: &str| {
            *code.lock().unwrap() = Some(c.to_owned());
            Ok(())
        };
        let show_numbers = |n: &str| *numbers.lock().unwrap() = Some(n.to_owned());
        let password = password("alice");
        let terminal = sign_in(&tenant, "alice", &password, None, &show, &show_numbers);
        let phone = async {
            let code = once(&code).await;
            let pending = alice.devices().add(&code).await.unwrap();
            let right: u32 = once(&numbers).await.parse().unwrap();
            let wrong = format!("{:06}", (right + 1) % 1_000_000);
            while !pending.ready().await.unwrap() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let first = pending.confirm(&wrong, &key(1)).await.unwrap();
            let second = pending.confirm(&wrong, &key(1)).await.unwrap();
            assert_eq!(
                (first, second),
                (LinkOutcome::TryAgain, LinkOutcome::Stopped)
            );
        };
        let both = async { tokio::join!(terminal, phone).0 };
        let ended = tokio::time::timeout(Duration::from_secs(20), both)
            .await
            .expect("the terminal is still waiting");
        assert!(ended.is_err_and(|e| e.contains("numbers didn't match")));
    }

    /// The phone deletes the account: the open terminal says so once and stops
    /// reading, and the next run says so and what to do, and clears nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_account_is_said_once_and_nothing_is_cleared() {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1).await;
        app_open(&alice);
        let dir = std::env::temp_dir().join(format!("tacenta-cli-deleted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Chip(AtomicU64::new(0)));
        let keep = || {
            Some(KeepState {
                sink: Arc::new(FileStateSink::new(dir.join("state"))),
                store: store.clone(),
            })
        };
        let computer = sign_in_with_phone(&tenant, &alice, keep()).await;
        let reader = tokio::spawn(read_messages(computer.clone(), |_| ()));
        let with = DeleteWith::Current(password("alice"));
        alice.devices().delete_account(&with).await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), reader)
            .await
            .expect("still reading")
            .unwrap();
        computer.shutdown().await;

        let kept = std::fs::read(dir.join("state")).unwrap();
        let no_code = |_: &str| panic!("a deleted account shows no code");
        let password = password("alice");
        let again = sign_in(&tenant, "alice", &password, keep(), &no_code, &|_| ()).await;
        let said = again.err().expect("signed in");
        assert!(
            said.contains("was deleted") && said.contains("--fresh"),
            "{said}"
        );
        assert_eq!(std::fs::read(dir.join("state")).unwrap(), kept);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_password_or_a_phone_with_no_friends_is_said_plainly() {
        let tenant = tenant().await;
        let alice = phone(&tenant, "alice", 1).await;
        app_open(&alice);
        let no_code = |_: &str| panic!("no code before the password holds");
        let wrong = sign_in(&tenant, "alice", "not it", None, &no_code, &|_| ()).await;
        assert!(wrong.is_err_and(|e| e.contains("don't match an account")));

        let computer = sign_in_with_phone(&tenant, &alice, None).await;
        let reader = tokio::spawn(read_messages(computer.clone(), |_| ()));
        let none = chat(
            &computer,
            None,
            Duration::from_secs(2),
            &not_asked,
            typing(&["to nobody"]),
        )
        .await;
        assert!(none.is_err_and(|e| e.contains("no checked friends yet")));
        computer.shutdown().await;
        reader.abort();
    }
}
