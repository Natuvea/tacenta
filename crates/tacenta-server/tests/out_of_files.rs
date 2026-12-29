//! A server with no file left for another connection keeps the ones it has,
//! and takes new ones once there is room.
#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

use tacenta_transport::AccountConnection;

#[tokio::test]
async fn a_server_out_of_files_goes_on() {
    goes_on(None, "could not be accepted").await;
}

/// Its regular save needs a file too, and waits.
#[tokio::test]
async fn a_server_out_of_files_saves_later() {
    let dir = std::env::temp_dir().join(format!("tacenta-out-of-files-{}", std::process::id()));
    goes_on(Some(&dir), "the snapshot waits").await;
    std::fs::remove_dir_all(&dir).unwrap();
}

async fn goes_on(data: Option<&std::path::Path>, says: &'static str) {
    let mut command = Command::new("sh");
    if let Some(dir) = data {
        command
            .env("TACENTA_DATA_DIR", dir)
            .env("TACENTA_SNAPSHOT_SECS", "1");
    }
    let mut server = command
        .args(["-c", "ulimit -n 64 && exec \"$0\""])
        .arg(env!("CARGO_BIN_EXE_tacenta-server"))
        .envs(
            ["DIRECTORY", "RELAY", "ACCOUNTS", "PROVISIONING"]
                .map(|s| (format!("TACENTA_{s}_PORT"), "0")),
        )
        .env("TACENTA_BIND", "127.0.0.1")
        .env("TACENTA_TENANT_SIGNUP", "open")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut accounts: Option<SocketAddr> = None;
    let mut out = BufReader::new(server.stdout.take().unwrap()).lines();
    while accounts.is_none() {
        let line = out.next().expect("the server's addresses").unwrap();
        accounts = line
            .trim()
            .strip_prefix("account service")
            .map(|a| a.trim().parse().unwrap());
    }
    let accounts = accounts.unwrap();

    let mut held = AccountConnection::connect(accounts).await.unwrap();
    held.sign_up_tenant("one", "one@example.test", "correct horse")
        .await
        .unwrap();
    let many: Vec<TcpStream> = (0..100)
        .map(|_| TcpStream::connect(accounts).unwrap())
        .collect();
    // The refusal happened, so this tests what it says. Its errors are read
    // to the end: a server that cannot write one would stop for that.
    let errors = BufReader::new(server.stderr.take().unwrap()).lines();
    let (said, mut hears) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in errors.map_while(Result::ok) {
            let _ = said.send(line);
        }
    });
    tokio::time::timeout(Duration::from_secs(20), async {
        while !hears
            .recv()
            .await
            .expect("the server's errors")
            .contains(says)
        {}
    })
    .await
    .expect("the server ran out of files");
    assert_eq!(server.try_wait().unwrap(), None, "the server goes on");
    held.sign_up_tenant("two", "two@example.test", "correct horse")
        .await
        .unwrap();
    drop(many);
    let new = async {
        let mut new = AccountConnection::connect(accounts).await?;
        new.sign_up_tenant("three", "three@example.test", "correct horse")
            .await
    };
    tokio::time::timeout(Duration::from_secs(20), new)
        .await
        .expect("room again")
        .unwrap();
    // The save that waited is made: it holds the last sign-up.
    if let Some(dir) = data {
        let saved = async {
            let email = b"three@example.test";
            loop {
                let accounts = std::fs::read(dir.join("accounts.snapshot")).unwrap_or_default();
                if accounts.windows(email.len()).any(|w| w == email) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), saved)
            .await
            .expect("saved once there is room");
    }
    server.kill().unwrap();
    server.wait().unwrap();
}
