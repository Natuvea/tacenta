//! The push settings of the binary: empty ones are not set, as Compose passes
//! those its `.env` lacks, and a service that is half set stops the start.

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const SETTINGS: [&str; 5] = [
    "TACENTA_APNS_KEY",
    "TACENTA_APNS_KEY_ID",
    "TACENTA_APNS_TEAM_ID",
    "TACENTA_APNS_TOPIC",
    "TACENTA_FCM_SERVICE_ACCOUNT",
];

/// What the server says of its push services with these settings, or the
/// error it stops with.
fn starts(settings: &[(&str, &str)]) -> Result<String, String> {
    let mut server = Command::new(env!("CARGO_BIN_EXE_tacenta-server"))
        .envs(
            ["DIRECTORY", "RELAY", "ACCOUNTS", "PROVISIONING"]
                .map(|s| (format!("TACENTA_{s}_PORT"), "0")),
        )
        .env("TACENTA_BIND", "127.0.0.1")
        .env("TACENTA_PUSH_LOG", "")
        .envs(SETTINGS.map(|name| (name, "")))
        .envs(settings.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Read beside the test: a server that starts and never says it would
    // leave it waiting for ever.
    let stdout = BufReader::new(server.stdout.take().unwrap());
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        let says = stdout
            .lines()
            .map_while(Result::ok)
            .find_map(|line| Some(line.trim().strip_prefix("wake push")?.trim().to_owned()));
        let _ = tell.send(says);
    });
    let says = told.recv_timeout(Duration::from_secs(30));
    let _ = server.kill();
    let _ = server.wait();
    let says = says.expect("the server started and said nothing of wake push");
    says.ok_or_else(|| {
        let mut error = String::new();
        let mut stderr = server.stderr.take().unwrap();
        stderr.read_to_string(&mut error).unwrap();
        error
    })
}

#[test]
fn empty_settings_are_off_and_half_a_service_does_not_start() {
    assert_eq!(starts(&[]).unwrap(), "off (no push service set)");
    let half = starts(&[("TACENTA_APNS_KEY", "/run/push/apns.p8")]).unwrap_err();
    assert!(half.contains("TACENTA_APNS_TOPIC is not set"), "{half}");
}

/// The error names the setting, and not what it holds: that may be a key,
/// pasted where its file's name goes.
#[test]
fn a_key_file_that_does_not_read_is_named_by_its_setting() {
    let google = ("TACENTA_FCM_SERVICE_ACCOUNT", "/no/such/file");
    let apple = [
        ("TACENTA_APNS_KEY", "/no/such/file"),
        ("TACENTA_APNS_KEY_ID", "KEY123"),
        ("TACENTA_APNS_TEAM_ID", "TEAM45"),
        ("TACENTA_APNS_TOPIC", "com.example.chat"),
    ];
    for settings in [&[google][..], &apple] {
        let (name, value) = settings[0];
        let error = starts(settings).unwrap_err();
        assert!(error.contains(name), "{error}");
        assert!(!error.contains(value), "{error}");
    }
}
