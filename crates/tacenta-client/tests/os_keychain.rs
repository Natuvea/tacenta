//! `OsKeychainStore` against the real keychain of the machine it runs on. It
//! writes and then removes items under a random service name, so it runs only
//! when asked: `TACENTA_KEYCHAIN_TEST=1 cargo test -p tacenta-client --test os_keychain`.
use std::process::Command;
use tacenta_client::{OsKeychainStore, SecureStore, SecureStoreError};

fn asked() -> bool {
    std::env::var("TACENTA_KEYCHAIN_TEST").as_deref() == Ok("1")
}

fn tool(args: &[&str], input: &str) {
    use std::io::Write;
    let (program, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
        ("/usr/bin/security", args.to_vec())
    } else {
        ("secret-tool", args.to_vec())
    };
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait().unwrap();
}

fn remove(service: &str) {
    for account in ["state-wrap-key.v1", "state-rollback-counter.v1"] {
        if cfg!(target_os = "macos") {
            tool(
                &["delete-generic-password", "-s", service, "-a", account],
                "",
            );
        } else {
            tool(&["clear", "service", service, "account", account], "");
        }
    }
}

fn overwrite(service: &str, account: &str, value: &str) {
    if cfg!(target_os = "macos") {
        tool(
            &["-i"],
            &format!("add-generic-password -U -s {service} -a {account} -w {value}\n"),
        );
    } else {
        tool(
            &["store", "--label=t", "service", service, "account", account],
            value,
        );
    }
}

#[test]
fn a_stable_key_a_counter_that_only_goes_up_and_refusals() {
    if !asked() {
        return;
    }
    let service = format!("com.tacenta.keychain-test.{:08x}", rand::random::<u32>());
    let result = std::panic::catch_unwind(|| {
        let store = OsKeychainStore::new(&service).unwrap();
        let key = store.wrap_key().unwrap();
        assert_eq!(store.wrap_key().unwrap(), key);
        assert_eq!(
            OsKeychainStore::new(&service).unwrap().wrap_key().unwrap(),
            key
        );
        assert_eq!(store.rollback_counter().unwrap(), 0);
        assert_eq!(store.bump_rollback_counter().unwrap(), 1);
        assert_eq!(store.bump_rollback_counter().unwrap(), 2);
        assert_eq!(
            OsKeychainStore::new(&service)
                .unwrap()
                .rollback_counter()
                .unwrap(),
            2
        );

        overwrite(&service, "state-rollback-counter.v1", "x1");
        assert!(matches!(
            store.rollback_counter(),
            Err(SecureStoreError::Backend(_))
        ));
        remove(&service);
        overwrite(&service, "state-wrap-key.v1", &"ab".repeat(32));
        assert!(
            matches!(store.rollback_counter(), Err(SecureStoreError::Backend(ref m)) if m.contains("missing")),
            "once the key exists, a missing counter is refused, not read as zero"
        );
    });
    remove(&service);
    result.unwrap();
}
