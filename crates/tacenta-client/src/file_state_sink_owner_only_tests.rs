//! What [`FileStateSink`]'s file looks like to another user of the machine,
//! and what a save does when something is already at a name it could use.
//!
//! The state holds the device's private keys, so the file and the temporary
//! file a save stages in are owner-only, and neither is reached through a link
//! that is already there.
//!
//! **Why the mode test starts a child process.** The mode a new file gets is
//! the requested mode with the process umask's bits cleared, and the umask is
//! process-wide. The parent test starts this same test binary under
//! `sh -c 'umask 000; ...'`, where a plain create yields `0666`, and reads back
//! what the child wrote; a run under the developer's own `022` or `077` would
//! pass or fail with the shell. The probe file shows the relaxed umask took
//! effect.

use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

const CHILD_DIR: &str = "TACENTA_FILE_STATE_SINK_TEST_DIR";

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tacenta-file-state-sink-{name}-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Runs only under [`the_state_file_is_owner_only_whatever_the_umask`],
/// which starts it under `umask 000`.
#[test]
#[ignore = "started by the_state_file_is_owner_only_whatever_the_umask under umask 000"]
fn sink_child() {
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR).expect("run by the parent test"));
    // What a plain create yields under this umask, so the parent can check the
    // relaxed umask took effect and its `0600` is not vacuous.
    std::fs::File::create(dir.join("probe")).unwrap();
    // A first save creates the file; a second replaces it.
    let fresh = FileStateSink::new(dir.join("fresh.state"));
    fresh.save(b"one").unwrap();
    fresh.save(b"two").unwrap();
    // A file an earlier version or another program left with a wide mode,
    // then saved over.
    std::fs::write(dir.join("replaced.state"), b"old").unwrap();
    FileStateSink::new(dir.join("replaced.state"))
        .save(b"new")
        .unwrap();
}

/// The state file is `0600` when the sink creates it and when it saves over a
/// wider one, whatever the umask, and no temporary file is left behind.
#[test]
fn the_state_file_is_owner_only_whatever_the_umask() {
    let dir = scratch_dir("umask");
    let child = format!("{}::sink_child", module_path!().split_once("::").unwrap().1);
    let out = Command::new("sh")
        .arg("-c")
        .arg(r#"umask 000; exec "$0" --exact "$1" --ignored"#)
        .arg(std::env::current_exe().unwrap())
        .arg(&child)
        .env(CHILD_DIR, &dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(mode(&dir.join("probe")), 0o666, "the umask was not relaxed");
    assert_eq!(mode(&dir.join("fresh.state")), 0o600);
    assert_eq!(mode(&dir.join("replaced.state")), 0o600);
    assert_eq!(
        FileStateSink::new(dir.join("fresh.state")).load().unwrap(),
        Some(b"two".to_vec())
    );
    assert_eq!(
        FileStateSink::new(dir.join("replaced.state"))
            .load()
            .unwrap(),
        Some(b"new".to_vec())
    );
    assert_eq!(names(&dir), ["fresh.state", "probe", "replaced.state"]);
    std::fs::remove_dir_all(&dir).ok();
}

/// A link at the name earlier versions staged a save in is not followed: the
/// file it points at is not written to or changed in mode, no file is created
/// where a dangling one points, and the save still lands as a regular file.
#[test]
fn a_link_at_the_old_staging_name_is_not_followed() {
    let dir = scratch_dir("staging");
    let victim = dir.join("victim");
    std::fs::write(&victim, b"victim").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    let elsewhere = dir.join("elsewhere");

    for (name, target) in [("live", &victim), ("dangling", &elsewhere)] {
        let path = dir.join(format!("{name}.state"));
        symlink(target, dir.join(format!("{name}.state.tmp"))).unwrap();

        let sink = FileStateSink::new(&path);
        sink.save(b"state").unwrap();

        assert_eq!(sink.load().unwrap(), Some(b"state".to_vec()));
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link was renamed onto the sink's file"
        );
    }

    assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    assert_eq!(mode(&victim), 0o644, "what the link points at was changed");
    assert!(!elsewhere.exists(), "a file was created through the link");
    std::fs::remove_dir_all(&dir).ok();
}
