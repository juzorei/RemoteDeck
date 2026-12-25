use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_remotedeck"))
        .current_dir(dir)
        .env_remove("REMOTEDECK_MASTER_PASSWORD_ENV")
        .env_remove("REMOTEDECK_MASTER_PASSWORD")
        .args(["--db", "profiles.db"])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn export_protects_sqlite_files_and_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(run(
        root,
        &["add", "test", "--protocol", "ssh", "--host", "host.test"]
    )
    .status
    .success());
    let db = root.join("profiles.db");
    fs::create_dir(root.join("sub")).unwrap();
    fs::hard_link(&db, root.join("alias")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&db, root.join("link")).unwrap();
    for output in [
        "sub/../profiles.db",
        "profiles.db",
        "alias",
        #[cfg(unix)]
        "link",
        #[cfg(windows)]
        "PROFILES.DB-JOURNAL",
        "alias-journal",
        "profiles.db-journal",
        "profiles.db-wal",
        "profiles.db-shm",
    ] {
        let result = run(root, &["export", "--output", output]);
        assert!(!result.status.success(), "{output} was overwritten");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("SQLite"),
            "{result:?}"
        );
        assert!(run(root, &["show", "test"]).status.success());
    }
}

#[test]
fn export_refuses_read_only_output_before_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("archive");
    fs::write(&path, b"previous").unwrap();
    let original = path.metadata().unwrap().permissions();
    let mut protected = original.clone();
    protected.set_readonly(true);
    fs::set_permissions(&path, protected).unwrap();
    let result = run(root, &["export", "--output", "archive"]);
    fs::set_permissions(&path, original).unwrap();
    assert!(!result.status.success());
    assert_eq!(fs::read(path).unwrap(), b"previous");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("read-only"),
        "{result:?}"
    );
}

#[test]
fn export_replaces_only_the_output_directory_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let previous = root.join("previous");
    fs::write(&previous, b"previous").unwrap();
    fs::hard_link(&previous, root.join("output")).unwrap();
    let invalid = run(root, &["export", "--output", "output/"]);
    assert!(!invalid.status.success());
    assert_eq!(fs::read(root.join("output")).unwrap(), b"previous");
    let result = run(root, &["export", "--output", "output"]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(previous).unwrap(), b"previous");
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("output")).unwrap()).unwrap();
    assert_eq!(json["version"], 1);
}
