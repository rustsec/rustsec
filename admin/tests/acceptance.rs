#![forbid(unsafe_code)]

use std::process::Command;

use rustsec::repository::git;

/// Run `rustsec-admin lint` against a freshly fetched advisory DB repo
#[test]
fn lint_advisory_db() {
    // Fetch the advisory database
    git::Repository::fetch_default_repo().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rustsec-admin"))
        .arg("lint")
        .arg(git::Repository::default_path())
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
