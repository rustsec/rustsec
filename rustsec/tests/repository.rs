//! Offline tests for cloning and updating an advisory DB with `Repository::fetch`.
//!
//! These need the `git` executable: the clone has to stay usable with stock Git, and
//! `gix` also runs it to serve the local upstream repository.
#![cfg(feature = "git")]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use rustsec::repository::git::Repository;
use tempfile::TempDir;

/// `Repository::fetch` only accepts `https://` URLs, so the Git configuration of the
/// tests maps this one to the local upstream repository.
const URL: &str = "https://advisory-db.invalid/";

/// Holds the path that `fetch_in_new_process` passes to `Repository::fetch`.
const FETCH_INTO: &str = "RUSTSEC_TEST_FETCH_INTO";

/// Stock `git fetch` uses the refspecs that are stored in the clone, which must not
/// update the same ref twice: <https://github.com/rustsec/rustsec/issues/1818>
#[test]
fn stock_git_can_fetch_in_fresh_clone() {
    let fixture = Fixture::new();
    let first = fixture.commit_upstream("first");
    fixture.rustsec_fetch();
    fixture.assert_checked_out(&first, "first");

    // Every fetch that has something to update must work, not only a retry.
    for message in ["second", "third"] {
        let commit = fixture.commit_upstream(message);
        fixture.git(&fixture.db, &["fetch"]);
        assert_eq!(fixture.rev_parse("refs/remotes/origin/main"), commit);
        assert_eq!(fixture.rev_parse("refs/remotes/origin/HEAD"), commit);
    }
    fixture.assert_checked_out(&first, "first");

    // Our own update still moves the checkout to the newest commit.
    let fourth = fixture.commit_upstream("fourth");
    fixture.rustsec_fetch();
    fixture.assert_checked_out(&fourth, "fourth");

    // Stock Git also keeps working after that update.
    let fifth = fixture.commit_upstream("fifth");
    fixture.git(&fixture.db, &["pull", "--ff-only"]);
    assert_eq!(fixture.rev_parse("refs/remotes/origin/main"), fifth);
    fixture.assert_checked_out(&fifth, "fifth");
}

/// Clones that were made before the fix for the issue above also store a refspec for
/// `HEAD`. Our own update makes stock Git work in them.
#[test]
fn stock_git_can_fetch_in_older_clone_after_update() {
    let fixture = Fixture::new();
    fixture.commit_upstream("first");
    fixture.rustsec_fetch();
    fixture.git(
        &fixture.db,
        &[
            "config",
            "--add",
            "remote.origin.fetch",
            "+HEAD:refs/remotes/origin/HEAD",
        ],
    );

    let second = fixture.commit_upstream("second");
    fixture.rustsec_fetch();
    fixture.assert_checked_out(&second, "second");

    let third = fixture.commit_upstream("third");
    fixture.git(&fixture.db, &["fetch"]);
    assert_eq!(fixture.rev_parse("refs/remotes/origin/main"), third);
    assert_eq!(fixture.rev_parse("refs/remotes/origin/HEAD"), third);
}

/// Not a test by itself: `Fixture::rustsec_fetch` runs this in a new process.
#[test]
#[ignore = "run by the other tests"]
fn fetch_in_new_process() {
    let path = env::var_os(FETCH_INTO).expect("only the other tests can run this");
    Repository::fetch(URL, PathBuf::from(path), false, Duration::ZERO).unwrap();
}

/// An upstream repository and the place for its clone, isolated from the Git
/// configuration of the user.
struct Fixture {
    tmp: TempDir,
    upstream: PathBuf,
    db: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let fixture = Self {
            upstream: tmp.path().join("upstream"),
            db: tmp.path().join("advisory-db"),
            tmp,
        };
        fs::write(
            fixture.tmp.path().join(".gitconfig"),
            format!(
                "[user]\nname = Example\nemail = example@example.com\n[url \"{}\"]\ninsteadOf = {URL}\n",
                fixture.upstream.display()
            ),
        )
        .unwrap();
        fs::create_dir(&fixture.upstream).unwrap();
        fixture.git(&fixture.upstream, &["init", "--quiet"]);
        fixture.git(
            &fixture.upstream,
            &["symbolic-ref", "HEAD", "refs/heads/main"],
        );
        fixture
    }

    /// Commits a file that contains `message` to the upstream repository.
    fn commit_upstream(&self, message: &str) -> String {
        fs::write(self.upstream.join("file"), message).unwrap();
        self.git(&self.upstream, &["add", "file"]);
        self.git(&self.upstream, &["commit", "--quiet", "-m", message]);
        self.git(&self.upstream, &["rev-parse", "HEAD"])
    }

    /// Calls `Repository::fetch` in a new process, as the environment of this one can't
    /// be changed safely.
    fn rustsec_fetch(&self) {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .args(["--exact", "fetch_in_new_process", "--ignored"])
            .env(FETCH_INTO, &self.db);
        self.run(command);
    }

    /// Asserts that `main` is checked out at `commit`, and still tracks `origin/main`.
    fn assert_checked_out(&self, commit: &str, content: &str) {
        assert_eq!(self.rev_parse("HEAD"), commit);
        assert_eq!(
            self.git(&self.db, &["symbolic-ref", "HEAD"]),
            "refs/heads/main"
        );
        assert_eq!(
            self.git(&self.db, &["rev-parse", "--symbolic-full-name", "@{u}"]),
            "refs/remotes/origin/main"
        );
        assert_eq!(fs::read_to_string(self.db.join("file")).unwrap(), content);
    }

    fn rev_parse(&self, rev: &str) -> String {
        self.git(&self.db, &["rev-parse", "--verify", rev])
    }

    /// Runs `git` in `dir` and returns its trimmed standard output.
    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let mut command = Command::new("git");
        command.current_dir(dir).args(args);
        self.run(command)
    }

    fn run(&self, mut command: Command) -> String {
        for (name, _) in env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                command.env_remove(name);
            }
        }
        let output = command
            .env("HOME", self.tmp.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap_or_else(|err| panic!("failed to run {command:?}: {err}"));
        assert!(
            output.status.success(),
            "{command:?}: {}\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
}
