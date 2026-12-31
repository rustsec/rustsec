//! Configuration file tests

use std::{fs, path::Path, process::Output};

use cargo_audit::config::{AuditConfig, OutputFormat};
use tempfile::TempDir;

mod support;

const ID: &str = "RUSTSEC-2024-0001";

#[test]
fn default_output_config() {
    let output = AuditConfig::default().output;
    assert!(output.show_tree);
    assert!(output.deny.is_empty());
    assert_eq!(output.format, OutputFormat::Terminal);
    assert!(!output.quiet);
}

#[test]
fn configured_dependency_trees() {
    for (input, show_tree) in [
        ("", true),
        ("[target]\narch = 'x86_64'", true),
        ("[output]\nquiet = false", true),
        ("[output]\nquiet = false\nshow_tree = true", true),
        ("[output]\nquiet = false\nshow_tree = false", false),
    ] {
        let config: AuditConfig = toml::from_str(input).unwrap();
        assert_eq!(config.output.show_tree, show_tree, "{input}");
    }
}

/// `database.stale` and `output.quiet` default to `false`, so a section that
/// sets only other keys must still parse.
#[test]
fn omitted_stale_and_quiet_default_to_false() {
    let config: AuditConfig = toml::from_str("[database]\nfetch = false").unwrap();
    assert!(!config.database.fetch);
    assert!(!config.database.stale);

    let config: AuditConfig = toml::from_str("[output]\nformat = 'json'").unwrap();
    assert_eq!(config.output.format, OutputFormat::Json);
    assert!(!config.output.quiet);
    assert!(config.output.show_tree);
}

/// Ensure `audit.toml.example` parses as a valid config file
#[test]
fn parse_audit_toml_example() {
    let toml_string = fs::read_to_string("audit.toml.example").unwrap();
    let config: AuditConfig = toml::from_str(&toml_string).unwrap();

    assert_eq!(
        config.database.path.unwrap(),
        Path::new("~/.cargo/advisory-db")
    );
    assert_eq!(
        config.database.url.unwrap(),
        "https://github.com/RustSec/advisory-db.git"
    );
    assert_eq!(config.target.arch(), vec!["x86_64".to_owned()]);
    assert_eq!(
        config.target.os(),
        vec!["linux".to_owned(), "windows".to_owned()]
    );
}

/// Ensure `target.arch` and `target.os` continue to parse when they
/// are specified as a string, and not a list. This is the legacy behavior.
#[test]
fn parser_audit_toml_example() {
    let toml_string = fs::read_to_string("tests/audit.toml.legacy").unwrap();
    let config: AuditConfig = toml::from_str(&toml_string).unwrap();

    assert_eq!(config.target.arch(), vec!["x86_64".to_owned()]);
    assert_eq!(config.target.os(), vec!["linux".to_owned()]);
}

/// #1073: a project `audit.toml` that omits `database.path` must still use the
/// `database.path` set in the home `audit.toml`.
#[test]
fn home_database_path_applies_when_project_file_omits_it() {
    let home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let db = home.path().join("db-global");
    write_advisory_db(&db);
    write_lockfile(project.path());
    fs::write(
        home.path().join("audit.toml"),
        format!("[database]\npath = {}\n", toml_path(&db)),
    )
    .unwrap();
    write_project_config(project.path(), "[advisories]\nignore = []\n");

    let output = run_audit(home.path(), project.path());
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains(ID), "{}", text(&output));
}

/// A `database.path` set in the project `audit.toml` wins over the home file.
#[test]
fn project_database_path_wins_over_home() {
    let home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let db = project.path().join("db-project");
    write_advisory_db(&db);
    write_lockfile(project.path());
    fs::write(
        home.path().join("audit.toml"),
        format!(
            "[database]\npath = {}\n",
            toml_path(&home.path().join("db-missing"))
        ),
    )
    .unwrap();
    write_project_config(
        project.path(),
        &format!("[database]\npath = {}\n", toml_path(&db)),
    );

    let output = run_audit(home.path(), project.path());
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains(ID), "{}", text(&output));
}

/// With only one config file present, that file is read as before.
#[test]
fn a_single_config_file_is_read_as_before() {
    let project = TempDir::new().unwrap();
    let db = project.path().join("db-project");
    write_advisory_db(&db);
    write_lockfile(project.path());
    write_project_config(
        project.path(),
        &format!("[database]\npath = {}\n", toml_path(&db)),
    );
    let home = TempDir::new().unwrap();
    let output = run_audit(home.path(), project.path());
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains(ID), "{}", text(&output));

    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let db = home.path().join("db-global");
    write_advisory_db(&db);
    write_lockfile(project.path());
    fs::write(
        home.path().join("audit.toml"),
        format!("[database]\npath = {}\n", toml_path(&db)),
    )
    .unwrap();
    let output = run_audit(home.path(), project.path());
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains(ID), "{}", text(&output));
}

/// A parse error in the home file is reported when a project file exists,
/// instead of the home file being ignored.
#[test]
fn home_parse_error_is_reported_when_project_file_exists() {
    let home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let db = project.path().join("db-project");
    write_advisory_db(&db);
    write_lockfile(project.path());
    fs::write(home.path().join("audit.toml"), "[database\npath = 1\n").unwrap();
    write_project_config(
        project.path(),
        &format!("[database]\npath = {}\n", toml_path(&db)),
    );

    let output = run_audit(home.path(), project.path());
    assert!(!output.status.success(), "{}", text(&output));
    assert!(
        text(&output).contains("unclosed table"),
        "{}",
        text(&output)
    );
    assert!(!text(&output).contains(ID), "{}", text(&output));
}

/// #585: a leading `~` in `database.path` (as in `audit.toml.example`) must
/// expand to the user's home directory rather than a literal `./~` directory.
#[test]
fn tilde_database_path_expands_to_home_dir() {
    let user_home = TempDir::new().unwrap();
    let cargo_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let db = user_home.path().join(".cargo/advisory-db");
    write_advisory_db(&db);
    write_lockfile(project.path());
    write_project_config(
        project.path(),
        "[database]\npath = \"~/.cargo/advisory-db\"\n",
    );

    let output = support::cargo_audit()
        .current_dir(project.path())
        .env("CARGO_HOME", cargo_home.path())
        .env("HOME", user_home.path())
        .env("USERPROFILE", user_home.path())
        .args(["audit", "--no-fetch", "--no-yanked", "--color", "never"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains(ID), "{}", text(&output));
    assert!(!project.path().join("~").exists());
}

/// #585: a literal leading `~` passed via `--db` (for example when quoted)
/// must also expand to the user's home directory.
#[test]
fn tilde_cli_db_path_expands_to_home_dir() {
    let user_home = TempDir::new().unwrap();
    let cargo_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let db = user_home.path().join("custom-advisory-db");
    write_advisory_db(&db);
    write_lockfile(project.path());

    let output = support::cargo_audit()
        .current_dir(project.path())
        .env("CARGO_HOME", cargo_home.path())
        .env("HOME", user_home.path())
        .env("USERPROFILE", user_home.path())
        .args([
            "audit",
            "--db",
            "~/custom-advisory-db",
            "--no-fetch",
            "--no-yanked",
            "--color",
            "never",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains(ID), "{}", text(&output));
    assert!(!project.path().join("~").exists());
}

/// Writes an advisory database in which `example` below 0.2.0 is affected by `ID`.
fn write_advisory_db(dir: &Path) {
    let crate_dir = dir.join("crates/example");
    fs::create_dir_all(&crate_dir).unwrap();
    fs::write(
        crate_dir.join("RUSTSEC-2024-0001.md"),
        "```toml\n[advisory]\nid = \"RUSTSEC-2024-0001\"\npackage = \"example\"\ndate = \"2024-01-01\"\n\n[versions]\npatched = [\">= 0.2.0\"]\n```\n\n# Test advisory\n\nOffline fixture.\n",
    )
    .unwrap();
}

/// Writes a lockfile in `project` that pins `example` at 0.1.0, which `ID` affects.
fn write_lockfile(project: &Path) {
    fs::write(
        project.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"example\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
}

/// Writes `.cargo/audit.toml` in `project`.
fn write_project_config(project: &Path, text: &str) {
    fs::create_dir_all(project.join(".cargo")).unwrap();
    fs::write(project.join(".cargo/audit.toml"), text).unwrap();
}

/// Runs `cargo audit` in `project` with `home` as `CARGO_HOME` and no `--db`,
/// so the advisory database path comes from the config files.
fn run_audit(home: &Path, project: &Path) -> Output {
    support::cargo_audit()
        .current_dir(project)
        .env("CARGO_HOME", home)
        .args(["audit", "--no-fetch", "--no-yanked", "--color", "never"])
        .output()
        .unwrap()
}

/// Stdout and stderr of a run, for assertion messages and matching.
fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A path as a TOML literal string.
fn toml_path(path: &Path) -> String {
    format!("'{}'", path.display())
}
