//! The configuration file

use std::{
    fs,
    path::{Path, PathBuf},
    str::FromStr,
};

use rustsec::{WarningKind, advisory, report};
use serde::{Deserialize, Serialize};

use crate::{
    commands::AuditCommand,
    error::{Error, ErrorKind},
};

/// `cargo audit` configuration:
///
/// An optional TOML config file located in `~/.cargo/audit.toml` or
/// `.cargo/audit.toml`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Advisory-related configuration
    #[serde(default)]
    pub advisories: AdvisoryConfig,

    /// Advisory Database configuration
    #[serde(default)]
    pub database: DatabaseConfig,

    /// Output configuration
    #[serde(default)]
    pub output: OutputConfig,

    /// Target-related configuration
    #[serde(default)]
    pub target: TargetConfig,

    /// Configuration for auditing for yanked crates
    #[serde(default)]
    pub yanked: YankedConfig,
}

impl AuditConfig {
    /// Load `audit.toml` (if it exists), overriding it with command-line arguments
    pub fn load(cli: &AuditCommand) -> Result<Self, Error> {
        // Check if the config files exist, and if one does not, ignore it.
        //
        // The current project's `.cargo` configuration directory takes precedence
        // over the current user's home directory configuration. When both exist,
        // every `Option` the project file leaves unset is taken from the home file.

        let mut home_config = None;
        if let Ok(home) = home::cargo_home() {
            let path = home.join(CONFIG_FILE);
            if path.exists() {
                home_config = Some(path);
            }
        };

        let project_config = PathBuf::from("./.cargo").join(CONFIG_FILE);
        let project_config = project_config.exists().then_some(project_config);

        let (project, home) = match (project_config, home_config) {
            (Some(project), Some(home)) => (project, home),
            (Some(path), None) | (None, Some(path)) => {
                let mut config = Self::from_file(&path)?;
                config.apply(cli)?;
                return Ok(config);
            }
            (None, None) => {
                let mut config = Self::default();
                config.apply(cli)?;
                return Ok(config);
            }
        };

        let mut config = Self::from_file(&project)?;
        let home = Self::from_file(&home)?;
        if config.database.path.is_none() {
            config.database.path = home.database.path;
        }
        if config.database.url.is_none() {
            config.database.url = home.database.url;
        }
        if config.advisories.informational_warnings.is_none() {
            config.advisories.informational_warnings = home.advisories.informational_warnings;
        }
        if config.advisories.severity_threshold.is_none() {
            config.advisories.severity_threshold = home.advisories.severity_threshold;
        }
        if config.target.arch.is_none() {
            config.target.arch = home.target.arch;
        }
        if config.target.os.is_none() {
            config.target.os = home.target.os;
        }

        config.apply(cli)?;
        Ok(config)
    }

    /// Read and parse one `audit.toml` file.
    fn from_file(path: &Path) -> Result<Self, Error> {
        let toml_string = fs::read_to_string(path).map_err(|e| {
            ErrorKind::Config.context(format!("couldn't read {}: {e}", path.display()))
        })?;
        toml::from_str(&toml_string).map_err(|e| ErrorKind::Parse.context(e))
    }

    /// Apply overrides from CLI options
    pub fn apply(&mut self, cli: &AuditCommand) -> Result<(), Error> {
        if let Some(db) = &cli.db {
            self.database.path = Some(db.into());
        }

        for advisory_id in &cli.ignore {
            self.advisories.ignore.push(
                advisory_id
                    .parse()
                    .map_err(|e| ErrorKind::Parse.context(e))?,
            );
        }

        if let Some(warn) = cli.warn_unused_ignores {
            self.advisories.warn_unused_ignores = warn;
        }

        self.database.fetch &= !cli.no_fetch;
        self.database.stale |= cli.stale;

        if !cli.target_arch.is_empty() {
            self.target.arch = Some(FilterList::Many(cli.target_arch.clone()));
        }

        if !cli.target_os.is_empty() {
            self.target.os = Some(FilterList::Many(cli.target_os.clone()));
        }

        if let Some(url) = &cli.url {
            self.database.url = Some(url.clone())
        }

        for kind in &cli.deny {
            if *kind == DenyOption::Warnings {
                self.output.deny = DenyOption::all();
            } else {
                self.output.deny.push(*kind);
            }
        }

        self.output.quiet |= cli.quiet;
        if cli.quiet {
            self.output.show_tree = false;
        }

        // Handle output format (--json flag takes precedence for backward compatibility)
        if cli.output_json {
            self.output.format = OutputFormat::Json;
        } else if let Some(format) = cli.output_format {
            self.output.format = format;
        }

        if cli.no_yanked {
            self.yanked.enabled = false;
        }

        Ok(())
    }

    /// Get audit report settings from the configuration
    pub fn report_settings(&self) -> report::Settings {
        let mut settings = report::Settings {
            ignore: self.advisories.ignore.clone(),
            severity: self.advisories.severity_threshold,
            target_arch: self.target.arch(),
            target_os: self.target.os(),
            ..Default::default()
        };

        if let Some(informational_warnings) = &self.advisories.informational_warnings {
            settings
                .informational_warnings
                .clone_from(informational_warnings);
        } else {
            // Alert for all informational packages by default
            settings.informational_warnings = vec![
                advisory::Informational::Unmaintained,
                advisory::Informational::Unsound,
                advisory::Informational::Notice,
            ];
        }

        // Enable warnings for all informational advisories if they are marked deny.
        // Deny only works on the output if a corresponding advisory is found but only the
        // informational categories listed in informational_warnings are reported.
        // This means that if "Unsound" is missing from informational_warnings then deny unsound
        // will not do anything.
        // To fix this always add the corresponding warning category
        let mut insert_if_not_present = |warning| {
            if !settings.informational_warnings.contains(&warning) {
                settings.informational_warnings.push(warning);
            }
        };

        for deny in &self.output.deny {
            match deny {
                DenyOption::Warnings => {
                    insert_if_not_present(advisory::Informational::Notice);
                    insert_if_not_present(advisory::Informational::Unmaintained);
                    insert_if_not_present(advisory::Informational::Unsound);
                    break;
                }
                DenyOption::Unmaintained => {
                    insert_if_not_present(advisory::Informational::Unmaintained)
                }
                DenyOption::Unsound => insert_if_not_present(advisory::Informational::Unsound),
                DenyOption::Yanked => continue,
            };
        }

        settings
    }
}

/// Advisory-related configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryConfig {
    /// Ignore advisories for the given IDs
    #[serde(default)]
    pub ignore: Vec<advisory::Id>,

    /// Warn when ignored advisories no longer affect the audited lockfile
    /// (default: true)
    #[serde(default = "default_true")]
    pub warn_unused_ignores: bool,

    /// Warn for the given types of informational advisories
    pub informational_warnings: Option<Vec<advisory::Informational>>,

    /// CVSS Qualitative Severity Rating Scale threshold to alert at.
    ///
    /// Vulnerabilities with explicit CVSS info which have a severity below
    /// this threshold will be ignored.
    pub severity_threshold: Option<advisory::Severity>,
}

impl Default for AdvisoryConfig {
    fn default() -> Self {
        Self {
            ignore: Vec::new(),
            warn_unused_ignores: true,
            informational_warnings: None,
            severity_threshold: None,
        }
    }
}

/// Advisory Database configuration.
///
/// The advisory database is stored in a Git repository. This section of the
/// configuration stores settings related to it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Path to the local copy of advisory database's git repo (default: ~/.cargo/advisory-db)
    pub path: Option<PathBuf>,

    /// URL to the advisory database's git repo (default: <https://github.com/RustSec/advisory-db>)
    pub url: Option<String>,

    /// Perform a `git fetch` before auditing (default: true)
    #[serde(default = "default_true")]
    pub fetch: bool,

    /// Allow a stale advisory database? (i.e. one which hasn't been updated in 90 days)
    #[serde(default)]
    pub stale: bool,
}

impl DatabaseConfig {
    pub(crate) fn url(&self) -> &str {
        self.url
            .as_ref()
            .map(AsRef::as_ref)
            .unwrap_or(rustsec::repository::git::DEFAULT_URL)
    }

    pub(crate) fn path(&self) -> PathBuf {
        match &self.path {
            Some(path) => expand_tilde(path, home::home_dir),
            None => rustsec::repository::git::Repository::default_path(),
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: None,
            url: None,
            fetch: true,
            stale: false,
        }
    }
}

/// Output configuration
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutputConfig {
    /// Disallow advisories which trigger warnings
    #[serde(default)]
    pub deny: Vec<DenyOption>,

    /// Output format to use
    #[serde(default)]
    pub format: OutputFormat,

    /// Enable quiet mode
    #[serde(default)]
    pub quiet: bool,

    /// Show inverse dependency trees along with advisories (default: true)
    #[serde(default = "default_show_tree")]
    pub show_tree: bool,
}

impl OutputConfig {
    /// Is quiet mode enabled?
    pub fn is_quiet(&self) -> bool {
        self.quiet || self.format == OutputFormat::Json || self.format == OutputFormat::Sarif
    }
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            deny: Vec::new(),
            format: OutputFormat::default(),
            quiet: false,
            show_tree: default_show_tree(),
        }
    }
}

fn default_show_tree() -> bool {
    true
}

/// Warning kinds
#[derive(Copy, Clone, Debug, Deserialize, Eq, Hash, PartialEq, PartialOrd, Serialize, Ord)]
pub enum DenyOption {
    /// Deny all warnings
    #[serde(rename = "warnings")]
    Warnings,

    /// Deny unmaintained dependency warnings
    #[serde(rename = "unmaintained")]
    Unmaintained,

    /// Deny unsound dependency warnings
    #[serde(rename = "unsound")]
    Unsound,

    /// Deny yanked dependency warnings
    #[serde(rename = "yanked")]
    Yanked,
}

impl DenyOption {
    /// Get all of the possible warnings to be denied
    pub fn all() -> Vec<Self> {
        vec![
            Self::Warnings,
            Self::Unmaintained,
            Self::Unsound,
            Self::Yanked,
        ]
    }
    /// Get the warning::Kind that corresponds to self, if applicable
    pub fn get_warning_kind(self) -> &'static [WarningKind] {
        match self {
            Self::Warnings => &[
                WarningKind::Unmaintained,
                WarningKind::Unsound,
                WarningKind::Yanked,
            ],
            Self::Unmaintained => &[WarningKind::Unmaintained],
            Self::Unsound => &[WarningKind::Unsound],
            Self::Yanked => &[WarningKind::Yanked],
        }
    }
}

impl FromStr for DenyOption {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "warnings" => Ok(Self::Warnings),
            "unmaintained" => Ok(Self::Unmaintained),
            "unsound" => Ok(Self::Unsound),
            "yanked" => Ok(Self::Yanked),
            other => Err(ErrorKind::Parse.context(format!("invalid deny option: {other}"))),
        }
    }
}

/// Output format
#[derive(Default, Copy, Clone, Debug, Deserialize, Eq, PartialEq, Serialize, clap::ValueEnum)]
pub enum OutputFormat {
    /// Display JSON
    #[serde(rename = "json")]
    Json,

    /// Display SARIF (Static Analysis Results Interchange Format)
    #[serde(rename = "sarif")]
    Sarif,

    /// Display human-readable output to the terminal
    #[serde(rename = "terminal")]
    #[default]
    Terminal,
}

impl FromStr for OutputFormat {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "terminal" => Ok(Self::Terminal),
            other => Err(ErrorKind::Parse.context(format!("invalid output format: {other}"))),
        }
    }
}

/// Helper enum for configuring filter values
///
/// This enum exists for backwards compatibility reasons.
/// In `cargo-audit` versions `<= 0.20.0` target's config
/// options `arch` and `os` were deserialized from a single
/// string. But following next minor release those values can be
/// configured as a list. Serde's untagged enum provides
/// dispatch that is backwards compatible.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum FilterList<T> {
    /// Legacy, single filter value
    Single(T),
    /// List of filters
    Many(Vec<T>),
}

/// Target configuration
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// Target architecture to find vulnerabilities for
    pub arch: Option<FilterList<String>>,

    /// Target OS to find vulnerabilities for
    pub os: Option<FilterList<String>>,
}

impl TargetConfig {
    /// Returns list of configured target architectures, cloning if needed
    pub fn arch(&self) -> Vec<String> {
        match &self.arch {
            Some(FilterList::Single(single)) => vec![single.clone()],
            Some(FilterList::Many(many)) => many.clone(),
            None => vec![],
        }
    }

    /// Returns list of configured target operating systems, cloning if needed
    pub fn os(&self) -> Vec<String> {
        match &self.os {
            Some(FilterList::Single(single)) => vec![single.clone()],
            Some(FilterList::Many(many)) => many.clone(),
            None => vec![],
        }
    }
}

/// Configuration for auditing for yanked crates
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct YankedConfig {
    /// Is auditing for yanked crates enabled?
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Should the crates.io index be updated before checking for yanked crates?
    #[serde(default = "default_true")]
    pub update_index: bool,
}

impl Default for YankedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            update_index: true,
        }
    }
}

/// Helper function for returning a default of `true`
fn default_true() -> bool {
    true
}

/// Expand a leading `~` path component to the user's home directory.
fn expand_tilde(path: &Path, home_dir: impl FnOnce() -> Option<PathBuf>) -> PathBuf {
    let Ok(rest) = path.strip_prefix("~") else {
        return path.to_path_buf();
    };

    let Some(home) = home_dir().filter(|dir| !dir.as_os_str().is_empty()) else {
        return path.to_path_buf();
    };

    if rest.as_os_str().is_empty() {
        home
    } else {
        home.join(rest)
    }
}

/// Name of the configuration file
///
/// This file allows setting some default auditing options.
const CONFIG_FILE: &str = "audit.toml";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde_replaces_leading_home_component() {
        let home = || Some(PathBuf::from("/home/user"));

        assert_eq!(
            expand_tilde(Path::new("~/.cargo/advisory-db"), home),
            PathBuf::from("/home/user").join(".cargo/advisory-db")
        );
        assert_eq!(
            expand_tilde(Path::new("~"), home),
            PathBuf::from("/home/user")
        );
        assert_eq!(
            expand_tilde(Path::new("~/"), home),
            PathBuf::from("/home/user")
        );
    }

    #[test]
    fn expand_tilde_leaves_non_home_paths_unchanged() {
        let home = || Some(PathBuf::from("/home/user"));

        for path in [
            "~other/.cargo/advisory-db",
            "./~/.cargo/advisory-db",
            "/tmp/~/advisory-db",
            "relative/advisory-db",
        ] {
            assert_eq!(expand_tilde(Path::new(path), home), PathBuf::from(path));
        }
    }

    #[test]
    fn expand_tilde_falls_back_when_home_is_missing_or_empty() {
        let path = Path::new("~/.cargo/advisory-db");
        assert_eq!(expand_tilde(path, || None), path.to_path_buf());
        assert_eq!(
            expand_tilde(path, || Some(PathBuf::new())),
            path.to_path_buf()
        );
    }
}
