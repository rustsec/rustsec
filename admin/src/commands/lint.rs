//! `rustsec-admin lint` subcommand

use std::path::{Path, PathBuf};

use anyhow::anyhow;
use clap::Parser;

use crate::{linter::Linter, terminal::status_ok};

/// `rustsec-admin lint` subcommand
#[derive(Debug, Default, Parser)]
pub(crate) struct LintCmd {
    /// Path to the advisory database
    #[arg(
        num_args = 1..,
        help = "filesystem path to the RustSec advisory DB git repo"
    )]
    path: Vec<PathBuf>,
    #[arg(short, long, help = "enable verbose output")]
    verbose: bool,
}

impl LintCmd {
    pub(crate) fn run(&self) -> anyhow::Result<()> {
        let repo_path = match self.path.len() {
            0 => Path::new("."),
            1 => self.path[0].as_path(),
            _ => unreachable!(),
        };

        let linter = Linter::new(repo_path)?;

        let advisories = linter.advisory_db().iter();

        // Ensure we're parsing some advisories
        if advisories.len() == 0 {
            return Err(anyhow!("no advisories found!"));
        }

        status_ok!(
            "Loaded",
            "{} security advisories (from {})",
            advisories.len(),
            repo_path.display()
        );

        let invalid_advisory_count = linter.lint(self.verbose)?;

        if invalid_advisory_count != 0 {
            return Err(anyhow!(
                "{invalid_advisory_count} advisories contain errors!"
            ));
        }

        status_ok!("Success", "all advisories are well-formed");
        Ok(())
    }
}
