//! `rustsec-admin list-affected-versions` subcommand
//!
//! Can be used to verify that the version specification in the advisory
//! had the desired effect and matches only the versions you want it to.

#![allow(clippy::never_loop)]
#![allow(unused_variables)] //TODO

use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow};
use clap::Parser;

use crate::list_versions::AffectedVersionLister;

/// `rustsec-admin list-affected-versions` subcommand
#[derive(Debug, Default, Parser)]
pub(crate) struct ListAffectedVersionsCmd {
    /// Path to the advisory database
    #[arg(
        num_args = 1..,
        help = "filesystem path to the RustSec advisory DB git repo"
    )]
    path: Vec<PathBuf>,
}

impl ListAffectedVersionsCmd {
    pub(crate) fn run(&self) -> anyhow::Result<()> {
        let repo_path = match self.path.len() {
            0 => Path::new("."),
            1 => self.path[0].as_path(),
            _ => unreachable!(),
        };

        let lister = AffectedVersionLister::new(repo_path).with_context(|| {
            format!(
                "error loading advisory DB repo from {}",
                repo_path.display()
            )
        })?;

        // Ensure we're parsing some advisories
        let advisories = lister.advisory_db().iter();
        if advisories.len() == 0 {
            return Err(anyhow!("no advisories found in {}", repo_path.display()));
        }

        lister.process_all_advisories().with_context(|| {
            format!(
                "error listing affected versions for DB {}",
                repo_path.display()
            )
        })
    }
}
