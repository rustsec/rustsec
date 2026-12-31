//! `rustsec-admin list-affected-versions` subcommand
//!
//! Can be used to verify that the version specification in the advisory
//! had the desired effect and matches only the versions you want it to.

use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow};
use clap::Parser;
use rustsec::{Advisory, Database};
use tame_index::index::RemoteSparseIndex;

use crate::{crates_index, lock::acquire_cargo_package_lock, terminal::status_ok};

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

/// Lists all versions for a crate and prints info on which ones are affected
struct AffectedVersionLister {
    /// Loaded crates.io index
    crates_index: RemoteSparseIndex,

    /// Loaded Advisory DB
    advisory_db: Database,
}

impl AffectedVersionLister {
    /// Load the database at the given path
    fn new(repo_path: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let repo_path = repo_path.into();
        let advisory_db = Database::open(&repo_path)?;

        Ok(Self {
            crates_index: crates_index()?,
            advisory_db,
        })
    }

    /// Borrow the loaded advisory database
    fn advisory_db(&self) -> &Database {
        &self.advisory_db
    }

    /// List affected and unaffected crate versions for a given advisory
    fn process_one_advisory(&self, advisory: &Advisory) {
        status_ok!(
            "Loaded",
            "{} for '{}'",
            advisory.id(),
            advisory.metadata.package
        );
        let crate_name = advisory.metadata.package.as_str();
        let lock = acquire_cargo_package_lock().unwrap();
        let crate_info = self
            .crates_index
            .krate(crate_name.try_into().unwrap(), true, &lock)
            .unwrap()
            .unwrap_or_else(|| panic!("expected crate {crate_name} to exist"));
        for version in crate_info.versions {
            let parsed_version = rustsec::Version::parse(&version.version).unwrap();
            if advisory.versions.is_vulnerable(&parsed_version) {
                println!("{} vulnerable", version.version)
            } else {
                println!("{} OK", version.version)
            }
        }
    }

    /// List affected and unaffected crate versions for all advisories
    fn process_all_advisories(&self) -> anyhow::Result<()> {
        for advisory in self.advisory_db.iter() {
            // We currently only support crate versions, not advisories against Rust versions
            if advisory.metadata.collection.unwrap() != rustsec::Collection::Crates {
                continue;
            }
            self.process_one_advisory(advisory);
        }
        Ok(())
    }
}
