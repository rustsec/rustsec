//! `rustsec-admin osv` subcommand
//!
//! Exports all advisories to the OSV format defined at
//! <https://github.com/google/osv>

use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Parser;

use crate::osv_export::OsvExporter;

#[derive(Debug, Default, Parser)]
pub(crate) struct OsvCmd {
    /// Path to the advisory database
    #[arg(
        long = "db",
        help = "filesystem path to the RustSec advisory DB git repo"
    )]
    repo_path: Option<PathBuf>,
    /// Path to the output directory
    #[arg(help = "filesystem directory where OSV JSON files will be written")]
    path: Option<PathBuf>,
}

impl OsvCmd {
    pub(crate) fn run(&self) -> anyhow::Result<()> {
        let out_path = match &self.path {
            None => Path::new("."),
            Some(path) => path,
        };

        let repo_path = self.repo_path.as_deref();
        let exporter =
            OsvExporter::new(repo_path).context("failed to fetch the advisory database")?;
        exporter
            .export_all(out_path)
            .with_context(|| format!("failed to export to '{}'", out_path.display()))
    }
}
