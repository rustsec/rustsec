//! `rustsec-admin` CLI subcommands

mod assign_id;
mod lint;
mod list_affected_versions;
mod osv;
mod sync;
mod version;
mod web;

use std::process::exit;

use clap::Parser;

use self::{
    assign_id::AssignIdCmd, lint::LintCmd, list_affected_versions::ListAffectedVersionsCmd,
    osv::OsvCmd, sync::SyncCmd, version::VersionCmd, web::WebCmd,
};
use crate::terminal::status_err;

/// `rustsec-admin` CLI subcommands
#[derive(Debug, Parser)]
pub(crate) enum AdminSubCmd {
    /// The `lint` subcommand
    #[command(about = "lint Advisory DB and ensure is well-formed")]
    Lint(LintCmd),

    /// The `sync` subcommand
    #[clap(about = "synchronize information from external sources (osv.dev, NVD, etc.)")]
    Sync(SyncCmd),

    /// The `web` subcommand
    #[command(about = "render advisory Markdown files for the rustsec.org web site")]
    Web(WebCmd),

    /// The `version` subcommand
    #[command(about = "display version information")]
    Version(VersionCmd),

    /// The `assign-id` subcommand
    #[command(about = "assigning RUSTSEC ids to new vulnerabilities")]
    AssignId(AssignIdCmd),

    /// The `osv` subcommand
    #[command(about = "export advisories to OSV format")]
    Osv(OsvCmd),

    /// The `version` subcommand
    #[command(about = "list affected crate versions")]
    ListAffectedVersions(ListAffectedVersionsCmd),
}

/// `rustsec-admin` CLI commands
#[derive(Debug, Parser)]
#[command(author, version, about)]
pub struct AdminCmd {
    #[command(subcommand)]
    cmd: AdminSubCmd,

    /// Increase verbosity setting
    #[arg(short = 'v', long, help = "Increase verbosity")]
    pub verbose: bool,
}

impl AdminCmd {
    /// Run the selected subcommand, exiting with an error message if it fails
    pub fn run(&self) {
        let result = match &self.cmd {
            AdminSubCmd::Lint(cmd) => cmd.run(),
            AdminSubCmd::Sync(cmd) => cmd.run(),
            AdminSubCmd::Web(cmd) => {
                cmd.run();
                Ok(())
            }
            AdminSubCmd::Version(cmd) => {
                cmd.run();
                Ok(())
            }
            AdminSubCmd::AssignId(cmd) => cmd.run(),
            AdminSubCmd::Osv(cmd) => cmd.run(),
            AdminSubCmd::ListAffectedVersions(cmd) => cmd.run(),
        };

        if let Err(error) = result {
            // The `Debug` format includes the chain of sources, which is required to properly
            // present some `gix` errors: <https://github.com/rustsec/rustsec/issues/1029>
            status_err!("{:?}", error);
            exit(1);
        }
    }
}
