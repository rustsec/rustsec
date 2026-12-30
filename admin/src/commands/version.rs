//! `rustsec-admin version` subcommand

#![allow(clippy::never_loop)]

use clap::Parser;

/// `rustsec-admin version` subcommand
#[derive(Debug, Default, Parser)]
#[command(author, version, about)]
pub(crate) struct VersionCmd {}

impl VersionCmd {
    /// Print version message
    pub(crate) fn run(&self) {
        println!("rustsec-admin {}", env!("CARGO_PKG_VERSION"));
    }
}
