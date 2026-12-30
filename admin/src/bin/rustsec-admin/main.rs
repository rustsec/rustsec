//! Main entry point for the `rustsec-admin` CLI application

#![forbid(unsafe_code)]

use std::env;

use clap::Parser;

use rustsec_admin::{
    commands::AdminCmd,
    terminal::{self, ColorChoice},
};

/// Boot the `rustsec-admin` CLI application
fn main() {
    // Parse command line options
    let command = AdminCmd::parse();

    // Initialize the terminal and tracing subsystems
    terminal::init(ColorChoice::Auto);
    let filter = match command.verbose {
        true => "debug".to_owned(),
        false => env::var("RUST_LOG").unwrap_or_else(|_| "info".to_owned()),
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .try_init()
        .expect("tracing subsystem failed to initialize");

    command.run();
}
