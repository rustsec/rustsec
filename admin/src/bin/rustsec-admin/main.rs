//! Main entry point for the `rustsec-admin` CLI application

#![forbid(unsafe_code)]

use rustsec_admin::{
    application::APPLICATION,
    terminal::{self, ColorChoice},
};

/// Boot the `rustsec-admin` CLI application
fn main() {
    terminal::init(ColorChoice::Auto);
    abscissa_core::boot(&APPLICATION);
}
