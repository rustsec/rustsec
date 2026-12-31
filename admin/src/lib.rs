//! `rustsec-admin` CLI application
//!
//! Administrative tool for the RustSec Advisory Database

#![forbid(unsafe_code)]

pub mod assigner;
pub mod commands;
pub mod linter;
pub mod list_versions;
pub mod lock;
pub mod osv_export;
pub mod terminal;
pub mod web;

use std::collections::BTreeMap as Map;

use tame_index::{SparseIndex, index::RemoteSparseIndex};

/// Get an async crates.io index
pub fn crates_index() -> anyhow::Result<RemoteSparseIndex> {
    Ok(RemoteSparseIndex::new(
        SparseIndex::new(tame_index::IndexLocation::new(
            tame_index::IndexUrl::crates_io(None, None, None)?,
        ))?,
        tame_index::external::reqwest::blocking::ClientBuilder::new()
            .user_agent(format!("rustsec-admin/{}", env!("CARGO_PKG_VERSION")))
            .build()?,
    ))
}
