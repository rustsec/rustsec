//! Error types

use std::{error::Error as StdError, io};
use thiserror::Error;

/// Kinds of errors
#[derive(Copy, Clone, Debug, Eq, Error, PartialEq)]
pub enum ErrorKind {
    /// Error in configuration file
    #[error("config error")]
    Config,

    /// crates.io index error
    #[error("crates.io index error")]
    CratesIo,

    /// Input/output error
    #[error("I/O error")]
    Io,

    /// Parsing error
    #[error("RustSec error")]
    Parse,

    /// `rustsec` crate errors
    #[error("RustSec error")]
    RustSec,
}

impl ErrorKind {
    /// Create an error from this kind with the given source
    pub fn context(self, source: impl Into<BoxError>) -> Error {
        Error {
            kind: self,
            source: source.into(),
        }
    }
}

/// Error type
#[derive(Debug, Error)]
#[error("{kind}: {source}")]
pub struct Error {
    /// Kind of error
    kind: ErrorKind,

    /// Source of the error
    source: BoxError,
}

impl Error {
    /// Get the kind of error that occurred
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl From<tame_index::Error> for Error {
    fn from(other: tame_index::Error) -> Self {
        ErrorKind::CratesIo.context(other.to_string())
    }
}

impl From<io::Error> for Error {
    fn from(other: io::Error) -> Self {
        ErrorKind::Io.context(other)
    }
}

impl From<rustsec::Error> for Error {
    fn from(other: rustsec::Error) -> Self {
        ErrorKind::RustSec.context(other)
    }
}

/// Box containing a thread-safe + `'static` error suitable for use as a source
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;
