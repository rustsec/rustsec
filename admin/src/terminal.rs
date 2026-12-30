//! Terminal handling (colors, status messages)
//!
//! Presently provides a Cargo-like visual style.

use std::{
    io::{self, Write},
    sync::OnceLock,
};

pub use termcolor::{Color, ColorChoice};
use termcolor::{ColorSpec, StandardStream, WriteColor};

/// Terminal stream
static STDERR: OnceLock<StandardStream> = OnceLock::new();

/// Initialize the terminal subsystem
pub fn init(color_choice: ColorChoice) {
    STDERR
        .set(StandardStream::stderr(color_choice))
        .unwrap_or_else(|_| panic!("terminal stream already initialized!"));
}

/// Print a success status message (in green if colors are enabled)
macro_rules! status_ok {
    ($status:expr, $msg:expr) => {
        $crate::terminal::Status::new()
            .justified()
            .bold()
            .color($crate::terminal::Color::Green)
            .status($status)
            .print_stderr($msg)
            .unwrap();
    };
    ($status:expr, $fmt:expr, $($arg:tt)+) => {
        $crate::terminal::status_ok!($status, format!($fmt, $($arg)+));
    };
}

pub(crate) use status_ok;

/// Print an informational status message (in cyan if colors are enabled)
macro_rules! status_info {
    ($status:expr, $msg:expr) => {
        $crate::terminal::Status::new()
            .justified()
            .bold()
            .color($crate::terminal::Color::Cyan)
            .status($status)
            .print_stderr($msg)
            .unwrap();
    };
    ($status:expr, $fmt:expr, $($arg:tt)+) => {
        $crate::terminal::status_info!($status, format!($fmt, $($arg)+));
    };
}

pub(crate) use status_info;

/// Print an error message (in red if colors are enabled)
macro_rules! status_err {
    ($msg:expr) => {
        $crate::terminal::Status::new()
            .bold()
            .color($crate::terminal::Color::Red)
            .status("error:")
            .print_stderr($msg)
            .unwrap();
    };
    ($fmt:expr, $($arg:tt)+) => {
        $crate::terminal::status_err!(format!($fmt, $($arg)+));
    };
}

pub(crate) use status_err;

/// Status message builder
#[derive(Clone, Debug, Default)]
pub(crate) struct Status {
    /// Should the status be justified?
    justified: bool,

    /// Should colors be bold?
    bold: bool,

    /// Color in which status should be displayed
    color: Option<Color>,

    /// Prefix of the status message (e.g. `Success`)
    status: Option<String>,
}

impl Status {
    /// Create a new status message with default settings
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Justify status on display
    pub(crate) fn justified(mut self) -> Self {
        self.justified = true;
        self
    }

    /// Make colors bold
    pub(crate) fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    /// Set the colors used to display this message
    pub(crate) fn color(mut self, c: Color) -> Self {
        self.color = Some(c);
        self
    }

    /// Set a status message to display
    pub(crate) fn status(mut self, msg: impl ToString) -> Self {
        self.status = Some(msg.to_string());
        self
    }

    /// Print the given message to stderr
    pub(crate) fn print_stderr(self, msg: impl AsRef<str>) -> io::Result<()> {
        let stream = STDERR.get().expect("terminal stream not yet initialized!");
        let mut s = stream.lock();
        s.reset()?;
        s.set_color(ColorSpec::new().set_fg(self.color).set_bold(self.bold))?;

        if let Some(status) = self.status {
            if self.justified {
                write!(s, "{status:>12}")?;
            } else {
                write!(s, "{status}")?;
            }
        }

        s.reset()?;
        let msg = msg.as_ref();
        if !msg.is_empty() {
            writeln!(s, " {msg}")?;
        }
        s.flush()?;

        Ok(())
    }
}
