//! Structured log lines on stderr, for the journal. No line carries a secret or packet contents;
//! drop logs are rate-limited (`docs/spec/open-port.md`, Logging).
//!
//! Every line is `level=<level> <message>`, the message being `event key=value ...`. Callers pass
//! names, counts and public IDs only: no secret, PSK, chaining key or packet contents.

use std::io::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::config::LogLevel;

static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

/// Sets the most verbose level that is written.
pub fn set_level(level: LogLevel) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Whether `level` is written.
pub fn enabled(level: LogLevel) -> bool {
    level as u8 <= LEVEL.load(Ordering::Relaxed)
}

/// Writes one line, if `level` is enabled. Use [`crate::log!`].
pub fn emit(level: LogLevel, message: std::fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let name = match level {
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
    };
    // A log line that can't be written is lost; there is nowhere else to report it.
    let _ = writeln!(std::io::stderr().lock(), "level={name} {message}");
}

/// `log!(Info, "install peer={} epoch_id={}", name, id)`.
#[macro_export]
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        $crate::logging::emit($crate::config::LogLevel::$level, format_args!($($arg)*))
    };
}
