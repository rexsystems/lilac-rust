//! Write to the proxy's console, with the plugin's name in front.

use crate::bindings::lilac::plugin::logging::{log, Level};

pub fn debug(message: impl AsRef<str>) {
    log(Level::Debug, message.as_ref())
}
pub fn info(message: impl AsRef<str>) {
    log(Level::Info, message.as_ref())
}
pub fn warn(message: impl AsRef<str>) {
    log(Level::Warn, message.as_ref())
}
pub fn error(message: impl AsRef<str>) {
    log(Level::Error, message.as_ref())
}
