//! The directory service for ferrixd: servers whose operators opted in are
//! listed publicly, or counted in anonymous statistics.
//!
//! The protocol is `docs/reference/reporting-protocol.md` in `ferrixd/ferrixd`,
//! version 1.

pub mod address;
pub mod config;
pub mod limits;
pub mod pages;
pub mod report;
pub mod stats;
pub mod store;
pub mod verify;
pub mod web;

/// Seconds since 1970.
#[must_use]
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub const MINUTE: i64 = 60;
pub const HOUR: i64 = 60 * MINUTE;
pub const DAY: i64 = 24 * HOUR;
