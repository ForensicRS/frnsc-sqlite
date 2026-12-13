//! `cargo +nightly fuzz run recovery`: deleted-row recovery over a hostile database: the freelist
//! trunk chain and its freed leaf pages, and the slack of every live leaf page, for every table.
//! A timeout or an out-of-memory report is a finding, like a crash.
#![no_main]

#[path = "common.rs"]
mod common;

use frnsc_sqlite::sqlite::db::SqliteDb;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(db) = SqliteDb::from_bytes(data.to_vec()) else {
        return;
    };
    common::drain_recovery(&db);
});
