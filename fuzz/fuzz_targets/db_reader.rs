//! `cargo +nightly fuzz run db_reader`: a hostile SQLite database opened from bytes, its catalog
//! read from `sqlite_schema`, and every table's rows read to the end (interior and leaf b-tree
//! pages, overflow chains) through the `ForensicDb` surface. No input may panic, hang or allocate
//! without bound: a timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seeds: the databases under `artifacts/` (see `AGENTS.md`, "Fuzzing").
#![no_main]

#[path = "common.rs"]
mod common;

use frnsc_sqlite::sqlite::db::SqliteDb;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(db) = SqliteDb::from_bytes(data.to_vec()) else {
        return;
    };
    let _ = db.schema_scan_truncated();
    let _ = db.schema_rows_skipped();
    common::drain_db(&db);
});
