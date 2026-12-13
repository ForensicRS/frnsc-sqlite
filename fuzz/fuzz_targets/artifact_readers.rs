//! `cargo +nightly fuzz run artifact_readers`: the typed readers built on `ForensicDb` (Chromium
//! history, Firefox places, Windows ActivitiesCache) over a hostile database. They look columns up
//! by name and convert values; a catalog whose `CREATE TABLE` text names the right columns with
//! the wrong types, or rows with missing columns, must give an error or a skipped row, never a
//! panic.
#![no_main]

use frnsc_sqlite::artifacts::{activities_cache, browser_history, firefox};
use frnsc_sqlite::sqlite::db::SqliteDb;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(db) = SqliteDb::from_bytes(data.to_vec()) else {
        return;
    };
    let _ = browser_history::read_urls(&db);
    let _ = browser_history::read_visits(&db);
    let _ = firefox::read_places(&db);
    let _ = firefox::read_visits(&db);
    let _ = firefox::read_downloads(&db);
    let _ = activities_cache::read_activities(&db);
    let _ = activities_cache::read_operations(&db);
});
