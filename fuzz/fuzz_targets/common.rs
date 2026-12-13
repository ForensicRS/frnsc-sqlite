//! Shared by the targets: drive every table of a hostile database to the end through the
//! `ForensicDb` surface a pipeline uses.

#![allow(dead_code)]

use forensic_rs::prelude::*;

/// More `next()` calls than any fuzz-sized database holds rows: a cursor still going past this
/// never ends.
pub const MAX_CALLS: usize = 1_000_000;

/// Tables visited per database: a fuzz-sized catalog rarely names more, and each one is a full
/// scan.
pub const MAX_TABLES: usize = 64;

/// Reads every column of every row until the cursor ends. A cursor that never ends is a finding.
pub fn drain_rows(rows: &mut dyn ForensicRows) {
    let columns = rows.column_count();
    let _ = rows.column_names();
    for _ in 0..MAX_CALLS {
        match rows.next() {
            Ok(true) => {
                for i in 0..=columns {
                    let _ = rows.read_ref(i);
                }
                let _ = rows.locus();
            }
            Ok(false) => {
                let _ = rows.scan_report();
                return;
            }
            Err(_) => return,
        }
    }
    panic!("the row cursor did not end after {MAX_CALLS} calls");
}

/// Every table, every row, live rows only.
pub fn drain_db(db: &dyn ForensicDb) {
    let Ok(tables) = db.list_tables() else {
        return;
    };
    for name in tables.iter().take(MAX_TABLES) {
        let Ok(table) = db.table(name) else {
            continue;
        };
        let _ = table.columns();
        let _ = table.row_count();
        if let Ok(mut rows) = table.iter_rows() {
            drain_rows(rows.as_mut());
        };
    }
    // A name that isn't in the catalog.
    let _ = db.table("\u{0}missing");
}

/// Deleted-row recovery (freelist pages and live-page slack) over every table.
pub fn drain_recovery(db: &dyn ForensicDb) {
    let Some(recovery) = db.as_recovery() else {
        return;
    };
    let Ok(tables) = db.list_tables() else {
        return;
    };
    for name in tables.iter().take(MAX_TABLES) {
        if let Ok(mut rows) = recovery.recovered_rows(name) {
            drain_rows(rows.as_mut());
        }
        if let Ok(mut rows) = recovery.slack_rows(name) {
            drain_rows(rows.as_mut());
        };
    }
}
