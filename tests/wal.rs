//! Write-ahead log replay against logs real SQLite wrote (`artifacts/sqlite_wal_synthetic`).

use forensic_rs::traits::db::ForensicDb;
use frnsc_sqlite::sqlite::db::SqliteDb;
use frnsc_sqlite::sqlite::wal::WalEnd;

const DIR: &str = "artifacts/sqlite_wal_synthetic";

fn open(scenario: &str) -> SqliteDb {
    SqliteDb::open_with_wal(
        format!("{DIR}/{scenario}/wal.db"),
        format!("{DIR}/{scenario}/wal.db-wal"),
    )
    .unwrap()
}

fn rows(db: &SqliteDb) -> Vec<(i64, String)> {
    let table = ForensicDb::table(db, "t").unwrap();
    let mut rows = table.iter_rows().unwrap();
    let mut out = Vec::new();
    while rows.next().unwrap() {
        let r = rows.as_ref();
        out.push((
            r.read_named("id").unwrap().as_i64().unwrap(),
            r.read_named("v").unwrap().as_str().unwrap().to_string(),
        ));
    }
    out
}

#[test]
fn a_table_created_in_the_log_is_read_with_its_committed_rows_only() {
    let alone = SqliteDb::open(format!("{DIR}/committed/wal.db")).unwrap();
    assert!(alone.table_names().is_empty(), "the database file alone has no table");

    let db = open("committed");
    assert_eq!(
        rows(&db),
        vec![
            (1, "one, updated".to_string()),
            (3, "three".to_string()),
            (4, "four".to_string()),
            (5, "five ✓".to_string()),
        ],
        "the update and the delete are applied; the uncommitted rows 100 to 299 are not"
    );
    let replay = db.wal().unwrap();
    assert_eq!(replay.transactions, 5);
    assert_eq!((replay.valid_frames, replay.committed_frames), (104, 6));
    assert_eq!(replay.uncommitted_frames, 98);
    // Page 2, the table's only page, was written by all five transactions: the replay reads the
    // last version, and the four before it stay in the log.
    assert_eq!((replay.pages, replay.superseded_frames), (2, 4));
    assert_eq!(replay.end, WalEnd::EndOfLog);
}

#[test]
fn a_restarted_log_is_read_up_to_its_earlier_generation() {
    let db = open("restarted");
    let rows = rows(&db);
    assert_eq!(rows.len(), 11);
    assert!(
        rows[..10]
            .iter()
            .enumerate()
            .all(|(i, (id, v))| *id == i as i64 + 1 && v.starts_with(&format!("row {id} ")))
    );
    assert_eq!(rows[10], (11, "after the restart".to_string()));
    let replay = db.wal().unwrap();
    assert_eq!(
        (replay.valid_frames, replay.committed_frames, replay.transactions),
        (1, 1, 1)
    );
    assert_eq!(replay.end, WalEnd::SaltMismatch);
    assert_eq!(replay.trailing_bytes, 30 * (24 + 4096));

    let alone = SqliteDb::open(format!("{DIR}/restarted/wal.db")).unwrap();
    assert_eq!(self::rows(&alone).len(), 10, "row 11 is only in the log");
}
