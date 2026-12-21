//! A table that could not be read whole must reach the output: through the trait, through
//! the typed readers and through each artifact parser.

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};

use crate::artifacts::activities_cache::{ActivitiesCacheParserFactory, scan_activities};
use crate::artifacts::browser_history::{scan_urls, scan_visits};
use crate::artifacts::firefox::{FirefoxHistoryParserFactory, scan_downloads};
use crate::artifacts::parser::BrowserHistoryParserFactory;
use crate::sqlite::db::SqliteDb;
use crate::test_db::{Damage, chromium, firefox, timeline};

const CHROME: &str = "Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History";
const PLACES: &str = "Users/jdoe/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite";
const ACTIVITIES: &str = "Users/jdoe/AppData/Local/ConnectedDevicesPlatform/L.jdoe/ActivitiesCache.db";

fn note(skipped: u64, truncated: bool) -> Option<IncompleteScan> {
    IncompleteScan::from_counts(skipped, truncated)
}

/// The note a cursor over `table` ends with, after reading every row.
fn through_the_trait(db: &dyn ForensicDb, table: &str) -> (usize, Option<IncompleteScan>) {
    let table = db.table(table).unwrap();
    let mut rows = table.iter_rows().unwrap();
    let mut read = 0;
    while rows.next().unwrap() {
        read += 1;
    }
    (read, rows.incomplete_scan())
}

#[test]
fn a_cursor_behind_the_trait_reports_what_it_lost() {
    let db = SqliteDb::from_bytes(chromium(Damage::TruncatedWalk, Damage::SkippedCell, false)).unwrap();
    assert_eq!(through_the_trait(&db, "urls"), (1, note(0, true)));
    assert_eq!(through_the_trait(&db, "visits"), (1, note(1, false)));

    let clean = SqliteDb::from_bytes(chromium(Damage::None, Damage::None, false)).unwrap();
    assert_eq!(through_the_trait(&clean, "urls"), (1, None));
    assert_eq!(clean.schema_scan_incomplete(), None);
}

#[test]
fn the_typed_readers_return_the_rows_and_the_note() {
    let db = SqliteDb::from_bytes(chromium(Damage::TruncatedWalk, Damage::SkippedCell, false)).unwrap();
    let urls = scan_urls(&db).unwrap();
    assert_eq!(urls.records.len(), 1);
    assert_eq!(urls.incomplete, [("urls", note(0, true).unwrap())]);
    let visits = scan_visits(&db).unwrap();
    assert_eq!(visits.incomplete, [("visits", note(1, false).unwrap())]);

    let db = SqliteDb::from_bytes(firefox(Damage::None, Damage::None, Damage::SkippedCell)).unwrap();
    assert_eq!(
        scan_downloads(&db).unwrap().incomplete,
        [("moz_annos", note(1, false).unwrap())]
    );
    let db = SqliteDb::from_bytes(timeline(Damage::TruncatedWalk)).unwrap();
    assert_eq!(
        scan_activities(&db).unwrap().incomplete,
        [("Activity", note(0, true).unwrap())]
    );
}

#[test]
fn an_unreadable_schema_row_is_reported_but_an_unsupported_table_is_not() {
    let db = SqliteDb::from_bytes(chromium(Damage::None, Damage::None, true)).unwrap();
    assert_eq!(db.schema_scan_incomplete(), note(1, false));
}

fn run(parser: &dyn ArtifactParserFactory, path: &str, bytes: Vec<u8>) -> Vec<ForensicResult<ForensicData>> {
    let fs = InMemoryVirtualFileSystem::new().with_file(path, bytes);
    let sources = TriageSources::builder().vfs(Arc::new(fs)).build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

/// (records, error texts), checking every error is a `Corrupt` one.
fn outcome(items: &[ForensicResult<ForensicData>]) -> (usize, Vec<String>) {
    let errors = items
        .iter()
        .filter_map(|i| i.as_ref().err())
        .inspect(|e| assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}"))
        .map(|e| e.to_string())
        .collect();
    (items.iter().filter(|i| i.is_ok()).count(), errors)
}

fn assert_mentions(errors: &[String], expected: &[&str]) {
    assert_eq!(errors.len(), expected.len(), "{errors:?}");
    for (error, part) in errors.iter().zip(expected) {
        assert!(error.contains(part), "{error:?} lacks {part:?}");
    }
}

#[test]
fn browser_history_puts_each_incomplete_table_in_its_output_after_the_rows() {
    let items = run(
        &BrowserHistoryParserFactory::new(),
        CHROME,
        chromium(Damage::TruncatedWalk, Damage::SkippedCell, false),
    );
    let (records, errors) = outcome(&items);
    assert_eq!(records, 2);
    assert_mentions(&errors, &["table 'urls'", "table 'visits'"]);
    assert!(items[0].is_ok() && items[1].is_err(), "rows come before their note");

    let clean = run(
        &BrowserHistoryParserFactory::new(),
        CHROME,
        chromium(Damage::None, Damage::None, false),
    );
    assert_eq!(outcome(&clean), (2, Vec::new()));
}

#[test]
fn browser_history_reports_a_damaged_schema() {
    let items = run(
        &BrowserHistoryParserFactory::new(),
        CHROME,
        chromium(Damage::None, Damage::None, true),
    );
    assert_mentions(&outcome(&items).1, &["schema"]);
}

#[test]
fn firefox_history_puts_each_incomplete_table_in_its_output() {
    let items = run(
        &FirefoxHistoryParserFactory::new(),
        PLACES,
        firefox(Damage::SkippedCell, Damage::TruncatedWalk, Damage::SkippedCell),
    );
    assert_mentions(
        &outcome(&items).1,
        &["table 'moz_places'", "table 'moz_historyvisits'", "table 'moz_annos'"],
    );
}

#[test]
fn timeline_puts_an_incomplete_table_in_its_output() {
    let items = run(
        &ActivitiesCacheParserFactory::new(),
        ACTIVITIES,
        timeline(Damage::SkippedCell),
    );
    let (records, errors) = outcome(&items);
    assert_eq!(records, 1);
    assert_mentions(&errors, &["table 'Activity'"]);
}

#[test]
fn the_note_reaches_the_pipeline_result() {
    let fs = InMemoryVirtualFileSystem::new().with_file(CHROME, chromium(Damage::None, Damage::TruncatedWalk, false));
    let mut pipeline = TriagePipeline::builder()
        .context(TriageContext::new("TEST-HOST", "default"))
        .parser(Arc::new(BrowserHistoryParserFactory::new()))
        .build()
        .unwrap();
    let result = pipeline
        .run(&TriageSources::builder().vfs(Arc::new(fs)).build())
        .unwrap();
    assert_eq!(result.items_processed, 2);
    assert_eq!(result.errors.total(), 1);
    assert_eq!(result.findings_count, 1);
}
