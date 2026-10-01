//! Windows Timeline `ActivitiesCache.db` against the synthetic fixture
//! (`artifacts/activities_cache_synthetic`).

use std::borrow::Cow;
use std::sync::Arc;

use forensic_rs::catalog::{
    ArtifactCatalog, ArtifactDefinition, ArtifactSource, Os, Separator, SliceCatalog, SourceEntry,
};
use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_sqlite::artifacts::activities_cache::{
    self, ActivitiesCacheParserFactory, Table, application, datetime, read_activities, read_operations,
};
use frnsc_sqlite::sqlite::db::SqliteDb;

const FIXTURE: &str = "artifacts/activities_cache_synthetic/ActivitiesCache.db";
const DIR: &str = "Users/alice/AppData/Local/ConnectedDevicesPlatform/L.alice";

// 2026-03-01T09:00:00Z and the generator's other inputs, as Unix seconds.
const OPENED: i64 = 1_772_355_600;
const FOCUSED: i64 = OPENED + 5;
const DELETED_OPEN: i64 = 1_772_209_200; // 2026-02-27T16:20:00Z

fn db() -> SqliteDb {
    SqliteDb::open(FIXTURE).unwrap()
}

#[test]
fn activities_keep_their_types_times_and_payloads() {
    let activities = read_activities(&db()).unwrap();
    assert_eq!(activities.len(), 6);
    assert!(
        activities
            .iter()
            .all(|a| a.table == Table::Activity && a.operation_type.is_none())
    );
    let open = &activities[0];
    assert_eq!((open.activity_type, open.status), (Some(5), Some(1)));
    assert_eq!(open.start_time, Some(OPENED));
    assert_eq!(open.end_time, Some(0));
    assert_eq!(datetime(open.end_time), None, "0 is no end time, not 1970");
    assert_eq!(open.id.as_ref().map(Vec::len), Some(16));
    let payload = String::from_utf8(open.payload.clone().unwrap()).unwrap();
    assert!(payload.contains(r#""displayText":"notes.txt""#), "{payload}");
    let clipboard = &activities[3];
    assert_eq!(clipboard.activity_type, Some(10));
    assert_eq!(clipboard.payload, None, "a NULL payload stays absent");
    assert!(
        clipboard
            .clipboard_payload
            .as_deref()
            .is_some_and(|c| c.contains("aGVsbG8gd29ybGQ="))
    );
    assert_eq!(activities[4].group.as_deref(), Some("Copy"));
}

#[test]
fn operations_keep_a_deletion_the_activity_table_no_longer_has() {
    let activities = read_activities(&db()).unwrap();
    let operations = read_operations(&db()).unwrap();
    assert_eq!(operations.len(), 2);
    assert!(
        operations
            .iter()
            .all(|o| o.table == Table::ActivityOperation && o.status.is_none())
    );
    assert_eq!(operations[0].operation_order, Some(1));
    assert_eq!(
        operations[0].id, activities[4].id,
        "the copy's upload joins the copy by id"
    );
    let deletion = &operations[1];
    assert_eq!((deletion.operation_type, deletion.activity_type), (Some(3), Some(5)));
    assert_eq!(deletion.start_time, Some(DELETED_OPEN));
    assert!(activities.iter().all(|a| a.id != deletion.id));
}

#[test]
fn an_app_is_named_by_its_executable_first() {
    let notepad = r#"[{"application":"Microsoft.Windows.Notepad","platform":"windows_win32"},{"application":"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe","platform":"x_exe_path"}]"#;
    assert_eq!(
        application(notepad),
        Some((
            "x_exe_path".to_string(),
            r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe".to_string()
        ))
    );
    let uwp = r#"[{"application":"Microsoft.WindowsCalculator_8wekyb3d8bbwe","platform":"packageId"},{"application":"Microsoft.WindowsCalculator_8wekyb3d8bbwe!App","platform":"windows_universal"}]"#;
    assert_eq!(application(uwp).unwrap().0, "windows_universal");
    let web = r#"[{"application":"www.example.org","platform":"host"}]"#;
    assert_eq!(application(web).unwrap().1, "www.example.org");
    assert_eq!(application("not json"), None);
    assert_eq!(application("[]"), None);
}

fn run(sources: TriageSources) -> Vec<ForensicResult<ForensicData>> {
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = ActivitiesCacheParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

fn fixture_bytes() -> Vec<u8> {
    std::fs::read(FIXTURE).unwrap()
}

fn records(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    items.iter().filter_map(|i| i.as_ref().ok()).collect()
}

fn errors(items: &[ForensicResult<ForensicData>]) -> Vec<String> {
    items
        .iter()
        .filter_map(|i| i.as_ref().err())
        .map(|e| e.to_string())
        .collect()
}

#[test]
fn an_account_s_records_are_its_activities_and_operations() {
    let fs = InMemoryVirtualFileSystem::new().with_file(format!("{DIR}/ActivitiesCache.db"), fixture_bytes());
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
    assert_eq!(errors(&items), Vec::<String>::new());
    let records = records(&items);
    assert_eq!(records.len(), 8);
    assert!(
        records
            .iter()
            .all(|r| r.field_as_str(dictionary::USER_NAME) == Some("alice")
                && r.field_as_str(dictionary::ARTIFACT_LOCATED_BY) == Some("location")
                && r.field_as_str(dictionary::ARTIFACT_DEFINITION).is_none())
    );
    let action = |a: &str| {
        records
            .iter()
            .filter(|r| r.field_as_str(dictionary::EVENT_ACTION) == Some(a))
            .count()
    };
    assert_eq!(
        (
            action("timeline-open"),
            action("timeline-in-focus"),
            action("timeline-clipboard"),
            action("timeline-copy-paste"),
            action("timeline-activity"),
        ),
        (2, 2, 1, 2, 1)
    );

    let focus = records
        .iter()
        .find(|r| r.field_as_i64("timeline.active_duration_seconds") == Some(120))
        .unwrap();
    assert_eq!(
        focus.field_as_str("timeline.application"),
        Some(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe")
    );
    assert_eq!(focus.field_as_str("timeline.platform"), Some("x_exe_path"));
    assert_eq!(focus.field_as_str("timeline.payload_type"), Some("UserEngaged"));
    assert_eq!(focus.field_as_str("timeline.user_timezone"), Some("Europe/Madrid"));
    assert_eq!(
        focus.field_as_date(dictionary::TIMESTAMP),
        Some(&ForensicTimestamp::from_unix_secs(FOCUSED))
    );
    assert_eq!(
        focus.field_as_date("timeline.end_time"),
        Some(&ForensicTimestamp::from_unix_secs(FOCUSED + 120))
    );

    let deleted = records
        .iter()
        .find(|r| r.field_as_str("timeline.activity_status_name") == Some("deleted"))
        .unwrap();
    assert_eq!(deleted.field_as_str("timeline.display_text"), Some("Calculadora ✓"));
    assert_eq!(deleted.field_as_str("timeline.platform"), Some("windows_universal"));

    let open = records
        .iter()
        .find(|r| r.field_as_str("timeline.display_text") == Some("notes.txt"))
        .unwrap();
    assert_eq!(
        open.field_as_str("timeline.description"),
        Some(r"C:\Users\alice\Documents\notes.txt")
    );
    assert_eq!(open.field_as_i64("timeline.end_time_raw"), Some(0));
    assert!(open.field("timeline.end_time").is_none(), "no end time is made up");

    let unknown = records
        .iter()
        .find(|r| r.field_as_str(dictionary::EVENT_ACTION) == Some("timeline-activity"))
        .unwrap();
    assert_eq!(unknown.field_as_i64("timeline.activity_type"), Some(99));
    assert!(unknown.field("timeline.activity_type_name").is_none());
    assert!(unknown.field("timeline.payload").is_none());

    let queued_deletion = records
        .iter()
        .find(|r| r.field_as_str("timeline.operation_type_name") == Some("deleted"))
        .unwrap();
    assert_eq!(
        queued_deletion.field_as_str("timeline.table"),
        Some("ActivityOperation")
    );
    assert_eq!(
        queued_deletion.field_as_str("timeline.description"),
        Some(r"C:\Users\alice\Desktop\secret.txt")
    );
    assert_eq!(
        queued_deletion.field_as_date(dictionary::TIMESTAMP),
        Some(&ForensicTimestamp::from_unix_secs(DELETED_OPEN))
    );
}

#[test]
fn a_log_that_is_not_a_wal_is_reported_and_the_database_still_read() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/ActivitiesCache.db"), fixture_bytes())
        .with_file(format!("{DIR}/ActivitiesCache.db-wal"), vec![0u8; 8192])
        .with_file(format!("{DIR}/ActivitiesCache.db-shm"), vec![0u8; 32768]);
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
    let errors = errors(&items);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("ActivitiesCache.db-wal")
            && errors[0].contains("not replayed")
            && errors[0].contains("bad magic"),
        "{errors:?}"
    );
    assert_eq!(records(&items).len(), 8);
}

#[test]
fn the_newest_activity_is_read_from_the_write_ahead_log() {
    let wal = |name: &str| std::fs::read(format!("artifacts/activities_cache_synthetic/wal/{name}")).unwrap();
    let alone =
        InMemoryVirtualFileSystem::new().with_file(format!("{DIR}/ActivitiesCache.db"), wal("ActivitiesCache.db"));
    assert_eq!(
        records(&run(TriageSources::builder().vfs(Arc::new(alone)).build())).len(),
        8
    );

    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/ActivitiesCache.db"), wal("ActivitiesCache.db"))
        .with_file(format!("{DIR}/ActivitiesCache.db-wal"), wal("ActivitiesCache.db-wal"));
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
    assert_eq!(errors(&items), Vec::<String>::new());
    let records = records(&items);
    assert_eq!(records.len(), 9);
    let todo = records
        .iter()
        .find(|r| r.field_as_str("timeline.display_text") == Some("todo.txt"))
        .expect("the activity only the log holds");
    assert_eq!(
        todo.field_as_str("timeline.description"),
        Some(r"C:\Users\alice\Documents\todo.txt")
    );
    assert_eq!(
        todo.field_as_date(dictionary::TIMESTAMP),
        Some(&ForensicTimestamp::from_unix_secs(OPENED + 23 * 3600))
    );
}

/// `WindowsActivitiesCacheDatabase` as ForensicArtifacts defines it, restated.
fn catalog() -> Arc<dyn ArtifactCatalog> {
    Arc::new(
        SliceCatalog::new(vec![ArtifactDefinition {
            name: Cow::Borrowed(activities_cache::DEFINITION),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(&[Cow::Borrowed(
                        r"%%users.localappdata%%\ConnectedDevicesPlatform\L.%%users.username%%\ActivitiesCache.db",
                    )]),
                    separator: Separator::Backslash,
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        }])
        .unwrap(),
    )
}

#[test]
fn with_a_catalog_a_collection_is_searched_by_name_and_a_namesake_is_skipped() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("export/timeline/alice/ActivitiesCache.db", fixture_bytes())
        .with_file("export/other/ActivitiesCache.db", b"not a database".to_vec());
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).catalog(catalog()).build());
    assert_eq!(errors(&items), Vec::<String>::new());
    let records = records(&items);
    assert_eq!(records.len(), 8);
    assert!(
        records
            .iter()
            .all(|r| r.field_as_str(dictionary::ARTIFACT_LOCATED_BY) == Some("file_name")
                && r.field_as_str(dictionary::ARTIFACT_DEFINITION) == Some(activities_cache::DEFINITION)
                && r.field(dictionary::USER_NAME).is_none())
    );
}

#[test]
fn with_a_catalog_an_account_s_database_is_found_at_its_location() {
    let fs = InMemoryVirtualFileSystem::new().with_file(format!("{DIR}/ActivitiesCache.db"), fixture_bytes());
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).catalog(catalog()).build());
    assert_eq!(errors(&items), Vec::<String>::new());
    let records = records(&items);
    assert_eq!(records.len(), 8);
    assert!(
        records
            .iter()
            .all(|r| r.field_as_str(dictionary::ARTIFACT_LOCATED_BY) == Some("location")
                && r.field_as_str(dictionary::ARTIFACT_DEFINITION) == Some(activities_cache::DEFINITION)
                && r.field_as_str(dictionary::USER_NAME) == Some("alice"))
    );
}
