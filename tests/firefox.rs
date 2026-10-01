//! Firefox `places.sqlite` against the synthetic fixture (`artifacts/firefox_places_synthetic`).

use std::borrow::Cow;
use std::sync::Arc;

use forensic_rs::catalog::{
    ArtifactCatalog, ArtifactDefinition, ArtifactSource, Os, Separator, SliceCatalog, SourceEntry,
};
use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_sqlite::artifacts::firefox::{
    self, FirefoxHistoryParserFactory, prtime, read_downloads, read_places, read_visits,
};
use frnsc_sqlite::sqlite::db::SqliteDb;

const FIXTURE: &str = "artifacts/firefox_places_synthetic/places.sqlite";
const PROFILE: &str = "Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abcd1234.default";

fn db() -> SqliteDb {
    SqliteDb::open(FIXTURE).unwrap()
}

fn ts(iso: &str) -> ForensicTimestamp {
    // PRTime from an ISO time, to compare against the generator's inputs.
    let secs = match iso.split_once('.') {
        Some((s, _)) => s,
        None => iso,
    };
    let (date, time) = secs.split_once('T').unwrap();
    let d: Vec<i64> = date.split('-').map(|x| x.parse().unwrap()).collect();
    let t: Vec<i64> = time.split(':').map(|x| x.parse().unwrap()).collect();
    // Days from civil (Howard Hinnant), enough for test dates.
    let (y, m, dd) = (d[0] - i64::from(d[1] <= 2), d[1], d[2]);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let micros: i64 = iso.split_once('.').map(|(_, f)| f.parse().unwrap()).unwrap_or(0);
    ForensicTimestamp::from_unix_micros((days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2]) * 1_000_000 + micros)
}

#[test]
fn places_keep_null_as_absent() {
    let places = read_places(&db()).unwrap();
    assert_eq!(places.len(), 4);
    let never = places
        .iter()
        .find(|p| p.url.as_deref() == Some("https://www.mozilla.org/firefox/"))
        .unwrap();
    assert_eq!(never.title, None, "NULL stays absent, never an empty string");
    assert_eq!(never.last_visit_date_raw, None);
    assert_eq!(never.visit_count, Some(0));
    let setup = places
        .iter()
        .find(|p| p.url.as_deref() == Some("https://example.org/tools/setup.exe"))
        .unwrap();
    assert_eq!(
        setup.title.as_deref(),
        Some(""),
        "an empty title is a stored empty title"
    );
    let broken = places
        .iter()
        .find(|p| p.url.as_deref() == Some("https://example.org/broken.zip"))
        .unwrap();
    assert_eq!(broken.title.as_deref(), Some("Broken ✗"));
}

#[test]
fn visits_carry_their_time_type_and_chain() {
    let visits = read_visits(&db()).unwrap();
    assert_eq!(visits.len(), 4);
    assert_eq!(visits[0].visit_type, Some(2), "typed");
    assert_eq!(visits[0].from_visit, None, "0 is no previous visit");
    assert_eq!(visits[1].from_visit, Some(visits[0].id));
    assert_eq!(prtime(visits[0].visit_date_raw), Some(ts("2026-02-01T08:00:00")));
    assert_eq!(prtime(visits[1].visit_date_raw), Some(ts("2026-02-01T09:30:00.250000")));
    assert_eq!(firefox::visit_type_name(7), "download");
}

#[test]
fn downloads_come_from_their_annotations_only() {
    let downloads = read_downloads(&db()).unwrap();
    assert_eq!(downloads.len(), 2, "the bookmark annotation is not a download");
    let setup = &downloads[0];
    assert_eq!(setup.destination_name.as_deref(), Some("setup.exe"));
    assert_eq!(
        setup.destination_uri.as_deref(),
        Some("file:///C:/Users/alice/Downloads/setup.exe")
    );
    assert_eq!(setup.state, Some(1));
    assert_eq!(setup.file_size, Some(1_048_576));
    assert_eq!(prtime(setup.started_raw), Some(ts("2026-02-02T10:00:01")));
    // Millisecond precision, so compared as instants.
    let end = ForensicTimestamp::from_unix_millis(setup.end_time_ms.unwrap());
    assert_eq!(
        end.cmp_instant(ts("2026-02-02T10:00:05.500000")),
        std::cmp::Ordering::Equal
    );
    let broken = &downloads[1];
    assert_eq!(broken.state, Some(3));
    assert_eq!(
        broken.file_size, None,
        "a failed download records no size; none is made up"
    );
    assert!(broken.metadata.as_deref().is_some_and(|m| m.contains("\"state\":3")));
}

fn run(sources: TriageSources) -> Vec<ForensicResult<ForensicData>> {
    let triage = TriageContext::new("HOST", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = FirefoxHistoryParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

fn fixture_bytes() -> Vec<u8> {
    std::fs::read(FIXTURE).unwrap()
}

#[test]
fn a_profile_s_records_are_visits_places_and_downloads() {
    let fs = InMemoryVirtualFileSystem::new().with_file(format!("{PROFILE}/places.sqlite"), fixture_bytes());
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
    assert!(
        items.iter().all(Result::is_ok),
        "{:?}",
        items.iter().filter_map(|i| i.as_ref().err()).collect::<Vec<_>>()
    );
    let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
    let count = |kind: &str| {
        records
            .iter()
            .filter(|r| r.field_as_str("browser_history.record_type") == Some(kind))
            .count()
    };
    assert_eq!((count("Visit"), count("Place"), count("Download")), (4, 4, 2));
    for r in &records {
        match r.field_as_str("browser_history.record_type") {
            Some("Visit") | Some("Download") => assert!(r.field(dictionary::TIMESTAMP).is_some()),
            // A place's last visit is one of the visits: not a second event.
            _ => assert!(r.field(dictionary::TIMESTAMP).is_none()),
        }
    }
    let setup = records
        .iter()
        .find(|r| r.field_as_str("browser_history.download.destination_name") == Some("setup.exe"))
        .unwrap();
    assert_eq!(
        setup.field_as_str(dictionary::URL_FULL),
        Some("https://example.org/tools/setup.exe")
    );
}

#[test]
fn a_log_that_is_not_a_wal_is_reported_not_ignored() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{PROFILE}/places.sqlite"), fixture_bytes())
        .with_file(format!("{PROFILE}/places.sqlite-wal"), vec![0u8; 4096]);
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
    let errors: Vec<String> = items
        .iter()
        .filter_map(|i| i.as_ref().err())
        .map(|e| e.to_string())
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("places.sqlite-wal")
            && errors[0].contains("not replayed")
            && errors[0].contains("bad magic"),
        "{errors:?}"
    );
    assert_eq!(
        items.iter().filter(|i| i.is_ok()).count(),
        10,
        "the database is still read"
    );
}

/// `FirefoxHistory` as ForensicArtifacts defines it on Windows, restated.
fn catalog() -> Arc<dyn ArtifactCatalog> {
    Arc::new(
        SliceCatalog::new(vec![ArtifactDefinition {
            name: Cow::Borrowed(firefox::DEFINITION),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(&[
                        Cow::Borrowed(r"%%users.appdata%%\Mozilla\Firefox\Profiles\*\places.sqlite"),
                        Cow::Borrowed(r"%%users.appdata%%\Mozilla\Firefox\Profiles\*\places.sqlite-wal"),
                    ]),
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
fn a_collection_with_its_own_layout_is_found_by_name_and_a_namesake_is_skipped() {
    // Triage-IR's layout: CopiedFiles/firefox/<user>/history/places.sqlite.
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("CopiedFiles/firefox/alice/history/places.sqlite", fixture_bytes())
        .with_file("notes/places.sqlite", b"not a database".to_vec());
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).catalog(catalog()).build());
    assert!(items.iter().all(Result::is_ok));
    let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
    assert_eq!(records.len(), 10);
    assert!(
        records
            .iter()
            .all(|r| r.field_as_str(dictionary::ARTIFACT_LOCATED_BY) == Some("file_name")
                && r.field_as_str(dictionary::ARTIFACT_DEFINITION) == Some(firefox::DEFINITION))
    );
}
