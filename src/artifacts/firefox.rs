//! Firefox `places.sqlite`: history (`moz_places`, `moz_historyvisits`) and, since Firefox 26,
//! downloads (the `downloads/*` annotations in `moz_annos`).
//!
//! Written against [`forensic_rs::traits::db::ForensicDb`], like [`super::browser_history`].
//! Unlike it, a column that is missing or NULL stays `None`: Firefox leaves `title`,
//! `last_visit_date` and others NULL for real, and a `0` or `""` would read as a fact.
//!
//! Times are PRTime, microseconds since the Unix epoch. Visit types (`moz_historyvisits.visit_type`)
//! are Firefox's `nsINavHistoryService::TRANSITION_*` values.
//!
//! Schema reference: `toolkit/components/places/Database.cpp` and `nsPlacesTables.h`.

use std::collections::BTreeMap;

use forensic_rs::dictionary;
use forensic_rs::err::ForensicResult;
use forensic_rs::prelude::*;
use forensic_rs::traits::db::{ForensicDb, ForensicRows};

use crate::artifacts::TableScan;
use crate::artifacts::discovery::{discover, is_database, open_database};

/// The ForensicArtifacts definition of `places.sqlite`, which this parser reads.
pub const DEFINITION: &str = "FirefoxHistory";

const WHO: &str = "FirefoxHistoryParserFactory";

/// `places.sqlite` under a Windows user profile, for a run with no artifact catalog.
const PLACES_GLOBS: [&str; 2] = [
    "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
    "Users/*/AppData/Local/Mozilla/Firefox/Profiles/*/places.sqlite",
];

/// The tables and columns this parser reads; a namesake without them is not Firefox's.
fn places_schema() -> SchemaFingerprint {
    SchemaFingerprint::new()
        .require_table(
            "moz_places",
            [
                "id",
                "url",
                "title",
                "visit_count",
                "hidden",
                "typed",
                "last_visit_date",
            ],
        )
        .require_table(
            "moz_historyvisits",
            ["id", "from_visit", "place_id", "visit_date", "visit_type"],
        )
}

/// One `moz_places` row: a URL Firefox knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    pub id: i64,
    pub url: Option<String>,
    pub title: Option<String>,
    pub visit_count: Option<i64>,
    pub typed: Option<i64>,
    pub hidden: Option<i64>,
    /// PRTime as stored.
    pub last_visit_date_raw: Option<i64>,
}

/// One `moz_historyvisits` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Visit {
    pub id: i64,
    pub place_id: Option<i64>,
    /// The visit this one came from; `None` for none (stored as 0 or NULL).
    pub from_visit: Option<i64>,
    /// PRTime as stored.
    pub visit_date_raw: Option<i64>,
    pub visit_type: Option<i64>,
    /// Older Firefox only.
    pub session: Option<i64>,
}

/// A download, from one place's `downloads/*` annotations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Download {
    /// The place (the source URL) the annotations are on.
    pub place_id: i64,
    /// `downloads/destinationFileURI`, as stored (`file:///C:/Users/...`).
    pub destination_uri: Option<String>,
    /// `downloads/destinationFileName`, as stored.
    pub destination_name: Option<String>,
    /// `dateAdded` of the destination annotation: when the download started (PRTime).
    pub started_raw: Option<i64>,
    /// `downloads/metaData`, the JSON as stored.
    pub metadata: Option<String>,
    /// `state` from the metadata (1 = finished, 3 = failed, 4 = canceled, ...).
    pub state: Option<i64>,
    /// `endTime` from the metadata, milliseconds since the Unix epoch.
    pub end_time_ms: Option<i64>,
    /// `fileSize` from the metadata.
    pub file_size: Option<i64>,
}

fn opt_i64(rows: &dyn ForensicRows, name: &str) -> Option<i64> {
    rows.read_named(name).ok().and_then(|v| v.as_i64())
}

fn opt_str(rows: &dyn ForensicRows, name: &str) -> Option<String> {
    rows.read_named(name).ok().and_then(|v| v.as_str().map(str::to_string))
}

/// PRTime (microseconds since the Unix epoch) as a time; `None` for an absent or zero value.
pub fn prtime(raw: Option<i64>) -> Option<ForensicTimestamp> {
    raw.filter(|&v| v != 0).map(ForensicTimestamp::from_unix_micros)
}

/// The name of a `visit_type`.
pub fn visit_type_name(visit_type: i64) -> &'static str {
    match visit_type {
        1 => "link",
        2 => "typed",
        3 => "bookmark",
        4 => "embed",
        5 => "redirect_permanent",
        6 => "redirect_temporary",
        7 => "download",
        8 => "framed_link",
        9 => "reload",
        _ => "unknown",
    }
}

/// Every `moz_places` row. Drops the note of an incomplete scan: use
/// [`scan_places`] to keep it.
pub fn read_places(db: &dyn ForensicDb) -> ForensicResult<Vec<Place>> {
    Ok(scan_places(db)?.records)
}

/// [`read_places`], with what the walk lost.
pub fn scan_places(db: &dyn ForensicDb) -> ForensicResult<TableScan<Place>> {
    let table = db.table("moz_places")?;
    let mut rows = table.iter_rows()?;
    let mut out = TableScan::empty();
    while rows.next()? {
        let r = rows.as_ref();
        out.records.push(Place {
            id: opt_i64(r, "id").unwrap_or_default(),
            url: opt_str(r, "url"),
            title: opt_str(r, "title"),
            visit_count: opt_i64(r, "visit_count"),
            typed: opt_i64(r, "typed"),
            hidden: opt_i64(r, "hidden"),
            last_visit_date_raw: opt_i64(r, "last_visit_date"),
        });
    }
    out.note("moz_places", rows.as_ref());
    Ok(out)
}

/// Every `moz_historyvisits` row. Drops the note of an incomplete scan: use
/// [`scan_visits`] to keep it.
pub fn read_visits(db: &dyn ForensicDb) -> ForensicResult<Vec<Visit>> {
    Ok(scan_visits(db)?.records)
}

/// [`read_visits`], with what the walk lost.
pub fn scan_visits(db: &dyn ForensicDb) -> ForensicResult<TableScan<Visit>> {
    let table = db.table("moz_historyvisits")?;
    let has_session = table.columns().iter().any(|c| c.name == "session");
    let mut rows = table.iter_rows()?;
    let mut out = TableScan::empty();
    while rows.next()? {
        let r = rows.as_ref();
        out.records.push(Visit {
            id: opt_i64(r, "id").unwrap_or_default(),
            place_id: opt_i64(r, "place_id"),
            from_visit: opt_i64(r, "from_visit").filter(|&v| v != 0),
            visit_date_raw: opt_i64(r, "visit_date"),
            visit_type: opt_i64(r, "visit_type"),
            session: if has_session { opt_i64(r, "session") } else { None },
        });
    }
    out.note("moz_historyvisits", rows.as_ref());
    Ok(out)
}

/// The integer a flat JSON object holds under `"key"`, without a JSON dependency: the metadata
/// Firefox writes is one level deep. `None` when the key is absent or not an integer.
fn json_int(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\"");
    let after = &json[json.find(&needle)? + needle.len()..];
    let after = after.trim_start().strip_prefix(':')?.trim_start();
    let end = after
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(after.len());
    after[..end].parse().ok()
}

/// Every download the `downloads/*` annotations describe, by place. A database without
/// `moz_annos` (or without download annotations) has none. Drops the note of an incomplete scan: use
/// [`scan_downloads`] to keep it.
pub fn read_downloads(db: &dyn ForensicDb) -> ForensicResult<Vec<Download>> {
    Ok(scan_downloads(db)?.records)
}

/// [`read_downloads`], with what the walk lost.
pub fn scan_downloads(db: &dyn ForensicDb) -> ForensicResult<TableScan<Download>> {
    let tables = db.list_tables()?;
    if !tables.iter().any(|t| t == "moz_annos") || !tables.iter().any(|t| t == "moz_anno_attributes") {
        return Ok(TableScan::empty());
    }
    let mut out = TableScan::empty();
    let mut names: BTreeMap<i64, String> = BTreeMap::new();
    {
        let table = db.table("moz_anno_attributes")?;
        let mut rows = table.iter_rows()?;
        while rows.next()? {
            if let (Some(id), Some(name)) = (opt_i64(rows.as_ref(), "id"), opt_str(rows.as_ref(), "name")) {
                names.insert(id, name);
            }
        }
        out.note("moz_anno_attributes", rows.as_ref());
    }
    let mut downloads: BTreeMap<i64, Download> = BTreeMap::new();
    let table = db.table("moz_annos")?;
    let mut rows = table.iter_rows()?;
    while rows.next()? {
        let r = rows.as_ref();
        let Some(name) = opt_i64(r, "anno_attribute_id").and_then(|id| names.get(&id)) else {
            continue;
        };
        if !name.starts_with("downloads/") {
            continue;
        }
        let Some(place_id) = opt_i64(r, "place_id") else {
            continue;
        };
        let entry = downloads.entry(place_id).or_insert_with(|| Download {
            place_id,
            ..Download::default()
        });
        let content = opt_str(r, "content");
        match name.as_str() {
            "downloads/destinationFileURI" => {
                entry.destination_uri = content;
                entry.started_raw = opt_i64(r, "dateAdded");
            }
            "downloads/destinationFileName" => entry.destination_name = content,
            "downloads/metaData" => {
                if let Some(json) = &content {
                    entry.state = json_int(json, "state");
                    entry.end_time_ms = json_int(json, "endTime");
                    entry.file_size = json_int(json, "fileSize");
                }
                entry.metadata = content;
            }
            _ => {}
        }
    }
    out.note("moz_annos", rows.as_ref());
    out.records = downloads.into_values().collect();
    Ok(out)
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per visit, place and download of
/// every Firefox profile's `places.sqlite`.
///
/// Visits carry `@timestamp` (the visit itself); a place carries its last visit only as a field,
/// since its visits are the events; a download carries its start in `@timestamp` and its end
/// from the metadata. A non-empty `places.sqlite-wal` beside the database is replayed, so the
/// newest committed history is read too; a log that can't be replayed is an `Err` item.
pub struct FirefoxHistoryParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for FirefoxHistoryParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "browser.firefox_history",
                "Firefox history",
                "Firefox places.sqlite: visits, places and downloads",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(CommonArtifact::WebBrowsing(
                WebBrowsingArtifact::BrowserHistory,
            ))])
            .with_requirements(vec![
                Requirement::Database(places_schema()),
                Requirement::Artifact(ArtifactRef::from_static(DEFINITION)),
            ]),
        }
    }
}

impl FirefoxHistoryParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for FirefoxHistoryParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new("FirefoxHistoryParserFactory"),
            )
        })?;
        let discovered = discover(ctx, fs.as_ref(), &[DEFINITION], &PLACES_GLOBS, &["-wal"], WHO)?;
        let schema = places_schema();
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let mut out: Vec<ForensicResult<ForensicData>> = discovered.errors.into_iter().map(Err).collect();
        for found in discovered.files {
            if ctx.is_cancelled() {
                break;
            }
            match is_database(fs.as_ref(), &found, WHO) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    out.push(Err(e));
                    continue;
                }
            }
            let path_str = found.path.to_string();
            let mut wal_errors = Vec::new();
            let opened = open_database(fs.as_ref(), &found.path, WHO, &mut wal_errors);
            out.extend(wal_errors.into_iter().map(Err));
            let db = match opened {
                Ok(db) => db,
                Err(e) => {
                    out.push(Err(e));
                    continue;
                }
            };
            match schema.matches(&db) {
                Ok(true) => {}
                Ok(false) => {
                    forensic_rs::debug!("{WHO}: '{path_str}' isn't a Firefox places database, skipping");
                    continue;
                }
                Err(e) => {
                    out.push(Err(e.with_path(path_str)));
                    continue;
                }
            }
            let source = ctx.register_source(SourceKey::Path(path_str.clone()));
            let context = RecordContext {
                host: &host,
                path: &path_str,
                sid: found.sid.as_deref(),
                found_by: found.found_by,
                definition: found.definition,
            };
            let mint = || source.mint(acquisition, Recovery::Allocated);
            let places = match scan_places(&db) {
                Ok(scan) => {
                    out.extend(scan.errors(&path_str).map(Err));
                    scan.records
                }
                Err(e) => {
                    out.push(Err(e.with_path(path_str.clone())));
                    Vec::new()
                }
            };
            let urls: BTreeMap<i64, &Place> = places.iter().map(|p| (p.id, p)).collect();
            match scan_visits(&db) {
                Ok(scan) => {
                    let errors: Vec<_> = scan.errors(&path_str).map(Err).collect();
                    out.extend(scan.records.into_iter().map(|v| {
                        Ok(visit_record(
                            &context,
                            mint(),
                            urls.get(&v.place_id.unwrap_or(-1)).copied(),
                            v,
                        ))
                    }));
                    out.extend(errors);
                }
                Err(e) => out.push(Err(e.with_path(path_str.clone()))),
            }
            match scan_downloads(&db) {
                Ok(scan) => {
                    let errors: Vec<_> = scan.errors(&path_str).map(Err).collect();
                    out.extend(
                        scan.records
                            .into_iter()
                            .map(|d| Ok(download_record(&context, mint(), urls.get(&d.place_id).copied(), d))),
                    );
                    out.extend(errors);
                }
                Err(e) => out.push(Err(e.with_path(path_str.clone()))),
            }
            out.extend(places.iter().map(|p| Ok(place_record(&context, mint(), p))));
        }
        Ok(ParserRun::pull(out.into_iter()))
    }
}

/// What every record of one database shares.
struct RecordContext<'a> {
    host: &'a str,
    path: &'a str,
    sid: Option<&'a str>,
    found_by: FoundBy,
    definition: Option<&'static str>,
}

fn base(context: &RecordContext<'_>, provenance: ProvenanceId, record_type: &'static str) -> ForensicData {
    let mut data = ForensicData::new(
        context.host,
        Artifact::from(CommonArtifact::WebBrowsing(WebBrowsingArtifact::BrowserHistory)),
        provenance,
    );
    data.set("browser_history.browser", "firefox");
    data.set("browser_history.record_type", record_type);
    // The database, not a file the record is about: a download's file is its destination.
    data.set("browser_history.database", context.path.to_string());
    if let Some(sid) = context.sid {
        data.set(dictionary::USER_ID, sid.to_string());
    }
    data.set(dictionary::ARTIFACT_LOCATED_BY, context.found_by.as_str());
    if let Some(definition) = context.definition {
        data.set(dictionary::ARTIFACT_DEFINITION, definition);
    }
    data
}

fn set_place(data: &mut ForensicData, place: Option<&Place>) {
    let Some(place) = place else { return };
    if let Some(url) = &place.url {
        data.set(dictionary::URL_FULL, url.clone());
    }
    if let Some(title) = &place.title {
        data.set("browser_history.title", title.clone());
    }
}

fn visit_record(
    context: &RecordContext<'_>,
    provenance: ProvenanceId,
    place: Option<&Place>,
    visit: Visit,
) -> ForensicData {
    let mut data = base(context, provenance, "Visit");
    data.set(dictionary::EVENT_ACTION, "browser-visit");
    set_place(&mut data, place);
    data.set("browser_history.visit.id", visit.id);
    if let Some(place_id) = visit.place_id {
        data.set("browser_history.visit.place_id", place_id);
    }
    if let Some(from) = visit.from_visit {
        data.set("browser_history.visit.from_visit", from);
    }
    if let Some(raw) = visit.visit_date_raw {
        data.set("browser_history.visit.date_raw", raw);
    }
    if let Some(ts) = prtime(visit.visit_date_raw) {
        data.set(dictionary::TIMESTAMP, ts);
    }
    if let Some(kind) = visit.visit_type {
        data.set("browser_history.visit.type", kind);
        data.set("browser_history.visit.type_name", visit_type_name(kind));
    }
    if let Some(session) = visit.session {
        data.set("browser_history.visit.session", session);
    }
    data
}

fn place_record(context: &RecordContext<'_>, provenance: ProvenanceId, place: &Place) -> ForensicData {
    let mut data = base(context, provenance, "Place");
    set_place(&mut data, Some(place));
    data.set("browser_history.place.id", place.id);
    let mut int = |field: &'static str, value: Option<i64>| {
        if let Some(value) = value {
            data.set(field, value);
        }
    };
    int("browser_history.place.visit_count", place.visit_count);
    int("browser_history.place.typed", place.typed);
    int("browser_history.place.hidden", place.hidden);
    int("browser_history.place.last_visit_date_raw", place.last_visit_date_raw);
    // The last visit is one of the visit records: a field here, not a second event.
    if let Some(ts) = prtime(place.last_visit_date_raw) {
        data.set("browser_history.place.last_visit_date", ts);
    }
    data
}

fn download_record(
    context: &RecordContext<'_>,
    provenance: ProvenanceId,
    place: Option<&Place>,
    download: Download,
) -> ForensicData {
    let mut data = base(context, provenance, "Download");
    data.set(dictionary::EVENT_ACTION, "browser-download");
    set_place(&mut data, place);
    data.set("browser_history.download.place_id", download.place_id);
    let mut text = |field: &'static str, value: Option<String>| {
        if let Some(value) = value {
            data.set(field, value);
        }
    };
    text("browser_history.download.destination_uri", download.destination_uri);
    text("browser_history.download.destination_name", download.destination_name);
    text("browser_history.download.metadata", download.metadata);
    if let Some(raw) = download.started_raw {
        data.set("browser_history.download.start_raw", raw);
    }
    if let Some(ts) = prtime(download.started_raw) {
        data.set(dictionary::TIMESTAMP, ts);
    }
    if let Some(end) = download.end_time_ms.filter(|&ms| ms != 0) {
        data.set(
            "browser_history.download.end_time",
            ForensicTimestamp::from_unix_millis(end),
        );
    }
    if let Some(state) = download.state {
        data.set("browser_history.download.state", state);
    }
    if let Some(size) = download.file_size {
        data.set(dictionary::FILE_SIZE, size);
    }
    data
}
