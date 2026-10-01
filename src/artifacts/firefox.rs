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

use crate::sqlite::db::SqliteDb;

/// The ForensicArtifacts definition of `places.sqlite`, which this parser reads.
pub const DEFINITION: &str = "FirefoxHistory";

/// `places.sqlite` under a Windows user profile, for a run with no artifact catalog.
const PLACES_GLOBS: [&str; 2] = [
    "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
    "Users/*/AppData/Local/Mozilla/Firefox/Profiles/*/places.sqlite",
];

/// What every SQLite 3 database file starts with.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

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

/// Every `moz_places` row.
pub fn read_places(db: &dyn ForensicDb) -> ForensicResult<Vec<Place>> {
    let table = db.table("moz_places")?;
    let mut rows = table.iter_rows()?;
    let mut out = Vec::new();
    while rows.next()? {
        let r = rows.as_ref();
        out.push(Place {
            id: opt_i64(r, "id").unwrap_or_default(),
            url: opt_str(r, "url"),
            title: opt_str(r, "title"),
            visit_count: opt_i64(r, "visit_count"),
            typed: opt_i64(r, "typed"),
            hidden: opt_i64(r, "hidden"),
            last_visit_date_raw: opt_i64(r, "last_visit_date"),
        });
    }
    Ok(out)
}

/// Every `moz_historyvisits` row.
pub fn read_visits(db: &dyn ForensicDb) -> ForensicResult<Vec<Visit>> {
    let table = db.table("moz_historyvisits")?;
    let has_session = table.columns().iter().any(|c| c.name == "session");
    let mut rows = table.iter_rows()?;
    let mut out = Vec::new();
    while rows.next()? {
        let r = rows.as_ref();
        out.push(Visit {
            id: opt_i64(r, "id").unwrap_or_default(),
            place_id: opt_i64(r, "place_id"),
            from_visit: opt_i64(r, "from_visit").filter(|&v| v != 0),
            visit_date_raw: opt_i64(r, "visit_date"),
            visit_type: opt_i64(r, "visit_type"),
            session: if has_session { opt_i64(r, "session") } else { None },
        });
    }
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
/// `moz_annos` (or without download annotations) has none.
pub fn read_downloads(db: &dyn ForensicDb) -> ForensicResult<Vec<Download>> {
    let tables = db.list_tables()?;
    if !tables.iter().any(|t| t == "moz_annos") || !tables.iter().any(|t| t == "moz_anno_attributes") {
        return Ok(Vec::new());
    }
    let mut names: BTreeMap<i64, String> = BTreeMap::new();
    {
        let table = db.table("moz_anno_attributes")?;
        let mut rows = table.iter_rows()?;
        while rows.next()? {
            if let (Some(id), Some(name)) = (opt_i64(rows.as_ref(), "id"), opt_str(rows.as_ref(), "name")) {
                names.insert(id, name);
            }
        }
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
    Ok(downloads.into_values().collect())
}

/// Every `places.sqlite` of this run, with how each was found and the user it belongs to, plus
/// the problems met while looking.
struct Discovered {
    files: Vec<(FPathBuf, FoundBy, Option<String>, bool)>,
    errors: Vec<ForensicError>,
}

fn discover(ctx: &ParseContext<'_>, fs: &dyn FileSystem) -> ForensicResult<Discovered> {
    let has_definition = ctx
        .sources()
        .catalog()
        .is_some_and(|catalog| catalog.get(DEFINITION).is_some());
    if !has_definition {
        let mut found = Vec::new();
        for pattern in PLACES_GLOBS {
            found.extend(fs.glob(pattern)?);
        }
        found.sort();
        found.dedup();
        return Ok(Discovered {
            files: found.into_iter().map(|p| (p, FoundBy::Location, None, false)).collect(),
            errors: Vec::new(),
        });
    }
    let located = ctx.locate_artifact_files(&[DEFINITION])?;
    let mut errors = located.errors;
    errors.extend(located.unresolved.into_iter().map(|u| {
        ForensicError::other(
            "catalog",
            format!("{DEFINITION}: source {:?} was not searched: {}", u.source, u.reason),
        )
    }));
    let files = located
        .files
        .into_iter()
        // The definition also names the WAL, which isn't a database (see `open`).
        .filter(|f| {
            !f.path
                .as_path()
                .file_name()
                .is_some_and(|n| n.to_ascii_lowercase().ends_with("-wal"))
        })
        .map(|f| (f.path, f.found_by, f.sid, true))
        .collect();
    Ok(Discovered { files, errors })
}

/// Whether `file` starts with the SQLite 3 header.
fn has_sqlite_header(mut file: Box<dyn VirtualFile>) -> std::io::Result<bool> {
    let mut magic = [0u8; 16];
    match std::io::Read::read_exact(&mut file, &mut magic) {
        Ok(()) => Ok(&magic == SQLITE_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per visit, place and download of
/// every Firefox profile's `places.sqlite`.
///
/// Visits carry `@timestamp` (the visit itself); a place carries its last visit only as a field,
/// since its visits are the events; a download carries its start in `@timestamp` and its end
/// from the metadata. A non-empty `places.sqlite-wal` beside the database is reported as an
/// `Err` item: this crate doesn't replay WALs yet, so the newest history may be missing.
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
            .with_artifacts(vec![Artifact::Common(CommonArtifact::WebBrowsing(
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
        let discovered = discover(ctx, fs.as_ref())?;
        let schema = places_schema();
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let mut out: Vec<ForensicResult<ForensicData>> = discovered.errors.into_iter().map(Err).collect();
        for (path, found_by, sid, by_catalog) in discovered.files {
            if ctx.is_cancelled() {
                break;
            }
            let path_str = path.to_string();
            if found_by == FoundBy::FileName {
                match fs
                    .open(path.as_path())
                    .and_then(|f| has_sqlite_header(f).map_err(ForensicError::from))
                {
                    Ok(true) => {}
                    Ok(false) => {
                        forensic_rs::debug!("FirefoxHistoryParserFactory: '{path_str}' isn't SQLite, skipping");
                        continue;
                    }
                    Err(e) => {
                        out.push(Err(e.with_path(path_str)));
                        continue;
                    }
                }
            }
            let db = match fs.open(path.as_path()).and_then(SqliteDb::from_virtual_file) {
                Ok(db) => db,
                Err(e) => {
                    out.push(Err(e.with_path(path_str)));
                    continue;
                }
            };
            match schema.matches(&db) {
                Ok(true) => {}
                Ok(false) => {
                    forensic_rs::debug!(
                        "FirefoxHistoryParserFactory: '{path_str}' isn't a Firefox places database, skipping"
                    );
                    continue;
                }
                Err(e) => {
                    out.push(Err(e.with_path(path_str)));
                    continue;
                }
            }
            let wal = FPathBuf::from(format!("{path_str}-wal"));
            match fs.metadata(wal.as_path()) {
                Ok(meta) if meta.size > 0 => out.push(Err(ForensicError::other(
                    "FirefoxHistoryParserFactory",
                    format!(
                        "{wal}: {} byte(s) of write-ahead log not replayed; the newest history \
                         in it is not read",
                        meta.size
                    ),
                ))),
                Ok(_) => {}
                Err(e) if e.is_path_not_found() => {}
                Err(e) => out.push(Err(e.with_path(wal.to_string()))),
            }
            let source = ctx.register_source(SourceKey::Path(path_str.clone()));
            let context = RecordContext {
                host: &host,
                path: &path_str,
                sid: sid.as_deref(),
                found_by,
                definition: by_catalog.then_some(DEFINITION),
            };
            let mint = || source.mint(acquisition, Recovery::Allocated);
            let places = match read_places(&db) {
                Ok(places) => places,
                Err(e) => {
                    out.push(Err(e.with_path(path_str.clone())));
                    Vec::new()
                }
            };
            let urls: BTreeMap<i64, &Place> = places.iter().map(|p| (p.id, p)).collect();
            match read_visits(&db) {
                Ok(visits) => out.extend(visits.into_iter().map(|v| {
                    Ok(visit_record(
                        &context,
                        mint(),
                        urls.get(&v.place_id.unwrap_or(-1)).copied(),
                        v,
                    ))
                })),
                Err(e) => out.push(Err(e.with_path(path_str.clone()))),
            }
            match read_downloads(&db) {
                Ok(downloads) => out.extend(
                    downloads
                        .into_iter()
                        .map(|d| Ok(download_record(&context, mint(), urls.get(&d.place_id).copied(), d))),
                ),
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
        Artifact::Common(CommonArtifact::WebBrowsing(WebBrowsingArtifact::BrowserHistory)),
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
