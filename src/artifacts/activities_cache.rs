//! Windows Timeline: `ActivitiesCache.db`, the Connected Devices Platform's record of what a user
//! opened, focused and copied (Windows 10 1803 and later).
//!
//! Two tables hold activities:
//!
//! * `Activity`: the activities themselves, one row per activity, with its `ActivityStatus`
//!   (1 active, 2 updated, 3 deleted, 4 ignored);
//! * `ActivityOperation`: operations queued for upload to the cloud, each with its
//!   `OperationType` (same codes). A deletion queued here can outlive the deleted row in
//!   `Activity`, so both tables are read.
//!
//! An activity's `ActivityType` says what it was: 5 a file, app or page opened, 6 an app in
//! focus (with `activeDurationSeconds` in its payload), 10 a clipboard entry, 16 a copy or paste
//! (its `Group`), 2 a notification, 11, 12 and 15 system operations. `AppId` is a JSON list of
//! the app's identities per platform (`x_exe_path`, `windows_win32`, `windows_universal`,
//! `packageId`, `host`); `Payload` is a JSON object (`displayText`, `description`,
//! `contentUri`...); `ClipboardPayload` is a JSON list of base64 contents. All three are kept as
//! stored, beside the fields read out of them.
//!
//! Times are `DATETIME` columns holding Unix seconds; 0 is no time. Ids are 16-byte blobs, kept
//! as their hex: the same bytes join an activity, its operations and its parent.
//!
//! Schema reference: kacos2000/WindowsTimeline and the artifacts-kb ActivitiesCacheDatabase page.

use forensic_rs::dictionary;
use forensic_rs::err::ForensicResult;
use forensic_rs::prelude::*;
use forensic_rs::traits::db::{ForensicDb, ForensicRows, ForensicValue};
use serde_json::Value;

use crate::artifacts::TableScan;
use crate::artifacts::discovery::{discover, is_database, open_database};

/// The ForensicArtifacts definition of `ActivitiesCache.db`, which this parser reads.
pub const DEFINITION: &str = "WindowsActivitiesCacheDatabase";

const WHO: &str = "ActivitiesCacheParserFactory";

/// `ActivitiesCache.db` of every account, for a run with no artifact catalog. The directory is
/// `L.<user>` for a local account and an id for a Microsoft or Azure AD one.
const DATABASE_GLOBS: [&str; 1] = ["Users/*/AppData/Local/ConnectedDevicesPlatform/*/ActivitiesCache.db"];

/// The table and columns this parser reads; a namesake without them is not the Timeline's.
fn activities_schema() -> SchemaFingerprint {
    SchemaFingerprint::new().require_table(
        "Activity",
        [
            "Id",
            "AppId",
            "ActivityType",
            "ActivityStatus",
            "LastModifiedTime",
            "StartTime",
            "EndTime",
            "Payload",
        ],
    )
}

/// The table a row comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Activity,
    ActivityOperation,
}

impl Table {
    pub fn as_str(self) -> &'static str {
        match self {
            Table::Activity => "Activity",
            Table::ActivityOperation => "ActivityOperation",
        }
    }
}

/// One row of `Activity` or `ActivityOperation`. A missing or NULL column is `None`; times are
/// as stored (Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    pub table: Table,
    pub id: Option<Vec<u8>>,
    /// `ActivityOperation` only: the queue position.
    pub operation_order: Option<i64>,
    /// `ActivityOperation` only.
    pub operation_type: Option<i64>,
    /// `Activity` only.
    pub status: Option<i64>,
    pub activity_type: Option<i64>,
    pub app_id: Option<String>,
    pub app_activity_id: Option<String>,
    pub parent_activity_id: Option<Vec<u8>>,
    pub group: Option<String>,
    pub payload: Option<Vec<u8>>,
    pub clipboard_payload: Option<String>,
    pub platform_device_id: Option<String>,
    pub is_local_only: Option<i64>,
    pub start_time: Option<i64>,
    pub end_time: Option<i64>,
    pub last_modified_time: Option<i64>,
    pub expiration_time: Option<i64>,
    pub last_modified_on_client: Option<i64>,
    pub created_in_cloud: Option<i64>,
}

fn opt_i64(rows: &dyn ForensicRows, name: &str) -> Option<i64> {
    rows.read_named(name).ok().and_then(|v| v.as_i64())
}

fn opt_str(rows: &dyn ForensicRows, name: &str) -> Option<String> {
    rows.read_named(name).ok().and_then(|v| v.as_str().map(str::to_string))
}

/// A blob column, or a text column's bytes: SQLite doesn't enforce a declared `BLOB`.
fn opt_bytes(rows: &dyn ForensicRows, name: &str) -> Option<Vec<u8>> {
    match rows.read_named(name).ok()? {
        ForensicValue::Binary(b) => Some(b),
        ForensicValue::Text(s) => Some(s.into_bytes()),
        _ => None,
    }
}

/// A `DATETIME` (Unix seconds) as a time; `None` for an absent or zero value.
pub fn datetime(raw: Option<i64>) -> Option<ForensicTimestamp> {
    raw.filter(|&v| v != 0).map(ForensicTimestamp::from_unix_secs)
}

/// The name of an `ActivityType`; `None` for one not known here.
pub fn activity_type_name(kind: i64) -> Option<&'static str> {
    Some(match kind {
        2 => "notification",
        5 => "open",
        6 => "in-focus",
        10 => "clipboard",
        11 | 12 | 15 => "system",
        16 => "copy-paste",
        _ => return None,
    })
}

/// The name of an `ActivityStatus` or `OperationType`; `None` for one not known here.
pub fn status_name(status: i64) -> Option<&'static str> {
    Some(match status {
        1 => "active",
        2 => "updated",
        3 => "deleted",
        4 => "ignored",
        _ => return None,
    })
}

/// The app an `AppId` list names, as `(platform, application)`: the executable path when there
/// is one, else the Win32 app id, else the UWP app id, else the package, else the first entry.
/// `None` when the list is empty or not JSON.
pub fn application(app_id: &str) -> Option<(String, String)> {
    let Ok(Value::Array(entries)) = serde_json::from_str::<Value>(app_id) else {
        return None;
    };
    let pairs: Vec<(&str, &str)> = entries
        .iter()
        .filter_map(|e| Some((e.get("platform")?.as_str()?, e.get("application")?.as_str()?)))
        .collect();
    ["x_exe_path", "windows_win32", "windows_universal", "packageId"]
        .iter()
        .find_map(|wanted| pairs.iter().find(|(p, _)| p.eq_ignore_ascii_case(wanted)))
        .or(pairs.first())
        .map(|(p, a)| (p.to_string(), a.to_string()))
}

fn scan_rows(db: &dyn ForensicDb, table: Table) -> ForensicResult<TableScan<Activity>> {
    let t = db.table(table.as_str())?;
    let mut rows = t.iter_rows()?;
    let mut out = TableScan::empty();
    while rows.next()? {
        let r = rows.as_ref();
        let operation = table == Table::ActivityOperation;
        out.records.push(Activity {
            table,
            id: opt_bytes(r, "Id"),
            operation_order: if operation { opt_i64(r, "OperationOrder") } else { None },
            operation_type: if operation { opt_i64(r, "OperationType") } else { None },
            status: if operation { None } else { opt_i64(r, "ActivityStatus") },
            activity_type: opt_i64(r, "ActivityType"),
            app_id: opt_str(r, "AppId"),
            app_activity_id: opt_str(r, "AppActivityId"),
            parent_activity_id: opt_bytes(r, "ParentActivityId"),
            group: opt_str(r, "Group"),
            payload: opt_bytes(r, "Payload"),
            clipboard_payload: opt_str(r, "ClipboardPayload"),
            platform_device_id: opt_str(r, "PlatformDeviceId"),
            is_local_only: opt_i64(r, "IsLocalOnly"),
            start_time: opt_i64(r, "StartTime"),
            end_time: opt_i64(r, "EndTime"),
            last_modified_time: opt_i64(r, "LastModifiedTime"),
            expiration_time: opt_i64(r, "ExpirationTime"),
            last_modified_on_client: opt_i64(r, "LastModifiedOnClient"),
            created_in_cloud: opt_i64(r, "CreatedInCloud"),
        });
    }
    out.note(table.as_str(), rows.as_ref());
    Ok(out)
}

/// Every `Activity` row. Drops the note of an incomplete scan: use [`scan_activities`] to
/// keep it.
pub fn read_activities(db: &dyn ForensicDb) -> ForensicResult<Vec<Activity>> {
    Ok(scan_activities(db)?.records)
}

/// [`read_activities`], with what the walk over the table lost.
pub fn scan_activities(db: &dyn ForensicDb) -> ForensicResult<TableScan<Activity>> {
    scan_rows(db, Table::Activity)
}

/// Every `ActivityOperation` row; none for a database without the table. Drops the note of
/// an incomplete scan: use [`scan_operations`] to keep it.
pub fn read_operations(db: &dyn ForensicDb) -> ForensicResult<Vec<Activity>> {
    Ok(scan_operations(db)?.records)
}

/// [`read_operations`], with what the walk over the table lost.
pub fn scan_operations(db: &dyn ForensicDb) -> ForensicResult<TableScan<Activity>> {
    if !db.list_tables()?.iter().any(|t| t == "ActivityOperation") {
        return Ok(TableScan::empty());
    }
    scan_rows(db, Table::ActivityOperation)
}

/// The account a database belongs to, from its `L.<user>` directory (local accounts only).
fn local_user(path: &FPathBuf) -> Option<String> {
    let dir = path.as_path().parent()?.file_name()?;
    dir.strip_prefix("L.").filter(|u| !u.is_empty()).map(str::to_string)
}

/// [`ArtifactParserFactory`] emitting one [`ForensicData`] per `Activity` and `ActivityOperation`
/// row of every account's `ActivitiesCache.db`.
///
/// `@timestamp` is the activity's start. Windows keeps the newest activities in
/// `ActivitiesCache.db-wal`: a non-empty log is replayed, and one that can't be is an `Err` item.
pub struct ActivitiesCacheParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for ActivitiesCacheParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.timeline",
                "Windows Timeline",
                "ActivitiesCache.db: apps and files opened and focused, clipboard and copy activity, and \
                 queued (including deleted) activities",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::Timeline)])
            .with_requirements(vec![
                Requirement::Database(activities_schema()),
                Requirement::Artifact(ArtifactRef::from_static(DEFINITION)),
            ]),
        }
    }
}

impl ActivitiesCacheParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for ActivitiesCacheParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx
            .vfs()
            .cloned()
            .ok_or_else(|| ForensicError::missing_data("FileSystem source required", CompactString::const_new(WHO)))?;
        let discovered = discover(ctx, fs.as_ref(), &[DEFINITION], &DATABASE_GLOBS, &["-wal", "-shm"], WHO)?;
        let schema = activities_schema();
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
                    forensic_rs::debug!("{WHO}: '{path_str}' isn't a Timeline database, skipping");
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
                user: local_user(&found.path),
                found_by: found.found_by,
                definition: found.definition,
            };
            for scan in [scan_activities(&db), scan_operations(&db)] {
                match scan {
                    Ok(scan) => {
                        let errors: Vec<_> = scan.errors(&path_str).map(Err).collect();
                        out.extend(
                            scan.records
                                .into_iter()
                                .map(|a| Ok(record(&context, source.mint(acquisition, Recovery::Allocated), a))),
                        );
                        out.extend(errors);
                    }
                    Err(e) => out.push(Err(e.with_path(path_str.clone()))),
                }
            }
        }
        Ok(ParserRun::pull(out.into_iter()))
    }
}

/// What every record of one database shares.
struct RecordContext<'a> {
    host: &'a str,
    path: &'a str,
    sid: Option<&'a str>,
    user: Option<String>,
    found_by: FoundBy,
    definition: Option<&'static str>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The payload's fields this parser reads out, set beside the payload as stored.
fn set_payload_fields(data: &mut ForensicData, payload: &str) {
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(payload) else {
        return;
    };
    for (key, field) in [
        ("displayText", "timeline.display_text"),
        ("appDisplayName", "timeline.app_display_name"),
        ("description", "timeline.description"),
        ("contentUri", "timeline.content_uri"),
        ("userTimezone", "timeline.user_timezone"),
        ("type", "timeline.payload_type"),
    ] {
        if let Some(text) = object.get(key).and_then(Value::as_str) {
            data.set(field, text.to_string());
        }
    }
    if let Some(seconds) = object.get("activeDurationSeconds").and_then(Value::as_i64) {
        data.set("timeline.active_duration_seconds", seconds);
    }
}

fn record(context: &RecordContext<'_>, provenance: ProvenanceId, activity: Activity) -> ForensicData {
    let mut data = ForensicData::new(context.host, Artifact::from(WindowsArtifacts::Timeline), provenance);
    let type_name = activity.activity_type.and_then(activity_type_name);
    data.set(
        dictionary::EVENT_ACTION,
        match type_name {
            Some(name) => format!("timeline-{name}"),
            None => "timeline-activity".to_string(),
        },
    );
    data.set("timeline.database", context.path.to_string());
    data.set("timeline.table", activity.table.as_str());
    if let Some(sid) = context.sid {
        data.set(dictionary::USER_ID, sid.to_string());
    }
    if let Some(user) = &context.user {
        data.set(dictionary::USER_NAME, user.clone());
    }
    data.set(dictionary::ARTIFACT_LOCATED_BY, context.found_by.as_str());
    if let Some(definition) = context.definition {
        data.set(dictionary::ARTIFACT_DEFINITION, definition);
    }
    if let Some(id) = &activity.id {
        data.set("timeline.id", hex(id));
    }
    if let Some(parent) = activity
        .parent_activity_id
        .as_deref()
        .filter(|p| p.iter().any(|&b| b != 0))
    {
        data.set("timeline.parent_activity_id", hex(parent));
    }
    if let Some(kind) = activity.activity_type {
        data.set("timeline.activity_type", kind);
    }
    if let Some(name) = type_name {
        data.set("timeline.activity_type_name", name);
    }
    for (field, name_field, value) in [
        (
            "timeline.activity_status",
            "timeline.activity_status_name",
            activity.status,
        ),
        (
            "timeline.operation_type",
            "timeline.operation_type_name",
            activity.operation_type,
        ),
    ] {
        if let Some(value) = value {
            data.set(field, value);
            if let Some(name) = status_name(value) {
                data.set(name_field, name);
            }
        }
    }
    let mut int = |field: &'static str, value: Option<i64>| {
        if let Some(value) = value {
            data.set(field, value);
        }
    };
    int("timeline.operation_order", activity.operation_order);
    int("timeline.is_local_only", activity.is_local_only);
    if let Some(app_id) = &activity.app_id {
        if let Some((platform, app)) = application(app_id) {
            data.set("timeline.platform", platform);
            data.set("timeline.application", app);
        }
        data.set("timeline.app_id", app_id.clone());
    }
    let mut text = |field: &'static str, value: Option<String>| {
        if let Some(value) = value {
            data.set(field, value);
        }
    };
    text("timeline.app_activity_id", activity.app_activity_id);
    text("timeline.group", activity.group);
    text("timeline.clipboard_payload", activity.clipboard_payload);
    text("timeline.platform_device_id", activity.platform_device_id);
    match activity.payload.map(String::from_utf8) {
        Some(Ok(payload)) => {
            set_payload_fields(&mut data, &payload);
            data.set("timeline.payload", payload);
        }
        // Not text: kept, as its hex, rather than read as something it isn't.
        Some(Err(e)) => data.set("timeline.payload_hex", hex(e.as_bytes())),
        None => {}
    }
    if let Some(start) = datetime(activity.start_time) {
        data.set(dictionary::TIMESTAMP, start);
    }
    for (field, raw_field, raw) in [
        ("timeline.start_time", "timeline.start_time_raw", activity.start_time),
        ("timeline.end_time", "timeline.end_time_raw", activity.end_time),
        (
            "timeline.last_modified_time",
            "timeline.last_modified_time_raw",
            activity.last_modified_time,
        ),
        (
            "timeline.expiration_time",
            "timeline.expiration_time_raw",
            activity.expiration_time,
        ),
        (
            "timeline.last_modified_on_client",
            "timeline.last_modified_on_client_raw",
            activity.last_modified_on_client,
        ),
        (
            "timeline.created_in_cloud",
            "timeline.created_in_cloud_raw",
            activity.created_in_cloud,
        ),
    ] {
        if let Some(raw) = raw {
            data.set(raw_field, raw);
        }
        if let Some(ts) = datetime(raw) {
            data.set(field, ts);
        }
    }
    data
}
