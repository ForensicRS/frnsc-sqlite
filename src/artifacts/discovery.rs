//! Finding the databases a parser reads, shared by every factory of this crate.
//!
//! With an artifact catalog that knows any of the parser's definitions, the databases are located
//! through [`ParseContext::locate_artifact_files`]: at the definitions' locations, or, on a
//! collection with its own layout, by their file names. Without one, the parser's own globs under
//! the filesystem root. A database found by name alone that lacks the SQLite header is a name
//! collision, skipped, not an error (see [`is_database`]).

use forensic_rs::prelude::*;

use crate::sqlite::db::SqliteDb;

/// What every SQLite 3 database file starts with.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// One database to read.
pub(crate) struct DiscoveredDb {
    pub path: FPathBuf,
    pub found_by: FoundBy,
    /// The user it was located for, when the location named one.
    pub sid: Option<String>,
    /// The definition that named it; `None` when the parser's own globs found it.
    pub definition: Option<&'static str>,
}

/// The databases of one run, sorted by path, and the problems met while looking.
pub(crate) struct Discovered {
    pub files: Vec<DiscoveredDb>,
    pub errors: Vec<ForensicError>,
}

/// Every database of this run for a parser reading `definitions`, with `globs` for a run whose
/// catalog knows none of them. A file whose name ends in one of `companions` (a `-wal`, a
/// `-journal`: definitions name them beside the database) is not a database and is left out.
/// `who` names the parser in debug output.
pub(crate) fn discover(
    ctx: &ParseContext<'_>,
    fs: &dyn FileSystem,
    definitions: &[&'static str],
    globs: &[&str],
    companions: &[&str],
    who: &str,
) -> ForensicResult<Discovered> {
    let known: Vec<&str> = ctx
        .sources()
        .catalog()
        .map(|catalog| {
            definitions
                .iter()
                .copied()
                .filter(|d| catalog.get(d).is_some())
                .collect()
        })
        .unwrap_or_default();
    if known.is_empty() {
        let mut found = Vec::new();
        for pattern in globs {
            found.extend(fs.glob(pattern)?);
        }
        found.sort();
        found.dedup();
        found.retain(|path| !is_empty_folder(fs, path.as_path(), who));
        return Ok(Discovered {
            files: found
                .into_iter()
                .map(|path| DiscoveredDb {
                    path,
                    found_by: FoundBy::Location,
                    sid: None,
                    definition: None,
                })
                .collect(),
            errors: Vec::new(),
        });
    }
    let located = ctx.locate_artifact_files(&known)?;
    let mut errors = located.errors;
    errors.extend(located.unresolved.into_iter().map(|u| {
        ForensicError::other(
            "catalog",
            format!("{}: source {:?} was not searched: {}", u.artifact, u.source, u.reason),
        )
    }));
    for note in &located.notes {
        forensic_rs::debug!("{who}: {note}");
    }
    let files = located
        .files
        .into_iter()
        .filter(|f| {
            !f.path.as_path().file_name().is_some_and(|n| {
                let n = n.to_ascii_lowercase();
                companions.iter().any(|c| n.ends_with(c))
            })
        })
        .filter(|f| !is_empty_folder(fs, f.path.as_path(), who))
        .filter_map(|f| {
            let definition = definitions.iter().copied().find(|d| *d == &*f.definition)?;
            Some(DiscoveredDb {
                path: f.path,
                found_by: f.found_by,
                sid: f.sid,
                definition: Some(definition),
            })
        })
        .collect();
    Ok(Discovered { files, errors })
}

/// An empty folder where a database is expected holds no database: a collector that could not
/// copy a file often leaves one. A folder that holds anything, or that can't be listed, is kept,
/// so opening it reports it.
fn is_empty_folder(fs: &dyn FileSystem, path: &FPath, who: &str) -> bool {
    let empty = fs.read_dir(path).is_ok_and(|mut entries| entries.next().is_none());
    if empty {
        forensic_rs::debug!("{who}: '{path}' is an empty folder, not a database: absent");
    }
    empty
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

/// Whether `db` is worth opening: `Ok(false)` for a file found by name alone that isn't SQLite.
/// Only those are sniffed: one at a definition's location that isn't SQLite is reported when
/// it's opened, not skipped.
pub(crate) fn is_database(fs: &dyn FileSystem, db: &DiscoveredDb, who: &str) -> ForensicResult<bool> {
    if db.found_by != FoundBy::FileName {
        return Ok(true);
    }
    let path = db.path.to_string();
    let sqlite = fs
        .open(db.path.as_path())
        .and_then(|f| has_sqlite_header(f).map_err(ForensicError::from))
        .map_err(|e| e.with_path(path.clone()))?;
    if !sqlite {
        forensic_rs::debug!("{who}: '{path}' is named like a database it reads but isn't SQLite, skipping");
    }
    Ok(sqlite)
}

/// Opens the database at `path`, replaying the write-ahead log beside it (`<path>-wal`) when
/// there is a non-empty one, so the newest committed rows are read too. A log that can't be
/// replayed (not a WAL, or not this database's) goes into `errors`, and the database is read
/// without it: its newest rows are then known to be missing, not silently lost.
pub(crate) fn open_database(
    fs: &dyn FileSystem,
    path: &FPathBuf,
    who: &'static str,
    errors: &mut Vec<ForensicError>,
) -> ForensicResult<SqliteDb> {
    let db = open_with_log(fs, path, who, errors)?;
    // A damaged schema can lose a whole table, which would then read as "not this artifact".
    if let Some(note) = db.schema_scan_incomplete() {
        errors.push(note.into_error("SQLite", "schema").with_path(path.to_string()));
    }
    Ok(db)
}

fn open_with_log(
    fs: &dyn FileSystem,
    path: &FPathBuf,
    who: &'static str,
    errors: &mut Vec<ForensicError>,
) -> ForensicResult<SqliteDb> {
    let path_str = path.to_string();
    let open = || {
        fs.open(path.as_path())
            .and_then(SqliteDb::from_virtual_file)
            .map_err(|e| e.with_path(path_str.clone()))
    };
    let wal = FPathBuf::from(format!("{path_str}-wal"));
    match fs.metadata(wal.as_path()) {
        Ok(meta) if meta.size > 0 => {}
        Ok(_) => return open(),
        Err(e) if e.is_path_not_found() => return open(),
        Err(e) => {
            errors.push(e.with_path(wal.to_string()));
            return open();
        }
    }
    let replayed = fs
        .open(path.as_path())
        .and_then(|db| Ok((db, fs.open(wal.as_path())?)))
        .and_then(|(db, log)| SqliteDb::from_virtual_files_with_wal(db, log));
    match replayed {
        Ok(db) => {
            if let Some(replay) = db.wal() {
                forensic_rs::debug!(
                    "{who}: '{wal}': {} transaction(s), {} page(s) replayed; {} uncommitted and {} superseded frame(s) \
                     not applied; log ends with {}",
                    replay.transactions,
                    replay.pages,
                    replay.uncommitted_frames,
                    replay.superseded_frames,
                    replay.end.as_str()
                );
            }
            Ok(db)
        }
        Err(e) => {
            errors.push(ForensicError::other(
                who,
                format!("{wal}: write-ahead log not replayed ({e}); the newest rows in it are not read"),
            ));
            open()
        }
    }
}
