//! Finding the databases a parser reads, shared by every factory of this crate.
//!
//! With an artifact catalog that knows any of the parser's definitions, the databases are located
//! through [`ParseContext::locate_artifact_files`]: at the definitions' locations, or, on a
//! collection with its own layout, by their file names. Without one, the parser's own globs under
//! the filesystem root. A database found by name alone that lacks the SQLite header is a name
//! collision, skipped, not an error (see [`is_database`]).

use forensic_rs::prelude::*;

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

/// An error item for a non-empty write-ahead log beside `path`: this crate doesn't replay WALs
/// yet, so the newest rows in it are not read. `None` when there is no WAL or it's empty.
pub(crate) fn unreplayed_wal(fs: &dyn FileSystem, path: &str, who: &'static str) -> Option<ForensicError> {
    let wal = FPathBuf::from(format!("{path}-wal"));
    match fs.metadata(wal.as_path()) {
        Ok(meta) if meta.size > 0 => Some(ForensicError::other(
            who,
            format!(
                "{wal}: {} byte(s) of write-ahead log not replayed; the newest rows in it are \
                 not read",
                meta.size
            ),
        )),
        Ok(_) => None,
        Err(e) if e.is_path_not_found() => None,
        Err(e) => Some(e.with_path(wal.to_string())),
    }
}
