# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- An empty folder where a database file is expected (a collector that could not copy the file
  often leaves one) is treated as absent. It was an `IsADirectory` error, which a run counted as
  lost data.

### Added

- An incomplete scan is now visible to whoever reads through `ForensicDb`: `SqliteDb` cursors
  implement `ForensicRows::incomplete_scan` (needs the forensic-rs that has it). Until now the
  skipped and truncated counts existed only on the concrete `RowIter`, so a damaged table
  with one readable row looked like a table with one row.
- `BrowserHistoryParserFactory`, `FirefoxHistoryParserFactory` and
  `ActivitiesCacheParserFactory` put a `Corrupt` error in their record stream for every table
  they could not read whole, after its records, and one for a damaged `sqlite_schema`.
- `scan_urls`, `scan_visits`, `scan_places`, `scan_downloads`, `scan_activities`,
  `scan_operations` (and Firefox's `scan_visits`), returning `TableScan { records, incomplete }`.
  The `read_*` functions are unchanged and drop the note.
- `SqliteDb::schema_scan_incomplete`: damage to the schema, leaving out tables this crate does
  not read (`WITHOUT ROWID`, virtual).

- `ForensicRows::locus()` on the `forensic_rs::traits::db` bridge, returning
  `Locus::Record { page, slot }` for every row read from a `SqliteDb` table.
- `BrowserHistoryParserFactory` now declares a
  `Requirement::Database(SchemaFingerprint)` for the `urls`/`visits` columns
  it reads, and validates it against every discovered database before
  trusting it as Chromium history.
- Discovery globs for Brave and Vivaldi, alongside Chrome and Edge.
- `sqlite::schema::parse_create_table` now recognizes a table-level
  `PRIMARY KEY(col)` rowid alias (previously only the inline
  `id INTEGER PRIMARY KEY` form), a multi-word declared type (`UNSIGNED BIG
  INT`, `DOUBLE PRECISION`) for affinity, and `NOT NULL`.
- Scan diagnostics: `SqliteDb::{schema_scan_truncated, schema_rows_skipped}`
  and `sqlite::db::RowIter::{scan_truncated, skipped, current_locus}`.
- `SqliteDb::header::from_bytes` now rejects a `reserved_space` that shrinks
  the usable page size below SQLite's own documented 480-byte floor.
- `sqlite::factory::SqliteWalSetFactory`, a second `FormatFactory` yielding
  `MountKind::FileSet`: groups a SQLite database with its
  `-wal`/`-journal`/`-shm` companions by exact filename match, mirroring
  `frnsc-esedb::ese::format::EseLogSetFactory` (reporting only — does not
  replay a WAL).
- CI workflow (`cargo test`/`cargo clippy` on Linux/Windows/macOS) and this
  changelog.
- `sqlite::reader::CachedReader`, a small bounded `(offset, size) -> bytes`
  page cache wrapping `FileReader`/`VirtualFileReader`. Used by default in
  `SqliteDb::open`/`from_virtual_file`, so `Table::iter_rows()` no longer
  re-reads the same interior b-tree pages from disk/VFS on every call.
- **Deleted-row recovery**: `forensic_rs::traits::db::RecoverRows`
  implemented on `SqliteDb` (`ForensicDb::as_recovery()` now returns
  `Some(self)`). Two sources, both decoded through the exact same record
  path ordinary iteration uses:
  - `recovered_rows(table)` — a table-leaf page SQLite's freelist marks as
    freed but whose bytes haven't been overwritten yet (`Recovery::DeletedMetadata`).
  - `slack_rows(table)` — candidate cells found in the trailing,
    never-allocated gap on a live leaf page (`Recovery::Slack`, a stricter
    admission bar, no overflow-page chains trusted).
  See `sqlite::recovery`'s module doc comment for the full soundness
  rationale and this first pass's known limitations.

### Fixed

- WAL replay trusted the last commit frame's database size as the readable
  size of the database. A damaged or crafted log claiming up to 2^32 - 1
  pages (2 TiB at 512-byte pages) made every size-derived bound meaningless,
  so a cell could claim a terabyte payload and size a buffer for it. The
  replayed database now ends at the last page the log or the database file
  holds; the shortfall is reported in the new `WalReplay::unbacked_pages`
  and logged.
- A leaf page's cells were read independently, so many cell pointers naming
  the same cell, or many cells naming the same overflow chain, copied the
  same bytes once per pointer: one 64 KiB page could yield 2 GB of rows held
  at once. The cells of a page now share its cell-content area and every
  overflow page belongs to one cell; a cell that overlaps one already read is
  skipped and counted in `skipped`, like any other malformed cell.
- A table scan read each leaf page's overflow chains afresh, so N leaf pages
  whose cells all named one long overflow chain cost N times the chain
  (quadratic in the database size). A scan (`RowIter`, the catalog build,
  freelist recovery) now reads every overflow page at most once; a cell whose
  chain reaches a page another cell took is skipped and counted.
- A crafted cell `payload_len` could drive an unbounded allocation before
  any bounds check ran; it is now capped against the source's total size.
- One malformed leaf page or cell could abort the entire table scan (or the
  whole `sqlite_schema` catalog); `leaf_pages`/`read_leaf_cells` now report
  `truncated`/`skipped` instead of failing outright, and every caller
  (`Catalog::from_reader`, `RowIter::next_row`) skips and continues.
- A table's root page was trusted without validating it against the
  database's actual page count, and a `WITHOUT ROWID` table (an index
  b-tree) was read as if it were an ordinary table b-tree, failing
  opaquely on first row read. Both are now detected and skipped at catalog
  build time, with the skip logged.
- `BrowserHistoryParserFactory::open` silently dropped a discovered
  `History` file that failed to open or parse, and discarded a file's
  `urls` records entirely if its `visits` table failed to read (or vice
  versa). Both are now reported independently as `Err` entries in the
  parser's record stream, surfacing in `PipelineResult.errors`, without
  affecting any other discovered profile.
- `ColumnDef.nullable` (and the `ForensicColumnDef` derived from it) was
  hardcoded to `true`; it now reflects a parsed `NOT NULL` constraint.

### Changed

- Edition bumped to 2024, `rust-version = "1.87"` (matching `frnsc-esedb`).
- Builds against forensic-rs 0.14: artifact tags are open names built with
  `Artifact::from(...)` (same strings as before: `Windows::Timeline`,
  `Common::WebBrowsing::BrowserHistory`), and `SqliteFormatFactory` and
  `SqliteWalSetFactory` report their `version()`.
