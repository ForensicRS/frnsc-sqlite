//! Typed readers for specific SQLite-backed artifacts, layered on top of
//! [`crate::sqlite`]'s generic engine -- one module per artifact, each
//! exposing a record struct + iterator plus an `ArtifactParserFactory`
//! pipeline adapter, following `frnsc-amcache`'s
//! `src/common/<name>.rs` + `src/parser.rs` pattern.

pub mod activities_cache;
pub mod browser_history;
mod discovery;
pub mod firefox;
pub mod parser;

#[cfg(test)]
mod incomplete_tests;

use forensic_rs::err::ForensicError;
use forensic_rs::traits::db::{ForensicRows, IncompleteScan};

/// The rows a typed reader got from its table (or tables), and what the walk over them lost.
#[derive(Debug, Clone)]
pub struct TableScan<T> {
    pub records: Vec<T>,
    /// `(table, note)` for each table that was not read whole; empty for a clean scan.
    pub incomplete: Vec<(&'static str, IncompleteScan)>,
}

impl<T> TableScan<T> {
    pub(crate) fn empty() -> Self {
        Self {
            records: Vec::new(),
            incomplete: Vec::new(),
        }
    }

    /// Records `table`'s note, if its exhausted cursor has one.
    pub(crate) fn note(&mut self, table: &'static str, rows: &dyn ForensicRows) {
        self.incomplete.extend(rows.incomplete_scan().map(|note| (table, note)));
    }

    /// The notes as errors for a parser's record stream, naming the database at `path`.
    pub fn errors<'a>(&'a self, path: &'a str) -> impl Iterator<Item = ForensicError> + 'a {
        self.incomplete
            .iter()
            .map(move |(table, note)| note.into_error("SQLite", &format!("table '{table}'")).with_path(path))
    }
}
