use forensic_rs::prelude::*;

use crate::artifacts::browser_history::{UrlRecord, VisitRecord, read_urls, read_visits};
use crate::sqlite::db::SqliteDb;

/// The ForensicArtifacts definitions of Chromium-family history databases this parser reads,
/// sorted. `BraveBrowserHistoryDatabaseFile` and `VivaldiBrowserHistoryDatabaseFile` are local
/// additions to the knowledge base (`frnsc-artifacts`), covering what
/// `ChromiumBasedBrowsersHistoryDatabaseFile` misses.
pub const DEFINITIONS: &[&str] = &[
    "BraveBrowserHistoryDatabaseFile",
    "ChromiumBasedBrowsersHistoryDatabaseFile",
    "VivaldiBrowserHistoryDatabaseFile",
];

/// What every SQLite 3 database file starts with.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Glob patterns (forward-slash, per `forensic_rs::core::fs::glob`'s
/// convention -- see its own doc comment) for known Chromium-family
/// `History` database locations under a Windows user-profile tree, for a run
/// with no artifact catalog. `*` covers both the username and the profile
/// directory (`Default`, `Profile 1`, ...), since neither is fixed.
const HISTORY_GLOBS: [&str; 4] = [
    "Users/*/AppData/Local/Google/Chrome/User Data/*/History",
    "Users/*/AppData/Local/Microsoft/Edge/User Data/*/History",
    "Users/*/AppData/Local/BraveSoftware/Brave-Browser/User Data/*/History",
    "Users/*/AppData/Local/Vivaldi/User Data/*/History",
];

/// The subset of the `urls`/`visits` schema [`crate::artifacts::browser_history`]
/// actually reads. Checked against every discovered database before it's
/// trusted as Chromium history -- the concrete answer to "a SQLite parser
/// is not a Chromium parser" (see `forensic_rs::traits::forensic::Requirement`'s
/// own doc comment): a same-named file with a different schema is a
/// detectable, reportable non-match instead of a silent all-zero/empty
/// read of columns that don't exist.
fn history_schema() -> SchemaFingerprint {
    SchemaFingerprint::new()
        .require_table(
            "urls",
            [
                "id",
                "url",
                "title",
                "visit_count",
                "typed_count",
                "last_visit_time",
                "hidden",
            ],
        )
        .require_table(
            "visits",
            ["id", "url", "visit_time", "from_visit", "transition", "visit_duration"],
        )
}

/// Adapts [`crate::artifacts::browser_history`] to forensic-rs's
/// [`ArtifactParserFactory`] pipeline: discovers every Chromium-family
/// `History` database, and emits one [`ForensicData`] per `urls` row and per
/// `visits` row, each carrying real provenance minted from a source
/// registered per discovered file.
///
/// With an artifact catalog, the databases are located through
/// [`ParseContext::locate_artifact_files`] over [`DEFINITIONS`]: at the
/// definitions' locations, or, on a collection with its own layout, by their
/// file names (`History`, `Archived History`), where a file without the
/// SQLite header is a name collision, skipped, not an error. Without a
/// catalog, [`HISTORY_GLOBS`] under `Users/*`. Every record says which way its
/// database was found (`artifact.located_by`), and names the definition when
/// the catalog found it.
///
/// Stateless (`&self`): all per-run state lives in a local inside
/// [`Self::open`], never in `self`, so one instance behind an `Arc` serves
/// the serial pipeline, every parallel worker, and every `AnalysisModule`
/// that needs it.
///
/// Everything is read eagerly into owned `Vec`s before `open()` returns
/// (`ParserRun::pull`, not `push`) -- simpler than a lazy per-row stream,
/// and a fair tradeoff at browser-history scale (thousands, not millions,
/// of rows per profile). A follow-up wanting lower peak memory on very
/// large history databases would switch to `ParserRun::push` and drive
/// `SqliteDb`'s row cursors directly instead.
pub struct BrowserHistoryParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for BrowserHistoryParserFactory {
    fn default() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "windows.browser_history",
                "Browser History",
                "Parses Chromium-family (Chrome/Edge) History SQLite databases: urls and visits",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::Common(CommonArtifact::WebBrowsing(
                WebBrowsingArtifact::BrowserHistory,
            ))])
            .with_requirements(
                std::iter::once(Requirement::Database(history_schema()))
                    .chain(
                        DEFINITIONS
                            .iter()
                            .map(|name| Requirement::Artifact(ArtifactRef::from_static(name))),
                    )
                    .collect::<Vec<_>>(),
            ),
        }
    }
}

impl BrowserHistoryParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every history database of this run: through the catalog when it knows
    /// any of [`DEFINITIONS`], else with [`HISTORY_GLOBS`].
    fn discover(ctx: &ParseContext<'_>) -> ForensicResult<Discovered> {
        let fs = ctx.vfs().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new("BrowserHistoryParserFactory"),
            )
        })?;
        let known: Vec<&str> = ctx
            .sources()
            .catalog()
            .map(|catalog| {
                DEFINITIONS
                    .iter()
                    .copied()
                    .filter(|d| catalog.get(d).is_some())
                    .collect()
            })
            .unwrap_or_default();
        if known.is_empty() {
            let mut found = Vec::new();
            for pattern in HISTORY_GLOBS {
                found.extend(fs.glob(pattern)?);
            }
            found.sort();
            found.dedup();
            return Ok(Discovered {
                files: found.into_iter().map(|path| (path, FoundBy::Location, None)).collect(),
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
            forensic_rs::debug!("BrowserHistoryParserFactory: {note}");
        }
        let files = located
            .files
            .into_iter()
            // The definitions also name each database's rollback journal, which isn't a database.
            .filter(|f| {
                !f.path
                    .as_path()
                    .file_name()
                    .is_some_and(|n| n.to_ascii_lowercase().ends_with("-journal"))
            })
            .filter_map(|f| {
                let definition = DEFINITIONS.iter().copied().find(|d| *d == &*f.definition)?;
                Some((f.path, f.found_by, Some(definition)))
            })
            .collect();
        Ok(Discovered { files, errors })
    }
}

/// The history databases of one run, sorted by path: each with how it was found and the
/// definition that named it (none without a catalog), plus the problems met while looking.
struct Discovered {
    files: Vec<(FPathBuf, FoundBy, Option<&'static str>)>,
    errors: Vec<ForensicError>,
}

/// Whether `file` starts with the SQLite 3 header. Only a database found by name alone is
/// sniffed: one at a definition's location that isn't SQLite is reported, not skipped.
fn has_sqlite_header(mut file: Box<dyn VirtualFile>) -> std::io::Result<bool> {
    let mut magic = [0u8; 16];
    match std::io::Read::read_exact(&mut file, &mut magic) {
        Ok(()) => Ok(&magic == SQLITE_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

impl ArtifactParserFactory for BrowserHistoryParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    /// A filesystem to search. Deliberately does not search it here: [`Self::open`] would only
    /// have to walk it again, and a source with no history database is an empty run.
    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx
            .vfs()
            .ok_or_else(|| {
                ForensicError::missing_data(
                    "FileSystem source required",
                    CompactString::const_new("BrowserHistoryParserFactory"),
                )
            })?
            .clone();
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let discovered = Self::discover(ctx)?;
        let schema = history_schema();

        // Problems first, so they're not buried after the records.
        let mut records: Vec<ForensicResult<ForensicData>> = discovered.errors.into_iter().map(Err).collect();
        for (path, found_by, definition) in discovered.files {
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
                        forensic_rs::debug!(
                            "BrowserHistoryParserFactory: '{path_str}' is named like a history database but isn't SQLite, skipping"
                        );
                        continue;
                    }
                    Err(e) => {
                        records.push(Err(e.with_path(path_str)));
                        continue;
                    }
                }
            }
            let source = ctx.register_source(SourceKey::Path(path_str.clone()));
            let attribute = move |mut data: ForensicData| {
                data.set(ARTIFACT_LOCATED_BY, found_by.as_str());
                if let Some(definition) = definition {
                    data.set(ARTIFACT_DEFINITION, definition);
                }
                data
            };

            // A profile directory matching the glob but not holding a
            // readable file (a locked live file, a partially-collected
            // triage artifact) or a well-formed SQLite database is a real
            // failure for *that* file, not a reason to silently discard it
            // -- it's reported via `records` so it surfaces in
            // `PipelineResult.errors`, while every other discovered
            // profile is still processed.
            let file = match fs.open(path.as_path()) {
                Ok(file) => file,
                Err(e) => {
                    records.push(Err(e.with_path(path_str)));
                    continue;
                }
            };
            let db = match SqliteDb::from_virtual_file(file) {
                Ok(db) => db,
                Err(e) => {
                    records.push(Err(e.with_path(path_str)));
                    continue;
                }
            };

            // A same-named file that isn't actually shaped like Chromium
            // history (a different app, a decoy) is not this parser's
            // data -- skip it quietly rather than reading absent columns
            // as silent zeros/empty strings.
            match schema.matches(&db) {
                Ok(true) => {}
                Ok(false) => {
                    forensic_rs::debug!(
                        "BrowserHistoryParserFactory: '{path_str}' does not match the Chromium History schema, skipping"
                    );
                    continue;
                }
                Err(e) => {
                    records.push(Err(e.with_path(path_str)));
                    continue;
                }
            }

            // Read independently: a failure in `visits` must not throw
            // away the `urls` this same file already yielded, and
            // vice versa.
            match read_urls(&db) {
                Ok(urls) => records.extend(
                    urls.into_iter()
                        .map(|url| Ok(attribute(map_url(&host, &source, acquisition, url)))),
                ),
                Err(e) => records.push(Err(e.with_path(path_str.clone()))),
            }
            match read_visits(&db) {
                Ok(visits) => records.extend(
                    visits
                        .into_iter()
                        .map(|visit| Ok(attribute(map_visit(&host, &source, acquisition, visit)))),
                ),
                Err(e) => records.push(Err(e.with_path(path_str))),
            }
        }
        Ok(ParserRun::pull(records.into_iter()))
    }
}

fn map_url(host: &str, source: &SourceHandle, acquisition: Acquisition, url: UrlRecord) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(
        host,
        Artifact::Common(CommonArtifact::WebBrowsing(WebBrowsingArtifact::BrowserHistory)),
        provenance,
    );
    data.set("browser_history.record_type", "Url");
    data.set("browser_history.url.id", url.id);
    data.set("browser_history.url.url", url.url);
    data.set("browser_history.url.title", url.title);
    data.set("browser_history.url.visit_count", url.visit_count);
    data.set("browser_history.url.typed_count", url.typed_count);
    if let Some(ts) = url.last_visit_time {
        data.set("browser_history.url.last_visit_time", ts);
    }
    data.set("browser_history.url.hidden", url.hidden as u64);
    data
}

fn map_visit(host: &str, source: &SourceHandle, acquisition: Acquisition, visit: VisitRecord) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let mut data = ForensicData::new(
        host,
        Artifact::Common(CommonArtifact::WebBrowsing(WebBrowsingArtifact::BrowserHistory)),
        provenance,
    );
    data.set("browser_history.record_type", "Visit");
    data.set("browser_history.visit.id", visit.id);
    data.set("browser_history.visit.url_id", visit.url_id);
    if let Some(ts) = visit.visit_time {
        data.set("browser_history.visit.visit_time", ts);
    }
    if let Some(from_visit) = visit.from_visit {
        data.set("browser_history.visit.from_visit", from_visit);
    }
    data.set("browser_history.visit.transition", visit.transition);
    data.set("browser_history.visit.visit_duration", visit.visit_duration);
    data
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use forensic_rs::prelude::*;

    use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};

    use super::{BrowserHistoryParserFactory, DEFINITIONS};

    const CHROME: &str = "Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History";

    /// The Chrome and Vivaldi locations of the real definitions, restated here: this crate can't
    /// depend on `frnsc-artifacts`, and a pinned copy fails loudly if a definition changes.
    fn catalog() -> Arc<dyn ArtifactCatalog> {
        use std::borrow::Cow;
        fn def(name: &'static str, paths: &'static [Cow<'static, str>]) -> ArtifactDefinition {
            ArtifactDefinition {
                name: Cow::Borrowed(name),
                aliases: Cow::Borrowed(&[]),
                doc: Cow::Borrowed(""),
                sources: Cow::Owned(vec![SourceEntry {
                    source: ArtifactSource::File {
                        paths: Cow::Borrowed(paths),
                        separator: Separator::Backslash,
                    },
                    supported_os: Cow::Borrowed(&[]),
                }]),
                supported_os: Cow::Borrowed(&[Os::Windows]),
                urls: Cow::Borrowed(&[]),
            }
        }
        Arc::new(
            SliceCatalog::new(vec![
                def(
                    "ChromiumBasedBrowsersHistoryDatabaseFile",
                    &[
                        Cow::Borrowed(r"%%users.localappdata%%\Google\Chrome\User Data\*\History"),
                        Cow::Borrowed(r"%%users.localappdata%%\Google\Chrome\User Data\*\History-journal"),
                    ],
                ),
                def(
                    "VivaldiBrowserHistoryDatabaseFile",
                    &[Cow::Borrowed(r"%%users.localappdata%%\Vivaldi\User Data\*\History")],
                ),
            ])
            .unwrap(),
        )
    }

    fn chrome_history() -> Vec<u8> {
        std::fs::read(format!("./artifacts/pipeline_fixture/{CHROME}")).unwrap()
    }

    fn run(sources: TriageSources) -> Vec<ForensicResult<ForensicData>> {
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let parser = BrowserHistoryParserFactory::new();
        assert!(parser.can_parse(&ctx));
        collect_run(parser.open(&ctx).unwrap()).unwrap()
    }

    /// `(artifact.located_by, artifact.definition)` of every record, deduplicated.
    fn attribution(items: &[ForensicResult<ForensicData>]) -> Vec<(String, Option<String>)> {
        let set: std::collections::BTreeSet<(String, Option<String>)> = items
            .iter()
            .filter_map(|r| r.as_ref().ok())
            .map(|d| {
                (
                    d.field_as_str(ARTIFACT_LOCATED_BY).unwrap_or("").to_string(),
                    d.field_as_str(ARTIFACT_DEFINITION).map(str::to_string),
                )
            })
            .collect();
        set.into_iter().collect()
    }

    fn errors(items: &[ForensicResult<ForensicData>]) -> Vec<String> {
        items
            .iter()
            .filter_map(|r| r.as_ref().err())
            .map(|e| e.to_string())
            .collect()
    }

    #[test]
    fn declares_the_schema_and_every_definition() {
        let parser = BrowserHistoryParserFactory::new();
        let declared: Vec<&str> = parser
            .descriptor()
            .requirements
            .iter()
            .filter_map(|r| match r {
                Requirement::Artifact(a) => Some(&*a.name),
                _ => None,
            })
            .collect();
        assert_eq!(declared, DEFINITIONS);
        assert!(
            parser
                .descriptor()
                .requirements
                .iter()
                .any(|r| matches!(r, Requirement::Database(_)))
        );
    }

    #[test]
    fn with_a_catalog_a_profile_s_history_is_found_at_its_location_and_its_journal_is_not_read() {
        let fs = InMemoryVirtualFileSystem::new()
            .with_file(CHROME, chrome_history())
            .with_file(format!("{CHROME}-journal"), vec![0u8; 512]);
        let items = run(TriageSources::builder().vfs(Arc::new(fs)).catalog(catalog()).build());
        assert_eq!(errors(&items), Vec::<String>::new());
        assert!(!items.is_empty());
        assert_eq!(
            attribution(&items),
            vec![(
                "location".to_string(),
                Some("ChromiumBasedBrowsersHistoryDatabaseFile".to_string())
            )]
        );
    }

    #[test]
    fn with_a_catalog_a_collection_is_searched_by_name_and_a_non_sqlite_namesake_is_skipped() {
        let fs = InMemoryVirtualFileSystem::new()
            .with_file("export/browsers/chrome/History", chrome_history())
            // Same name, not a database: a collision, not a corrupt artifact.
            .with_file("export/notes/History", b"what the user typed in a notes app".to_vec());
        let items = run(TriageSources::builder().vfs(Arc::new(fs)).catalog(catalog()).build());
        assert_eq!(errors(&items), Vec::<String>::new());
        assert!(!items.is_empty());
        assert_eq!(
            attribution(&items),
            vec![(
                "file_name".to_string(),
                Some("ChromiumBasedBrowsersHistoryDatabaseFile".to_string())
            )]
        );
    }

    #[test]
    fn without_a_catalog_the_crate_s_own_globs_still_find_it() {
        let items = run(TriageSources::builder().vfs(load_vfs()).build());
        assert!(!items.is_empty());
        assert_eq!(attribution(&items), vec![("location".to_string(), None)]);
    }

    fn load_vfs() -> Arc<dyn FileSystem> {
        Arc::new(ChRootFileSystem::new(
            "./artifacts/pipeline_fixture",
            Arc::new(StdVirtualFS::new()),
        ))
    }

    #[derive(Clone, Default)]
    struct RecordCollector(Arc<Mutex<Vec<ForensicData>>>);

    impl TriageSink for RecordCollector {
        fn name(&self) -> &str {
            "record_collector"
        }
        fn on_data(&mut self, data: &ForensicData) -> ForensicResult<()> {
            self.0.lock().unwrap().push(data.clone());
            Ok(())
        }
        fn on_finding(&mut self, _finding: &Finding) -> ForensicResult<()> {
            Ok(())
        }
    }

    #[test]
    fn discovers_and_parses_history_under_a_user_profile() {
        let fs = load_vfs();

        let context = TriageContext::new("TEST-HOST", "default");
        let store = context.provenance_store();
        let collector = RecordCollector::default();

        let mut pipeline = TriagePipeline::builder()
            .context(context)
            .parser(Arc::new(BrowserHistoryParserFactory::new()))
            .sink(Box::new(collector.clone()))
            .build()
            .unwrap();

        let sources = TriageSources::builder()
            .vfs(fs)
            .acquisition(Acquisition::ImageRead)
            .build();
        let result = pipeline.run(&sources).unwrap();

        assert!(result.items_processed > 0);
        assert!(result.errors.is_empty());

        let records = collector.0.lock().unwrap();
        assert!(!records.is_empty());

        let mut record_types = std::collections::BTreeSet::new();
        for data in records.iter() {
            let confidence = data.confidence(&store);
            assert_ne!(confidence, Confidence::Unknown);
            if let Some(record_type) = data.field_as_str("browser_history.record_type") {
                record_types.insert(record_type.to_string());
            }
        }
        assert_eq!(
            record_types,
            std::collections::BTreeSet::from(["Url".to_string(), "Visit".to_string()])
        );
    }

    /// `artifacts/parser_error_fixture` has a real Chrome `History` next to
    /// a corrupt Edge one (200 zero bytes -- not a SQLite file at all).
    /// The corrupt file must surface as a `PipelineResult.errors` entry
    /// instead of silently vanishing, and must not stop the good Chrome
    /// profile from being parsed. Regression test for the "one bad file
    /// silently drops every other discovered profile" bug.
    #[test]
    fn a_corrupt_history_file_is_reported_not_silently_dropped() {
        let fs: Arc<dyn FileSystem> = Arc::new(ChRootFileSystem::new(
            "./artifacts/parser_error_fixture",
            Arc::new(StdVirtualFS::new()),
        ));

        let context = TriageContext::new("TEST-HOST", "default");
        let collector = RecordCollector::default();

        let mut pipeline = TriagePipeline::builder()
            .context(context)
            .parser(Arc::new(BrowserHistoryParserFactory::new()))
            .sink(Box::new(collector.clone()))
            .build()
            .unwrap();

        let sources = TriageSources::builder()
            .vfs(fs)
            .acquisition(Acquisition::ImageRead)
            .build();
        let result = pipeline.run(&sources).unwrap();

        assert!(
            !result.errors.is_empty(),
            "the corrupt Edge History must surface as a pipeline error"
        );

        let records = collector.0.lock().unwrap();
        assert!(
            !records.is_empty(),
            "the good Chrome History must still be parsed despite the corrupt Edge one"
        );
    }
}
