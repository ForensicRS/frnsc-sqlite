use forensic_rs::prelude::*;

use crate::artifacts::browser_history::{UrlRecord, VisitRecord, scan_urls, scan_visits};
use crate::artifacts::discovery::{discover, is_database, open_database};

const WHO: &str = "BrowserHistoryParserFactory";

/// The ForensicArtifacts definitions of Chromium-family history databases this parser reads,
/// sorted. `BraveBrowserHistoryDatabaseFile` and `VivaldiBrowserHistoryDatabaseFile` are local
/// additions to the knowledge base (`frnsc-artifacts`), covering what
/// `ChromiumBasedBrowsersHistoryDatabaseFile` misses.
pub const DEFINITIONS: &[&str] = &[
    "BraveBrowserHistoryDatabaseFile",
    "ChromiumBasedBrowsersHistoryDatabaseFile",
    "VivaldiBrowserHistoryDatabaseFile",
];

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
            .with_artifacts(vec![Artifact::from(CommonArtifact::WebBrowsing(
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
        // The definitions also name each database's rollback journal, which isn't a database.
        let discovered = discover(ctx, fs.as_ref(), DEFINITIONS, &HISTORY_GLOBS, &["-journal"], WHO)?;
        let schema = history_schema();

        // Problems first, so they're not buried after the records.
        let mut records: Vec<ForensicResult<ForensicData>> = discovered.errors.into_iter().map(Err).collect();
        for found in discovered.files {
            if ctx.is_cancelled() {
                break;
            }
            match is_database(fs.as_ref(), &found, WHO) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    records.push(Err(e));
                    continue;
                }
            }
            let (path, found_by, definition) = (found.path, found.found_by, found.definition);
            let path_str = path.to_string();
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
            // A database left in WAL mode is read with its committed log replayed.
            let mut wal_errors = Vec::new();
            let opened = open_database(fs.as_ref(), &path, WHO, &mut wal_errors);
            records.extend(wal_errors.into_iter().map(Err));
            let db = match opened {
                Ok(db) => db,
                Err(e) => {
                    records.push(Err(e));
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
            match scan_urls(&db) {
                Ok(scan) => {
                    let errors: Vec<_> = scan.errors(&path_str).map(Err).collect();
                    records.extend(
                        scan.records
                            .into_iter()
                            .map(|url| Ok(attribute(map_url(&host, &source, acquisition, url)))),
                    );
                    records.extend(errors);
                }
                Err(e) => records.push(Err(e.with_path(path_str.clone()))),
            }
            match scan_visits(&db) {
                Ok(scan) => {
                    let errors: Vec<_> = scan.errors(&path_str).map(Err).collect();
                    records.extend(
                        scan.records
                            .into_iter()
                            .map(|visit| Ok(attribute(map_visit(&host, &source, acquisition, visit)))),
                    );
                    records.extend(errors);
                }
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
        Artifact::from(CommonArtifact::WebBrowsing(WebBrowsingArtifact::BrowserHistory)),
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
        Artifact::from(CommonArtifact::WebBrowsing(WebBrowsingArtifact::BrowserHistory)),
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

    /// Collections hold empty folders where a file was not copied: there is no database there,
    /// so nothing was lost by not reading one.
    #[test]
    fn an_empty_folder_named_like_the_database_is_absent_not_an_error() {
        let root = std::env::temp_dir().join(format!("frnsc-sqlite-empty-{}", std::process::id()));
        let folder = root.join(CHROME);
        std::fs::create_dir_all(&folder).unwrap();
        let fs: Arc<dyn FileSystem> = Arc::new(ChRootFileSystem::new(
            root.to_str().unwrap(),
            Arc::new(StdVirtualFS::new()),
        ));
        let by_location = run(TriageSources::builder().vfs(Arc::clone(&fs)).catalog(catalog()).build());
        let by_glob = run(TriageSources::builder().vfs(fs).build());
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(errors(&by_location), Vec::<String>::new());
        assert_eq!(errors(&by_glob), Vec::<String>::new());
    }

    /// A folder with something in it where a database should be is not explained by a missing
    /// copy: it is still reported.
    #[test]
    fn a_folder_with_content_named_like_the_database_is_still_an_error() {
        let fs = InMemoryVirtualFileSystem::new().with_file(format!("{CHROME}/inside"), vec![1u8; 32]);
        let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
        assert!(!errors(&items).is_empty());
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
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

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
