//! Synthetic SQLite databases with damage in them, built page by page, for the tests that a
//! scan which lost data says so. Every table has columns but its rows are all NULL.

const PAGE: usize = 4096;

/// What is wrong with a table's b-tree. Each shape reads exactly one row.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Damage {
    None,
    /// The leaf has a second cell whose record does not decode: one skipped.
    SkippedCell,
    /// The root is an interior page whose right child is itself: the walk stops early.
    TruncatedWalk,
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut bytes = vec![(v & 0x7f) as u8];
    v >>= 7;
    while v > 0 {
        bytes.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    bytes.reverse();
    bytes
}

/// A record of `(serial type, body)` values.
fn record(values: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let types: Vec<u8> = values.iter().flat_map(|(t, _)| varint(*t)).collect();
    assert!(types.len() < 127, "one-byte header length");
    let mut out = vec![types.len() as u8 + 1];
    out.extend(types);
    out.extend(values.iter().flat_map(|(_, body)| body.clone()));
    out
}

fn text(s: &str) -> (u64, Vec<u8>) {
    (13 + 2 * s.len() as u64, s.as_bytes().to_vec())
}

/// Writes `cells` (already encoded) into the page whose b-tree header is at `header`.
fn write_page(page: &mut [u8], header: usize, kind: u8, cells: &[Vec<u8>]) {
    page[header] = kind;
    page[header + 3..header + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    let pointers = header + if kind == 0x05 { 12 } else { 8 };
    let mut start = page.len();
    for (i, cell) in cells.iter().enumerate() {
        start -= cell.len();
        page[start..start + cell.len()].copy_from_slice(cell);
        page[pointers + i * 2..pointers + i * 2 + 2].copy_from_slice(&(start as u16).to_be_bytes());
    }
    page[header + 5..header + 7].copy_from_slice(&(start as u16).to_be_bytes());
}

fn leaf_cell(rowid: u64, payload: &[u8]) -> Vec<u8> {
    let mut cell = varint(payload.len() as u64);
    cell.extend(varint(rowid));
    cell.extend_from_slice(payload);
    cell
}

/// A database holding `tables` (name, columns after `id`, damage). With `damaged_schema`,
/// `sqlite_schema` also has a row that does not decode.
pub(crate) fn database(tables: &[(&str, &[&str], Damage)], damaged_schema: bool) -> Vec<u8> {
    let mut pages = vec![vec![0u8; PAGE]];
    let mut schema = Vec::new();
    for (name, columns, damage) in tables {
        let row = record(&vec![(0, Vec::new()); columns.len() + 1]);
        let mut cells = vec![leaf_cell(1, &row)];
        if *damage == Damage::SkippedCell {
            cells.push(leaf_cell(2, &[0x7f]));
        }
        let root = pages.len() as u32 + 1;
        if *damage == Damage::TruncatedWalk {
            let mut interior = vec![0u8; PAGE];
            let mut to_leaf = (root + 1).to_be_bytes().to_vec();
            to_leaf.extend(varint(1));
            write_page(&mut interior, 0, 0x05, &[to_leaf]);
            interior[8..12].copy_from_slice(&root.to_be_bytes());
            pages.push(interior);
        }
        let mut leaf = vec![0u8; PAGE];
        write_page(&mut leaf, 0, 0x0d, &cells);
        pages.push(leaf);

        let sql = format!("CREATE TABLE {name}(id INTEGER PRIMARY KEY, {})", columns.join(", "));
        let entry = record(&[
            text("table"),
            text(name),
            text(name),
            (4, root.to_be_bytes().to_vec()),
            text(&sql),
        ]);
        schema.push(leaf_cell(schema.len() as u64 + 1, &entry));
    }
    if damaged_schema {
        schema.push(leaf_cell(schema.len() as u64 + 1, &[0x7f]));
    }
    let count = pages.len() as u32;
    let first = &mut pages[0];
    first[0..16].copy_from_slice(crate::sqlite::format::MAGIC);
    first[16..18].copy_from_slice(&(PAGE as u16).to_be_bytes());
    first[28..32].copy_from_slice(&count.to_be_bytes());
    first[56..60].copy_from_slice(&1u32.to_be_bytes());
    write_page(first, 100, 0x0d, &schema);
    pages.concat()
}

const URLS: &[&str] = &[
    "url",
    "title",
    "visit_count",
    "typed_count",
    "last_visit_time",
    "hidden",
];
const VISITS: &[&str] = &["url", "visit_time", "from_visit", "transition", "visit_duration"];

/// A Chromium `History`.
pub(crate) fn chromium(urls: Damage, visits: Damage, damaged_schema: bool) -> Vec<u8> {
    database(&[("urls", URLS, urls), ("visits", VISITS, visits)], damaged_schema)
}

/// A Firefox `places.sqlite` with its annotation tables.
pub(crate) fn firefox(places: Damage, visits: Damage, annos: Damage) -> Vec<u8> {
    database(
        &[
            (
                "moz_places",
                &["url", "title", "visit_count", "hidden", "typed", "last_visit_date"],
                places,
            ),
            (
                "moz_historyvisits",
                &["from_visit", "place_id", "visit_date", "visit_type"],
                visits,
            ),
            ("moz_anno_attributes", &["name"], Damage::None),
            (
                "moz_annos",
                &["place_id", "anno_attribute_id", "content", "dateAdded"],
                annos,
            ),
        ],
        false,
    )
}

/// A Windows Timeline `ActivitiesCache.db`.
pub(crate) fn timeline(activity: Damage) -> Vec<u8> {
    database(
        &[(
            "Activity",
            &[
                "AppId",
                "ActivityType",
                "ActivityStatus",
                "LastModifiedTime",
                "StartTime",
                "EndTime",
                "Payload",
            ],
            activity,
        )],
        false,
    )
}
