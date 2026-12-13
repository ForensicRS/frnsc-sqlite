//! Write-ahead log (`<db>-wal`) replay.
//!
//! A database in WAL mode keeps its newest transactions in the `-wal` beside it until a checkpoint
//! copies them into the database file. Reading the database file alone misses them: on a live
//! system, or a collection copied from one, that is the newest evidence. [`WalOverlay`] presents
//! the database as SQLite itself would read it: each page from the newest *committed* frame of
//! the log that holds it, else from the database file.
//!
//! The log is validated the way SQLite recovers it (`walIndexRecover`):
//!
//! * the 32-byte header has the WAL magic, format version 3007000 and a valid checksum;
//! * frames are read in order while each one carries the header's salts and continues the
//!   cumulative checksum. The first that doesn't ends the log: what follows is a torn write or
//!   frames of an earlier generation of the log, left behind when a checkpoint restarted it;
//! * only frames up to the last commit frame (one with a database size) count. Valid frames after
//!   it belong to a transaction that never committed.
//!
//! The `-shm` index is not read: it is derived from the log, and may be stale or missing in a
//! collection. Layout: <https://www.sqlite.org/fileformat2.html#the_write_ahead_log>

use std::borrow::Cow;
use std::collections::HashMap;

use forensic_rs::err::{ForensicError, ForensicResult};

use crate::sqlite::reader::PageReader;

const WAL_HEADER_SIZE: usize = 32;
const FRAME_HEADER_SIZE: usize = 24;
/// Checksums over big-endian words.
const MAGIC_BE: u32 = 0x377f_0683;
/// Checksums over little-endian words.
const MAGIC_LE: u32 = 0x377f_0682;
const FORMAT_VERSION: u32 = 3_007_000;

/// Why frame scanning stopped before the end of the log. Each is how a real log can end, not an
/// error: SQLite stops at the same frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalEnd {
    /// The log ends on a frame boundary.
    EndOfLog,
    /// The last frame is cut short.
    Truncated,
    /// A frame carries other salts: from an earlier generation of the log, overwritten in part
    /// after a checkpoint restarted it.
    SaltMismatch,
    /// A frame's checksum doesn't continue the chain: a torn or damaged write.
    ChecksumMismatch,
}

impl WalEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            WalEnd::EndOfLog => "end_of_log",
            WalEnd::Truncated => "truncated",
            WalEnd::SaltMismatch => "salt_mismatch",
            WalEnd::ChecksumMismatch => "checksum_mismatch",
        }
    }
}

/// What a log held and how much of it was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalReplay {
    pub page_size: u32,
    pub checkpoint_sequence: u32,
    /// Frames that passed validation, committed or not.
    pub valid_frames: usize,
    /// Valid frames up to the last commit: the ones applied.
    pub committed_frames: usize,
    /// Committed transactions (commit frames).
    pub transactions: usize,
    /// Valid frames after the last commit, not applied: a transaction that never committed.
    pub uncommitted_frames: usize,
    /// Committed frames whose page a later committed frame replaced. Their older page versions
    /// are in the log but not in the replayed database.
    pub superseded_frames: usize,
    /// Distinct pages the replay takes from the log.
    pub pages: usize,
    /// The database size, in pages, after the last commit; `None` when nothing committed.
    pub database_pages: Option<u32>,
    /// Pages at the end of [`Self::database_pages`] that neither the log nor the database file
    /// holds. The commit frame's size field is a claim: a damaged or crafted one can name up to
    /// 2^32 - 1 pages. The replayed database ends at the last page something holds, so this many
    /// claimed pages are not readable; `0` for a consistent log.
    pub unbacked_pages: u32,
    /// Bytes of the log after the last valid frame.
    pub trailing_bytes: usize,
    pub end: WalEnd,
}

impl WalReplay {
    /// Whether the replay changes anything.
    pub fn is_empty(&self) -> bool {
        self.committed_frames == 0
    }
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// SQLite's WAL checksum over `data` (a multiple of 8 bytes), continuing from `(s0, s1)`.
fn checksum(big_endian: bool, data: &[u8], (mut s0, mut s1): (u32, u32)) -> (u32, u32) {
    let word = |c: &[u8]| {
        let w = [c[0], c[1], c[2], c[3]];
        if big_endian {
            u32::from_be_bytes(w)
        } else {
            u32::from_le_bytes(w)
        }
    };
    for pair in data.chunks_exact(8) {
        s0 = s0.wrapping_add(word(&pair[0..4]).wrapping_add(s1));
        s1 = s1.wrapping_add(word(&pair[4..8]).wrapping_add(s0));
    }
    (s0, s1)
}

/// A database read through its write-ahead log: pages the log committed come from the log, the
/// rest from the database file.
pub struct WalOverlay {
    main: Box<dyn PageReader>,
    wal: Box<dyn PageReader>,
    page_size: usize,
    /// Page number -> offset in the log of the newest committed frame's page data.
    frames: HashMap<u32, usize>,
    total_size: usize,
    replay: WalReplay,
}

impl WalOverlay {
    /// Validates `wal` and lays its committed frames over `main`, whose pages are `page_size`
    /// bytes. A log whose header is not a valid WAL header for this database is an error: SQLite
    /// would ignore it, and an analyst needs to know it was not read.
    pub fn new(main: Box<dyn PageReader>, wal: Box<dyn PageReader>, page_size: u32) -> ForensicResult<Self> {
        let invalid = |reason: String| ForensicError::invalid_format("SQLite WAL", reason);
        let wal_size = wal.total_size();
        if wal_size < WAL_HEADER_SIZE {
            return Err(invalid(format!("{wal_size} bytes is shorter than the 32-byte header")));
        }
        let header = wal.read_page(0, WAL_HEADER_SIZE)?.into_owned();
        let big_endian = match be32(&header, 0) {
            MAGIC_BE => true,
            MAGIC_LE => false,
            magic => return Err(invalid(format!("bad magic {magic:#010x}"))),
        };
        let version = be32(&header, 4);
        if version != FORMAT_VERSION {
            return Err(invalid(format!("unknown format version {version}")));
        }
        let wal_page_size = be32(&header, 8);
        if wal_page_size != page_size {
            return Err(invalid(format!(
                "page size {wal_page_size} differs from the database's {page_size}"
            )));
        }
        let header_sum = checksum(big_endian, &header[0..24], (0, 0));
        if header_sum != (be32(&header, 24), be32(&header, 28)) {
            return Err(invalid("header checksum mismatch".to_string()));
        }
        let salts = (be32(&header, 16), be32(&header, 20));
        let page = page_size as usize;
        let frame_size = FRAME_HEADER_SIZE + page;

        let mut sum = header_sum;
        let mut pending: Vec<(u32, usize)> = Vec::new();
        let mut frames: HashMap<u32, usize> = HashMap::new();
        let mut replay = WalReplay {
            page_size,
            checkpoint_sequence: be32(&header, 12),
            valid_frames: 0,
            committed_frames: 0,
            transactions: 0,
            uncommitted_frames: 0,
            superseded_frames: 0,
            pages: 0,
            database_pages: None,
            unbacked_pages: 0,
            trailing_bytes: 0,
            end: WalEnd::EndOfLog,
        };
        let mut offset = WAL_HEADER_SIZE;
        while offset < wal_size {
            if offset + frame_size > wal_size {
                replay.end = WalEnd::Truncated;
                break;
            }
            let frame = wal.read_page(offset, frame_size)?;
            let page_number = be32(&frame, 0);
            if (be32(&frame, 8), be32(&frame, 12)) != salts || page_number == 0 {
                replay.end = WalEnd::SaltMismatch;
                break;
            }
            let frame_sum = checksum(
                big_endian,
                &frame[FRAME_HEADER_SIZE..],
                checksum(big_endian, &frame[0..8], sum),
            );
            if frame_sum != (be32(&frame, 16), be32(&frame, 20)) {
                replay.end = WalEnd::ChecksumMismatch;
                break;
            }
            sum = frame_sum;
            replay.valid_frames += 1;
            pending.push((page_number, offset + FRAME_HEADER_SIZE));
            let database_pages = be32(&frame, 4);
            if database_pages != 0 {
                for (page_number, data) in pending.drain(..) {
                    if frames.insert(page_number, data).is_some() {
                        replay.superseded_frames += 1;
                    }
                }
                replay.committed_frames = replay.valid_frames;
                replay.transactions += 1;
                replay.database_pages = Some(database_pages);
            }
            offset += frame_size;
        }
        replay.uncommitted_frames = pending.len();
        replay.trailing_bytes = wal_size - (WAL_HEADER_SIZE + replay.valid_frames * frame_size);
        // A commit that shrank the database leaves frames for pages past its end: not part of it.
        if let Some(pages) = replay.database_pages {
            frames.retain(|&n, _| n <= pages);
        }
        replay.pages = frames.len();
        let total_size = match replay.database_pages {
            Some(pages) => {
                // The claimed size is read only as far as some page backs it: the database file's
                // own pages, or the highest page the log commits. A size past both would make every
                // size-derived bound downstream (a cell's payload length, a scan's page cap)
                // meaningless, and every page in the gap is unreadable anyway.
                let main_pages = main.total_size().div_ceil(page);
                let log_pages = frames.keys().copied().max().unwrap_or(0) as usize;
                let backed = (pages as usize).min(main_pages.max(log_pages));
                replay.unbacked_pages = pages - backed as u32;
                if replay.unbacked_pages > 0 {
                    forensic_rs::warn!(
                        "SQLite WAL: the last commit claims {pages} pages but only {backed} are held by \
                         the log or the database file; the replayed database ends at page {backed}"
                    );
                }
                backed * page
            }
            None => main.total_size(),
        };
        Ok(Self {
            main,
            wal,
            page_size: page,
            frames,
            total_size,
            replay,
        })
    }

    pub fn replay(&self) -> &WalReplay {
        &self.replay
    }

    /// Whether page `page_number` (1-based) is read from the log.
    pub fn page_in_wal(&self, page_number: u32) -> bool {
        self.frames.contains_key(&page_number)
    }

    fn read_one_page(&self, page_index: usize, within: usize, len: usize) -> ForensicResult<Cow<'_, [u8]>> {
        match u32::try_from(page_index + 1).ok().and_then(|n| self.frames.get(&n)) {
            Some(&data) => self.wal.read_page(data + within, len),
            None => self.main.read_page(page_index * self.page_size + within, len),
        }
    }
}

impl PageReader for WalOverlay {
    fn read_page<'a>(&'a self, offset: usize, size: usize) -> ForensicResult<Cow<'a, [u8]>> {
        let end = offset.saturating_add(size);
        if end > self.total_size {
            return Err(ForensicError::buffer_too_small(end, self.total_size, "SQLite page"));
        }
        let (first, within) = (offset / self.page_size, offset % self.page_size);
        if within + size <= self.page_size {
            return self.read_one_page(first, within, size);
        }
        // A read spanning pages (the engine reads whole pages, so only an odd caller does this).
        let mut out = Vec::with_capacity(size);
        let mut at = offset;
        while at < end {
            let (index, within) = (at / self.page_size, at % self.page_size);
            let len = (self.page_size - within).min(end - at);
            out.extend_from_slice(&self.read_one_page(index, within, len)?);
            at += len;
        }
        Ok(Cow::Owned(out))
    }

    fn total_size(&self) -> usize {
        self.total_size
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::sqlite::reader::SliceReader;

    const PAGE: u32 = 512;

    /// A log over `PAGE`-byte pages: `frames` as (page number, database size or 0, fill byte).
    fn wal(big_endian: bool, salts: (u32, u32), frames: &[(u32, u32, u8)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(if big_endian { MAGIC_BE } else { MAGIC_LE }).to_be_bytes());
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&PAGE.to_be_bytes());
        out.extend_from_slice(&7u32.to_be_bytes());
        out.extend_from_slice(&salts.0.to_be_bytes());
        out.extend_from_slice(&salts.1.to_be_bytes());
        let mut sum = checksum(big_endian, &out[0..24], (0, 0));
        out.extend_from_slice(&sum.0.to_be_bytes());
        out.extend_from_slice(&sum.1.to_be_bytes());
        for &(page_number, db_pages, fill) in frames {
            let mut head = Vec::new();
            head.extend_from_slice(&page_number.to_be_bytes());
            head.extend_from_slice(&db_pages.to_be_bytes());
            let data = vec![fill; PAGE as usize];
            sum = checksum(big_endian, &data, checksum(big_endian, &head, sum));
            head.extend_from_slice(&salts.0.to_be_bytes());
            head.extend_from_slice(&salts.1.to_be_bytes());
            head.extend_from_slice(&sum.0.to_be_bytes());
            head.extend_from_slice(&sum.1.to_be_bytes());
            out.extend_from_slice(&head);
            out.extend_from_slice(&data);
        }
        out
    }

    /// Three pages filled with 1, 2 and 3.
    fn main() -> Vec<u8> {
        [1u8, 2, 3].iter().flat_map(|&b| vec![b; PAGE as usize]).collect()
    }

    fn overlay(log: Vec<u8>) -> ForensicResult<WalOverlay> {
        WalOverlay::new(
            Box::new(SliceReader::new(main())),
            Box::new(SliceReader::new(log)),
            PAGE,
        )
    }

    fn page(o: &WalOverlay, n: usize) -> u8 {
        o.read_page((n - 1) * PAGE as usize, PAGE as usize).unwrap()[0]
    }

    #[test]
    fn committed_frames_replace_pages_and_the_newest_wins() {
        for big_endian in [true, false] {
            let o = overlay(wal(big_endian, (1, 2), &[(2, 0, 20), (2, 3, 21), (3, 3, 30)])).unwrap();
            assert_eq!((page(&o, 1), page(&o, 2), page(&o, 3)), (1, 21, 30));
            let r = o.replay();
            assert_eq!((r.valid_frames, r.committed_frames, r.transactions), (3, 3, 2));
            assert_eq!((r.superseded_frames, r.pages, r.end), (1, 2, WalEnd::EndOfLog));
        }
    }

    #[test]
    fn a_grown_database_reads_its_new_pages_from_the_log() {
        let o = overlay(wal(true, (1, 2), &[(4, 4, 40)])).unwrap();
        assert_eq!(o.total_size(), 4 * PAGE as usize);
        assert_eq!(page(&o, 4), 40);
        assert!(o.read_page(4 * PAGE as usize, 1).is_err());
    }

    #[test]
    fn a_commit_claiming_pages_nothing_holds_does_not_inflate_the_database() {
        // R6: the commit frame's database size is evidence. 2^32 - 1 pages of 512 bytes is 2 TiB:
        // used as the readable size it let a cell claim a terabyte payload and size a buffer for it.
        let o = overlay(wal(true, (1, 2), &[(2, u32::MAX, 20)])).unwrap();
        assert_eq!(
            o.total_size(),
            3 * PAGE as usize,
            "the database file's 3 pages, no more"
        );
        let r = o.replay();
        assert_eq!(r.database_pages, Some(u32::MAX));
        assert_eq!(r.unbacked_pages, u32::MAX - 3);
        assert_eq!(page(&o, 2), 20);
        // A frame past the database file's end still backs the size up to that page.
        let o = overlay(wal(true, (1, 2), &[(6, u32::MAX, 60)])).unwrap();
        assert_eq!(o.total_size(), 6 * PAGE as usize);
        assert_eq!(page(&o, 6), 60);
        assert_eq!(o.replay().unbacked_pages, u32::MAX - 6);
    }

    #[test]
    fn frames_after_the_last_commit_are_not_applied() {
        let o = overlay(wal(true, (1, 2), &[(2, 3, 20), (3, 0, 30)])).unwrap();
        assert_eq!((page(&o, 2), page(&o, 3)), (20, 3));
        assert_eq!((o.replay().committed_frames, o.replay().uncommitted_frames), (1, 1));
    }

    #[test]
    fn a_damaged_frame_ends_the_log_there() {
        let mut log = wal(true, (1, 2), &[(2, 3, 20), (3, 3, 30)]);
        let second_data = WAL_HEADER_SIZE + FRAME_HEADER_SIZE + PAGE as usize + FRAME_HEADER_SIZE;
        log[second_data + 5] ^= 0xFF;
        let o = overlay(log).unwrap();
        assert_eq!((page(&o, 2), page(&o, 3)), (20, 3));
        assert_eq!(o.replay().end, WalEnd::ChecksumMismatch);
        assert_eq!(o.replay().trailing_bytes, FRAME_HEADER_SIZE + PAGE as usize);
    }

    #[test]
    fn frames_of_an_earlier_generation_are_not_applied() {
        let old = wal(true, (1, 2), &[(2, 3, 20), (3, 3, 30)]);
        let mut log = wal(true, (2, 9), &[(2, 3, 22)]);
        let frame = FRAME_HEADER_SIZE + PAGE as usize;
        log.extend_from_slice(&old[WAL_HEADER_SIZE + frame..]);
        let o = overlay(log).unwrap();
        assert_eq!((page(&o, 2), page(&o, 3)), (22, 3));
        assert_eq!(o.replay().end, WalEnd::SaltMismatch);
    }

    #[test]
    fn a_cut_frame_and_an_empty_log_change_nothing() {
        let mut log = wal(true, (1, 2), &[(2, 3, 20)]);
        log.truncate(log.len() - 1);
        let o = overlay(log).unwrap();
        assert_eq!((page(&o, 2), o.replay().end), (2, WalEnd::Truncated));
        let o = overlay(wal(true, (1, 2), &[])).unwrap();
        assert!(o.replay().is_empty());
        assert_eq!(o.total_size(), 3 * PAGE as usize);
    }

    #[test]
    fn a_log_that_is_not_one_for_this_database_is_an_error() {
        let mut bad_magic = wal(true, (1, 2), &[]);
        bad_magic[0] = 0;
        let mut bad_sum = wal(true, (1, 2), &[]);
        bad_sum[31] ^= 1;
        for log in [vec![0u8; 0], bad_magic, bad_sum] {
            assert!(overlay(log).is_err());
        }
        let other_size = WalOverlay::new(
            Box::new(SliceReader::new(main())),
            Box::new(SliceReader::new(wal(true, (1, 2), &[]))),
            1024,
        );
        assert!(other_size.is_err());
    }

    #[test]
    fn a_read_across_pages_takes_each_part_from_where_it_lives() {
        let o = overlay(wal(true, (1, 2), &[(2, 3, 20)])).unwrap();
        let bytes = o.read_page(PAGE as usize - 2, 4).unwrap();
        assert_eq!(&*bytes, &[1, 1, 20, 20]);
    }
}
