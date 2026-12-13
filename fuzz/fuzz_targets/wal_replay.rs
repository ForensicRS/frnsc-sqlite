//! `cargo +nightly fuzz run wal_replay`: a hostile database and write-ahead log pair. The log's
//! committed frames are validated and laid over the database, then every table is read to the end
//! and deleted-row recovery runs over the result.
//!
//! Input: `flags (1 byte) | db_len (u32 LE) | database (db_len bytes) | log (the rest)`. With bit 0
//! of `flags` set, the target first makes the log pass validation: it writes the WAL magic
//! (big-endian checksums when bit 1 is set), the format version and the database's page size into
//! the header, and the header's salts and a continuing checksum into every whole frame. Without
//! it, random bytes almost never get past the checksums, and the replay itself would go untested.
//! The page numbers and commit sizes in the frame headers stay as the fuzzer wrote them.
//! A timeout or an out-of-memory report is a finding, like a crash.
#![no_main]

#[path = "common.rs"]
mod common;

use frnsc_sqlite::sqlite::db::SqliteDb;
use frnsc_sqlite::sqlite::reader::SliceReader;
use libfuzzer_sys::fuzz_target;

const WAL_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;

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

/// The database header's page size (`1` means 65536), or 0 when there is none.
fn page_size(db: &[u8]) -> u32 {
    match db.get(16..18) {
        Some(&[0, 1]) => 65536,
        Some(&[hi, lo]) => u16::from_be_bytes([hi, lo]) as u32,
        _ => 0,
    }
}

fn make_valid(wal: &mut [u8], page: u32, big_endian: bool) {
    if wal.len() < WAL_HEADER || page == 0 {
        return;
    }
    let magic: u32 = if big_endian { 0x377f_0683 } else { 0x377f_0682 };
    wal[0..4].copy_from_slice(&magic.to_be_bytes());
    wal[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
    wal[8..12].copy_from_slice(&page.to_be_bytes());
    let mut sum = checksum(big_endian, &wal[0..24], (0, 0));
    wal[24..28].copy_from_slice(&sum.0.to_be_bytes());
    wal[28..32].copy_from_slice(&sum.1.to_be_bytes());
    let salts: [u8; 8] = wal[16..24].try_into().unwrap();
    let frame = FRAME_HEADER + page as usize;
    let mut at = WAL_HEADER;
    while at + frame <= wal.len() {
        wal[at + 8..at + 16].copy_from_slice(&salts);
        sum = checksum(big_endian, &wal[at..at + 8], sum);
        sum = checksum(big_endian, &wal[at + FRAME_HEADER..at + frame], sum);
        wal[at + 16..at + 20].copy_from_slice(&sum.0.to_be_bytes());
        wal[at + 20..at + 24].copy_from_slice(&sum.1.to_be_bytes());
        at += frame;
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let flags = data[0];
    let rest = &data[5..];
    let db_len = (u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize) % (rest.len() + 1);
    let (db, wal) = rest.split_at(db_len);
    let mut wal = wal.to_vec();
    if flags & 1 != 0 {
        make_valid(&mut wal, page_size(db), flags & 2 != 0);
    }
    let Ok(db) = SqliteDb::with_wal_reader(
        Box::new(SliceReader::new(db.to_vec())),
        Box::new(SliceReader::new(wal)),
    ) else {
        return;
    };
    let _ = db.wal();
    common::drain_db(&db);
    common::drain_recovery(&db);
});
