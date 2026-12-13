//! `cargo +nightly fuzz run record_schema`: the two decoders that take bytes straight from a
//! cell: the record decoder (serial-type header and values) and the `CREATE TABLE` scanner the
//! catalog runs over `sqlite_schema.sql`. Also the varint reader. Cheap and fast, so it reaches
//! corners the whole-database targets rarely do.
#![no_main]

use frnsc_sqlite::sqlite::format::TextEncoding;
use frnsc_sqlite::sqlite::record::{decode_record, decode_text};
use frnsc_sqlite::sqlite::schema::parse_create_table;
use frnsc_sqlite::sqlite::varint::read_varint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = read_varint(data);
    let _ = decode_record(data);
    for encoding in [TextEncoding::Utf8, TextEncoding::Utf16Le, TextEncoding::Utf16Be] {
        let _ = decode_text(data, encoding);
    }
    let sql = String::from_utf8_lossy(data);
    let _ = parse_create_table(&sql);
});
