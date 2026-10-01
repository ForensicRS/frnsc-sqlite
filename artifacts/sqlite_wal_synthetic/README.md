# sqlite_wal_synthetic fixture

Two databases whose newest data lives only in their write-ahead log, written by Python's stdlib
`sqlite3` from `forensic-testenv/generators/sqlite_wal.py` and copied while the writing connection
was still open (closing it would checkpoint the log away). They are registered there as
`sqlite-wal-committed-synthetic` and `sqlite-wal-restarted-synthetic`. Real SQLite wrote both logs
(little-endian checksums, 4 KiB pages), so they check the replay against the format as SQLite
writes it, not as this crate reads it.

- `committed/`: `wal.db` is page 1 alone, with an empty schema. The log holds 104 frames: 6 for the
  table's creation and four committed transactions (inserts, an update, a delete), leaving rows 1
  (`one, updated`), 3, 4 and 5 (`five ✓`), then 98 frames a transaction spilled and never
  committed (rows 100 to 299). Page 2 is in the log five times; the four older versions still
  hold row 2 before its deletion.
- `restarted/`: rows 1 to 10 were checkpointed into `wal.db` with `wal_checkpoint(RESTART)`, then
  row 11 was committed. The log restarted with new salts: 1 live frame, then 30 frames of the
  earlier generation.

Not byte-reproducible (SQLite draws the salts at random): regenerating gives new files, which then
need new pins in forensic-testenv.
