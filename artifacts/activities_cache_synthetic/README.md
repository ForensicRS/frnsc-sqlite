# activities_cache_synthetic fixture

`ActivitiesCache.db` is a synthetic Windows Timeline database (28 KiB), written by Python's stdlib
`sqlite3` from `forensic-testenv/generators/activities_cache.py`, the same bytes registered there
as `sqlite-activities-cache-synthetic` (sha256 `731b50b5...`). It has Windows 10 1903's tables
(`Activity`, `ActivityOperation`, `Activity_PackageId`, `Metadata`) and declared types: ids are
16-byte blobs, times Unix seconds, payloads UTF-8 JSON blobs.

- 6 activities: Notepad opening `notes.txt` (type 5, no end time), Notepad in focus for 120 s
  (type 6), Calculator in focus and deleted by the user (status 3, a non-ASCII display text), a
  clipboard entry (type 10, NULL payload, a ClipboardPayload), a copy (type 16, group `Copy`), and
  an activity type no reader knows (99);
- 2 queued operations: the copy's upload, and the deletion of `secret.txt`'s open activity, which
  is no longer in `Activity`.

Regenerate with `python3 generators/activities_cache.py` in `forensic-testenv` and copy
`generators/out/activities_cache/ActivitiesCache.db` here; the generator is deterministic.

`wal/` is the same database left in WAL mode the way Windows leaves it: `ActivitiesCache.db` holds
the 6 activities above, and `ActivitiesCache.db-wal` (written by real SQLite) commits a seventh,
Notepad opening `todo.txt` on 2026-03-02T08:00:00, which only a reader that replays the log sees.
Registered as `sqlite-activities-cache-wal-synthetic` and `...-wal-log`; not byte-reproducible,
because SQLite draws the log's salts at random.
