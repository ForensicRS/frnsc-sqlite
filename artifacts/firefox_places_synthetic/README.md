# firefox_places_synthetic fixture

`places.sqlite` is a synthetic Firefox history database (24 KiB), written by Python's stdlib
`sqlite3` from `forensic-testenv/generators/firefox_places.py`, the same bytes registered there as
`sqlite-firefox-places-synthetic` (sha256 `4bbed167...`). It holds the `moz_places`,
`moz_historyvisits`, `moz_anno_attributes` and `moz_annos` subset Firefox writes:

- 4 places: one bookmarked and never visited (NULL `title` and `last_visit_date`), one with an
  empty title, one with a non-ASCII title;
- 4 visits: typed, link, and two download visits, chained through `from_visit`;
- 2 downloads: `setup.exe` finished (state 1, end time, 1 MiB) and `broken.zip` failed (state 3,
  end time, no size);
- one non-download annotation, which a downloads reader must skip.

Regenerate with `python3 generators/firefox_places.py` in `forensic-testenv` and copy
`generators/out/firefox_places/places.sqlite` here; the generator is deterministic.
