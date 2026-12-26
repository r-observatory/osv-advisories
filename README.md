# osv-advisories

Security advisories for R packages, read once a day from [OSV](https://osv.dev), which publishes the [R Consortium advisory database](https://github.com/RConsortium/r-advisory-database). Part of [R Observatory](https://github.com/r-observatory).

Each run reads OSV's list of ecosystems and downloads the advisories of every ecosystem it wants that OSV lists: CRAN today, and Bioconductor once OSV publishes it. It works out which released CRAN versions each advisory affects by testing the advisory's ranges against every version CRAN has published (read from [cran-archive](https://github.com/r-observatory/cran-archive)), looks up the CVSS rating of each upstream CVE in OSV, and keeps a dated history of every change to an advisory.

## Access

`osv-advisories.db` (about 150 KB, not compressed) is on the rolling `current` release.

```sh
gh release download current --repo r-observatory/osv-advisories --pattern osv-advisories.db
```

```r
download.file(
  "https://github.com/r-observatory/osv-advisories/releases/download/current/osv-advisories.db",
  "osv-advisories.db", mode = "wb"
)
con <- DBI::dbConnect(RSQLite::SQLite(), "osv-advisories.db")

# Every released CRAN version an advisory affects
DBI::dbGetQuery(con, "SELECT package, version, advisory_id FROM advisory_affected_versions WHERE in_tarballs = 1")

# The versions that fix them, where there is one
DBI::dbGetQuery(con, "SELECT package, advisory_id, introduced, fixed FROM advisory_ranges ORDER BY package")
DBI::dbDisconnect(con)
```

```python
import sqlite3
import urllib.request

urllib.request.urlretrieve(
    "https://github.com/r-observatory/osv-advisories/releases/download/current/osv-advisories.db",
    "osv-advisories.db",
)
con = sqlite3.connect("osv-advisories.db")
rows = con.execute("SELECT id, summary FROM advisories ORDER BY published DESC").fetchall()
con.close()
```

For CRAN's data together with the other R Observatory sources, use [r-observatory/data](https://github.com/r-observatory/data) or the site, [observe.rstats.dev](https://observe.rstats.dev).

## Output

`osv-advisories.db` contains:

- `advisories`: one row per advisory (key `id`), with its summary, dates, upstream ids, typed references and raw OSV JSON. `in_osv` is 0 for an advisory OSV no longer lists, which is kept rather than dropped. `first_seen` is the day this pipeline first saw it.
- `advisory_ranges`: the affected ranges exactly as OSV states them, one row per interval. An interval with neither `fixed` nor `last_affected` has no end: every later version is affected too.
- `advisory_affected_versions`: one row per affected package version (key `advisory_id`, `package`, `version`). `basis` says whether the range found it, OSV listed it by name, or both. `in_tarballs` is 0 for a version OSV lists that CRAN never published under that name.
- `advisory_upstream`: the CVSS vector of each upstream id, with the base score and rating for CVSS 3.x vectors. `lookup_status` is `ok`, `not_in_osv`, `failed`, or `failed_kept_previous` when a failed lookup kept the last run's row.
- `advisory_history`: one row per advisory per OSV `modified` value (key `advisory_id`, `modified`), with the day it was first seen. Never shrinks.
- `advisory_meta`: the fetch time, the ecosystems OSV listed, and the tool versions.
- `data_dictionary`: what each table and column means.

The release also carries `manifest.json`, the raw OSV export `osv-CRAN-all.zip`, and `ADVISORY-DATA-LICENSE.txt`.

A `backup-YYYY-MM` release holds a copy made by the first run of each month. Backups are never overwritten or pruned.

## What to know before you use it

- A package without a row has no advisory in the R Consortium database, which is small (14 advisories on 2026-12-24). That is not a statement that the package is safe.
- `first_seen` begins on 2026-10-16, when this pipeline started. For when an advisory came out, use `published`.
- Versions are text and do not sort as versions. Compare them with `package_version()` in R.

An upstream rating describes the upstream flaw, not how exposed the R package is. Nothing here adds ratings up into a figure for a package.

A withdrawn advisory has no affected versions. An advisory OSV no longer lists (`in_osv = 0`) keeps only its `advisories` row: no ranges, affected versions or upstream rows.

## Updates

A run starts every day at 06:00 UTC and replaces the files on `current` a few minutes later. To see how fresh the data is, read `generated_at` in [manifest.json](https://github.com/r-observatory/osv-advisories/releases/download/current/manifest.json), which also gives the number of rows in each table.

## When a run publishes nothing

- OSV's ecosystem list does not include CRAN, or the CRAN export cannot be downloaded.
- The export zip is damaged: any unzip warning, or a different number of extracted `.json` files than the zip lists, stops the run.
- No advisories were parsed, or today's parsed count is below the previous run's by more than 10% (at least one is always tolerated).
- The previous release exists but cannot be downloaded, or reports an unexpected status. A repository with no release yet is a cold start.
- The cran-archive release cannot be downloaded, returns no versions, returns under 90% of the previous run's count, or no affected version matches a tarball when the previous run had some.
- The carried `advisories` table has fewer rows than the previous manifest declared, or `advisory_history` would lose rows or its earliest row.
- The same advisory id appears in two ecosystems.

A failed upstream lookup never stops a run. It is counted in the manifest.

## Repair

Publishing replaces each asset with `gh release upload --clobber`, which deletes the old asset first. If an upload fails, `current` can be left without its database or manifest, and every later run then stops because it cannot read the previous release, so a plain re-run does not repair it. Upload the four files again, from the run's `osv-advisories-out` artifact or from the newest `backup-YYYY-MM` release, then re-run:

```sh
gh release upload current osv-advisories.db manifest.json osv-CRAN-all.zip ADVISORY-DATA-LICENSE.txt --repo r-observatory/osv-advisories --clobber
```

## License

This repository is proprietary. Copyright (c) 2026 HJJB, LLC. All rights reserved; see [LICENSE](LICENSE). The advisory data comes from the R Consortium advisory database under the Apache License 2.0; see `ADVISORY-DATA-LICENSE.txt`.

## Feedback

Found a bug, a wrong number, or a missing package? Report it at [r-observatory/feedback](https://github.com/r-observatory/feedback/issues/new/choose). All feedback about R Observatory, the site, the data, and the pipelines, is tracked in one place.
