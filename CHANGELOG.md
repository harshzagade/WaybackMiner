# Changelog

All notable changes to WaybackMiner are documented here.

## [Unreleased]
### Added
- `--dump-stale-since FILE`: dump the stale-since records (url + last_seen) to a file, mirroring `--dump-stale`, for threshold-based abandoned-page triage; the bucket is empty unless `--stale-since` is also given, in which case an empty file is written.
- `--dump-largest FILE`: dump the largest-captures records (url + CDX response size in bytes) to a file, mirroring `--dump-longest`, for heavy-payload triage; the bucket holds at most 10 rows and is empty when no capture has a usable length, in which case an empty file is written.
- `--dump-digest FILE`: dump the digest-cluster records (digest + count + member URLs) to a file, mirroring `--dump-canonical`, for duplicate-content triage; the bucket holds at most 10 rows and is empty when no digest is shared by two or more URLs, in which case an empty file is written.
- Response-size percentiles: the `[=] Response sizes` section now shows
  the median and p90 CDX `length` in bytes (nearest-rank over the
  deduped URLs with a recorded length, so one huge dump does not hide
  the typical response size); the `--json` report carries them under the
  `size_percentiles` key as median/p90/count records, empty when no URL
  has a usable length.
- `--dump-status-changes FILE`: dump the status-changes records (url +
  comma-joined statuses) to a file, mirroring `--dump-shared`, for
  flip-flopped-page triage; the bucket holds at most 10 rows and is
  empty when no URL spans two or more status codes, in which case an
  empty file is written.
- `--stale-since DATE`: list every URL whose last capture is before the
  given date (oldest first, no top-10 cap) as a threshold-based
  abandoned-pages view, mirroring the top-10 stale-captures section; the
  `--json` report carries the same records under the `stale_since` key.
- `--dump-most-captured FILE`: dump the most-captured records (url +
  captures) to a file, mirroring `--dump-gaps`, for most-frequently
  re-captured-page triage.
- `--min-length N` filter: keep only archived URLs at least N
  characters long, measured on the whole URL string (scheme + host +
  path + query), for focusing on the long parameterized URLs the
  longest-URL view surfaces. It is applied before bucketing so every
  mode, rollup, and `--json`/`--csv` stays consistent, and a
  threshold below 1 fails fast with exit 2. The check lives in the
  shared `_passes_prefilters()` helper, so filtered-out rows never
  count toward a URL's `--min-captures` total either.
- `--only-host HOST` filter: keep only archived URLs under one host
  (exact hostname match, case-insensitive, ports ignored) — the
  inverse of `--exclude-host`, for focusing on a single subdomain's
  archived surface. It is applied before bucketing so every mode,
  rollup, and `--json`/`--csv` stays consistent (the `subdomains`
  rollup of a filtered run has a single key); hostless URLs are
  dropped when a host is given, and a bad hostname fails fast with
  exit 2. The same normalization as `--exclude-host` is shared via
  `parse_only_host()`, and filtered-out rows never count toward a
  URL's `--min-captures` total.
- Param-name frequency rollup: counts deduped URLs per query-parameter
  name (a `[=] Parameter names` section in the text summary, top 20,
  count desc then name asc, with an "... and N more" line past 20) so
  the most-used parameters surface at a glance; the `--json` report
  carries the same counts under the `param_freq` key. A URL carrying
  the same parameter twice counts once for that name, and the counts
  are computed after the include/exclude/depth filters, like the other
  rollups.
- `--dump-gaps FILE` per-bucket dump flag: writes the capture-gaps
  bucket to FILE, one `url first_seen last_seen gap_days` row per line
  (the URL and the capture span in whole days, longest gap first),
  mirroring `--dump-stale` / `--dump-newest` / `--dump-drift` /
  `--dump-shared` / `--dump-longest` / `--dump-canonical` — independent
  of the printed output mode (so it works alongside `--json`), and an
  unwritable dump path fails fast with exit 2 like the other dump flags.
  The bucket holds at most 10 rows and is empty when no URL spans more
  than a day between captures, so such a run writes an empty file. Rows
  come from the new `render_gap_rows()` helper.
- `--dump-canonical FILE` per-bucket dump flag: writes the canonical-paths
  bucket to FILE, one `base variants url1,url2` row per line (the base
  path, how many query-string variants it has, and the variant URLs),
  mirroring `--dump-stale` / `--dump-newest` / `--dump-drift` /
  `--dump-shared` / `--dump-longest` — independent of the printed
  output mode (so it works alongside `--json`), and an unwritable dump
  path fails fast with exit 2 like the other dump flags. The bucket is
  empty when no base has two or more variants, so such a run writes an
  empty file. Rows come from the new `render_canonical_rows()` helper.
- `--dump-longest FILE` per-bucket dump flag: writes the longest-URLs
  bucket to FILE, one `url length` row per line (the URL and its
  character length, longest first), mirroring `--dump-stale` /
  `--dump-newest` / `--dump-drift` / `--dump-shared` — independent of
  the printed output mode (so it works alongside `--json`), and an
  unwritable dump path fails fast with exit 2 like the other dump
  flags. The bucket holds at most 10 rows, so a run with no archived
  URLs writes an empty file. Rows come from the new
  `render_longest_rows()` helper.
- `--dump-shared FILE` per-bucket dump flag: writes the shared-paths
  bucket to FILE, one `path host_count host1,host2` row per line (the
  path, how many hosts serve it, and which hosts), mirroring
  `--dump-stale` / `--dump-newest` / `--dump-drift` — independent of
  the printed output mode (so it works alongside `--json`), and an
  unwritable dump path fails fast with exit 2 like the other dump
  flags. The bucket is empty when no path is served under two or more
  hosts, so such a run writes an empty file. Rows come from the new
  `render_shared_rows()` helper.
- Longest-URL view: the text summary now shows a `Longest URLs`
  section (top 10 archived URLs by character length, as `url`/`length`
  records in the new `longest_urls` bucket, sorted by length desc then
  URL asc), carried in `--json` output. Deep parameterized URLs stand
  out — long search/filter URLs with many query parameters. The length
  is the full URL string's character count, computed on deduped URLs
  after the filters, so a filtered run's longest URLs describe the
  filtered set.
- `--only-scheme http|https` filter: keep only archived URLs with one
  scheme, for focusing on the legacy http-only surface or the current
  https surface. The scheme check is a new pre-bucketing filter in
  `_passes_prefilters()` (shared by the main loop and the
  `--min-captures` pre-pass, so filtered-out rows never count toward a
  URL's capture total), applied before bucketing so every mode, rollup,
  and `--json`/`--csv` stays consistent — the `schemes` rollup of a
  filtered run has a single key. Scheme-less URLs are dropped when a
  scheme is given, and anything but `http`/`https` fails fast with
  argparse exit 2 (case-insensitive).
- Status-change view: the text summary now shows a `Status changes`
  section (top 10 URLs whose captures span two or more HTTP status
  codes, as `url`/`statuses` records in the new `status_changes`
  bucket, sorted by status count desc then URL asc, statuses numeric
  asc with "?" last), carried in `--json` output. It flags pages that
  flip-flopped over time (200 then 404 = removed, 200 then 301 =
  moved). Only rows that pass the filters count, and like the
  most-captured view it only surfaces with `--collapse digest`, since
  the default `--collapse urlkey` yields one row per URL.
- Capture-gap view: the text summary now shows a `Capture gaps`
  section (top 10 URLs with the longest span between first and last
  capture, as `url`/`first_seen`/`last_seen`/`gap_days` records in
  the new `capture_gaps` bucket, sorted by gap desc then URL asc),
  carried in `--json` output. The gap is whole days between the two
  timestamps; same-day re-captures (0-day gap) are excluded and URLs
  with a missing or malformed timestamp are skipped, so the view
  surfaces dormant pages re-captured years later.
- `--cdx-filter REGEX` repeatable flag: pass a raw CDX `filter`
  expression through to the API (e.g. `--cdx-filter original:.*\.pdf`),
  sent verbatim as an extra `filter` param, for power-user queries the
  built-in flags cannot express. Multiple expressions are allowed and
  combine with (AND) the statuscode and mimetype filters. A value
  without a `field:` prefix fails fast with argparse exit 2.
- Canonical-path dedupe view: archived URLs that differ only by query
  string are grouped under their shared base (scheme + host + path,
  host lowercased, path case-sensitive) as `base`/`variants`/`urls`
  records in the new `canonical_paths` bucket (sorted by variant count
  desc, then base asc; a base with one URL is not a cluster), carried
  in `--json` output and shown as a `Canonical paths` section in the
  text summary (top 10 groups, first 3 variant URLs each). Grouping
  runs on deduped URLs after the filters, so a filtered run's clusters
  describe the filtered set.
- `--dump-drift FILE` per-bucket dump flag: writes the robots-drift
  bucket to FILE, one `url pattern` row per line (the archived URL and
  the Disallow pattern that now blocks it), mirroring `--dump-stale` /
  `--dump-newest` — independent of the printed output mode (so it works
  alongside `--json`), and an unwritable dump path fails fast with
  exit 2 like the other dump flags. The bucket is empty unless
  `--robots-drift` is also given, so a run without it writes an empty
  file. Rows come from the new `render_drift_rows()` helper.
- `--dump-stale FILE` per-bucket dump flag: writes the stale-captures
  bucket to FILE, one `url last_seen` row per line (oldest first, so a
  pipeline gets both the abandoned URL and the date of its last capture),
  mirroring `--dump-js` / `--dump-params` — independent of the printed
  output mode (so it works alongside `--json`), and an unwritable dump
  path fails fast with exit 2 like the other dump flags.
- `--dump-newest FILE` per-bucket dump flag: the mirror of `--dump-stale`
  for the newest-captures bucket — one `url last_seen` row per line,
  newest first, for the pages still being re-crawled most recently.
  Both dumps share the new `render_timestamped_rows()` helper.
- `--timeline-only` pipeable mode: prints one
  `url first_seen last_seen` row per archived URL (sorted by URL,
  from the `timeline` bucket; timestamps empty when unknown, so a
  dateless URL is just its URL) for timeline pipelines. Mutually
  exclusive with the other output modes; combined with `--output`,
  the rows are written to the file instead of stdout.
- `--min-captures N` filter: keep only archived URLs captured at least N
  times (e.g. `--min-captures 3` focuses on the long-lived pages the
  crawler kept re-visiting). The count is taken over CDX rows that pass
  the other pre-bucketing filters, like the most-captured view, and the
  threshold is applied before bucketing so every mode, rollup, and
  `--json`/`--csv` stays consistent. It only bites with
  `--collapse digest`, since the default `urlkey` collapse yields one
  row per URL; a threshold below 1 fails fast with argparse exit 2.
  The pre-bucketing host/path/depth/extension checks are now shared by
  the bucketing loop and the capture-count pre-pass through a
  `_passes_prefilters()` helper, so both agree on which rows count.
- Response-size rollup: the text summary now shows a `Response sizes`
  section (deduped-URL counts per CDX `length` band — <10KB, 10-100KB,
  100KB-1MB, >1MB, in ascending band order; URLs with no usable length
  under `?`); the same counts ship in the `--json` report as the
  `size_bands` key. Counts are computed after the include/exclude/depth
  filters, like the other rollups, and a duplicate capture keeps its
  URL's first length, matching the largest-captures handling.
- First-path-segment rollup: the text summary now shows a `First path
  segments` section (deduped-URL counts per top-level path segment,
  count desc then segment asc, top 20; bare-host and root URLs under
  `?`); the same counts ship in the `--json` report as the
  `first_segments` key. Counts are computed after the
  include/exclude/depth filters, like the other rollups.
- Newest-captures view: the text summary now shows a `[+] Newest
  captures` section (top 10 deduped URLs by newest `last_seen`, newest
  first) mirroring the stale-captures view — the pages still being
  re-crawled most recently; the same records ship in the `--json`
  report as `newest` (url/last_seen). URLs with no known capture
  timestamp are skipped, like the stale view.
- Most-captured URLs view: the text summary now shows a
  `[=] Most-captured URLs` section (top 10 deduped URLs by CDX row count,
  count desc then URL asc) surfacing the pages re-captured most often;
  the same records ship in the `--json` report as `most_captured`
  (url/captures). The section only prints when at least one URL has more
  than one row — with the default `--collapse urlkey` each URL yields
  one CDX row, so the view is most useful with `--collapse digest`,
  where a URL re-captured with changed content returns one row per
  distinct response body. Counts are computed after the
  include/exclude/depth filters, like the other rollups.
- Extension rollup: the text summary now shows an `Extensions`
  section (deduped-URL counts per file extension, count desc then
  extension asc, top 20; extensionless URLs under `?`); the same
  counts ship in the `--json` report as the `extensions` key. Counts
  are computed after the include/exclude/depth filters, like the other
  rollups, so a filtered run's rollup describes the filtered set.
- `--snapshot-links` mode: prints a Wayback snapshot URL per archived
  URL (newest capture, from the timeline's `last_seen`) instead of the
  original URL, for direct archive browsing — plain
  `https://web.archive.org/web/<timestamp>/<url>` form (no `id_`
  suffix), so the link opens the archived page with the Wayback
  toolbar. URLs with no known capture timestamp use the bare
  `https://web.archive.org/web/<url>` form, which redirects to the
  newest capture. Mutually exclusive with the other output modes;
  combined with `--output`, the snapshot URLs are written to the file.
- Largest-captures view: the CDX `length` field is now fetched and the
  text summary shows a `Largest captures` section (top 10 deduped URLs
  by archived response byte size, length desc then URL asc); the same
  records ship in the `--json` report as `largest_captures`
  (url/length). Captures with no usable length ("-", missing,
  non-numeric) are skipped, and a duplicate capture keeps its URL's
  first length.
- Scheme rollup: the text summary now shows a `Schemes` section
  (deduped-URL counts per URL scheme, count desc then scheme asc;
  schemes lowercased, scheme-less entries under `?`); the same counts
  ship in the `--json` report as the `schemes` key, so legacy http-only
  surface stands out against the https majority.
- Same-path-across-hosts report: the text summary now shows a
  `Shared paths` section (top 10, host count desc) listing URL paths
  served under two or more hosts — mirrors and staging copies — with
  their host lists; the same records ship in the `--json` report as
  `shared_paths` (path/host_count/hosts/urls). Query strings are
  ignored for grouping, hostnames are case-insensitive, and paths seen
  under only one host are not reported.
- `--min-depth` / `--max-depth` bounds: keep only archived URLs whose
  path depth (depth 0 = the bare host, trailing slashes ignored) falls
  within the range, applied before bucketing so all output modes,
  rollups, and `--json`/`--csv` stay consistent. A min greater than max,
  or a negative depth, fails fast with argparse exit 2.
- `--exclude-path` repeatable flag: drop archived URLs whose path starts
  with a given prefix (e.g. `--exclude-path /admin/`), client-side and
  before bucketing so all output modes, rollups, and `--json`/`--csv`
  stay consistent. The match is a literal, case-sensitive path prefix
  (so `/admin` also matches `/administrator`); query strings are
  ignored for matching. Malformed prefixes (empty, whitespace, or not
  starting with `/`) fail fast with argparse exit 2.
- `--csv` output mode: prints a CSV report to stdout with header
  `url,first_seen,last_seen,statuscode,depth` and one row per deduped
  archived URL (in sorted order); combined with `--output`, the CSV is
  written to the file instead of stdout. Python's `csv` module handles
  quoting, so URLs containing commas are correctly escaped. The per-URL
  status code is tracked in a new `url_status` bucket (url → statuscode
  string, `?` when missing), also included in the `--json` report.
- Mimetype rollup: the text summary now shows a `Mimetypes` section
  (deduped-URL counts per CDX mimetype, count desc then mimetype asc,
  top 20; mimetypes lowercased, missing ones under `?`); the same counts
  ship in the `--json` report as the `mimetypes` key.
- First-seen year rollup: the text summary now shows a `First-seen years`
  section (deduped-URL counts per year of first capture, derived from the
  timeline so re-captured URLs count under their earliest year); the same
  counts ship in the `--json` report as the `years` key. URLs with no known
  capture timestamp are skipped.
- `--robots-drift` flag: compare archived paths against the domain's live
  robots.txt and report archived URLs that are now Disallow-blocked (the
  `robots_drift` bucket: url/pattern records, also in `--json`; longest
  matching rule wins, Allow wins ties). This is the one request made to
  the target host itself (its public robots.txt); a fetch failure warns
  and continues without drift data. Everything else still goes only to
  web.archive.org.
- Digest dedupe cluster report: the CDX `digest` field is now fetched and
  URLs sharing one digest (the same response body served at many paths)
  are grouped in the `digest_clusters` bucket (digest/count/urls, largest
  groups first; singletons and digest-less entries are not clusters) and
  shown in a `Duplicate content` section of the text summary; the same
  clusters ship in the `--json` report under the `digest_clusters` key.
- `--exclude-host` repeatable flag: drop captures under specific subdomains
  client-side (exact hostname match, case-insensitive, ports ignored;
  sibling subdomains are kept), applied before bucketing so every output
  mode, the subdomain rollup, and `--json` stay consistent. Malformed
  host values fail fast with argparse exit 2.
- Per-bucket dump flags: `--dump-js FILE` writes the JavaScript-file URLs
  bucket and `--dump-params FILE` writes the URLs-with-parameters bucket,
  one URL per line, independent of the printed output mode (so dumps work
  alongside `--json` or the `--js-only`/`--params-only` modes; `--dump-params`
  dumps the URLs themselves, not the parameter names `--params-only` prints).
  An unwritable dump path fails fast with exit 2 instead of a traceback.
- Oldest-captures view: the text summary now shows a `Stale captures`
  section listing the URLs whose `last_seen` is the oldest (top 10) — the
  pages most likely abandoned; the same records ship in the `--json`
  report as the `stale` key (URLs without a known capture timestamp are
  skipped, since staleness is a date claim).
- Path-depth rollup: the text summary now shows a `Path depths` section
  (deduped-URL counts per path depth, depth 0 = the bare host) followed by
  the ten deepest URLs, so deep admin trees stand out; the same counts ship
  in the `--json` report as the `depths` key.
- Status-code breakdown: the text summary now shows a `Status codes` section
  (deduped-URL counts per code, missing codes under `?`) whenever the query
  spans more than one code — the same breakdown ships in the `--json` report
  as the `statuses` key (numeric codes ascending, `?` last).
- `--since` / `--until` capture-date bounds: `--since 2020 --until 2024`
  mines only that era (CDX `from`/`to` params; accepts `2020`, `202001`,
  `20200115`, … up to a full `YYYYMMDDHHMMSS` timestamp; malformed dates and
  `--since` after `--until` fail fast with argparse exit 2).
- `--collapse` option: expose the CDX collapse mode instead of the hard-coded
  `urlkey` — `urlkey` (default, one row per URL; the per-URL
  first_seen/last_seen timeline needs this) or `digest` (one row per unique
  response body, merging URLs that served identical content).
- `--mimetype` option: comma-separated mimetypes to include in the CDX query
  (`--mimetype text/html` exact, `--mimetype image/` or `--mimetype image`
  for any subtype); values are OR-ed with one CDX regex filter
  (`mimetype:(text/.*|image/png)`), so one request covers them all.
  Malformed values fail fast with argparse exit 2. Composes with
  `--include-status` (both filters are sent as separate CDX `filter` params).
- `--ext` / `--no-ext` extension filters: comma-separated extensions to keep
  (`--ext php,js` — bare or dotted, case-insensitive) or drop
  (`--no-ext bak,log`, applied after `--ext`); `--ext` also drops
  extensionless URLs, so the filter is exact. Composes with all output modes.
  Malformed tokens fail fast with argparse exit 2.
- `--interesting-exts` override: replace the built-in interesting-file
  extension set with a custom comma-separated list (same normalization as
  `--ext`), e.g. `--interesting-exts env,key,pem` for a secrets-focused run.
- Subdomain rollup: new `subdomains` bucket counting archived (deduped) URLs
  per host (sorted by count desc, then hostname; also in `--json` output);
  the text summary shows the subdomain count plus a top-20 section, and the
  new `--subdomains-only` mode prints `host: count` lines for piping.
- `--include-status` option: comma-separated HTTP status codes to include in
  the CDX query (default: 200) — e.g. `--include-status 301,403` also mines
  redirect and forbidden captures; codes are OR-ed with one CDX regex filter.
- `--json` output mode: prints the full bucketed report (all URLs, JS files,
  URLs with params, param names, interesting files) as machine-readable JSON;
  `--output` writes the JSON report when combined with `--json`. The four
  output-mode flags are mutually exclusive.
- First-seen / last-seen timestamps per URL (new `timeline` bucket from the
  CDX `timestamp` field; the text summary shows the overall capture window).
- "In simple words" plain-language intro line at the top of the README.
- Real terminal screenshot of a sample run against `example.com`
  (`assets/screenshots/sample-run.png`).
