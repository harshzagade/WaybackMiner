# WaybackMiner

Mine the [Wayback Machine](https://web.archive.org) for a domain's forgotten
attack surface. Passive recon — it only talks to `web.archive.org`, never
touches the target itself.

> **In simple words:** the internet keeps old copies of websites. WaybackMiner
> digs through those archived copies to find forgotten pages, links and clues —
> without ever visiting the site itself.

## What it finds

- **All archived URLs** for a domain (deduped, sorted)
- **Per-subdomain URL counts** — see where the archived surface actually lives
- **First-seen / last-seen timestamps** per URL, from the CDX capture history
- **Capture gaps** — URLs with the longest span between first and last capture (dormant pages re-captured years later); the `--dump-gaps FILE` flag writes the same records as `url first_seen last_seen gap_days` rows, one per line, longest gap first, for dormant-page triage
- **Status changes** — URLs whose captures span two or more HTTP status codes (pages that were removed, moved, or came back)
- **JavaScript files** — prime recon targets
- **URLs with query parameters** — injection surface
- **Interesting files** — `.php`, `.bak`, `.sql`, `.env`, `.json`, `.git`, …
- **Duplicate content clusters** — URLs that served the identical response body (same CDX digest), i.e. the same page at many paths; the `--dump-digest FILE` flag writes the same records as `digest count url1,url2` rows, one per line, largest cluster first, for duplicate-content triage
- **Canonical-path clusters** — archived URLs that differ only by query string, grouped under one base path + variant count, so a parameterized endpoint archived under many query strings surfaces as one row; the `--dump-canonical FILE` flag writes the same records as `base variants url1,url2` rows, one per line, for parameterized-URL cluster triage
- **Extension rollup** — archived-URL counts per file extension, so the makeup of the archived surface is visible at a glance
- **Response-size rollup** — archived-URL counts per CDX length band (<10KB, 10-100KB, 100KB-1MB, >1MB), so the payload-size makeup of the archived surface is visible at a glance; the same section also shows the median and p90 response size in bytes (nearest-rank over the deduped URLs with a recorded length), so one huge dump does not hide the typical size — the `--json` report carries them under the `size_percentiles` key
- **First-path-segment rollup** — archived-URL counts per top-level path segment, so the biggest site sections stand out at a glance
- **Parameter-name frequency rollup** — archived-URL counts per query-parameter name, so the most-used parameters surface at a glance
- **robots.txt drift** (opt-in `--robots-drift`) — archived URLs that the domain's current robots.txt now blocks

## Install

```bash
git clone https://github.com/harshzagade/WaybackMiner.git
cd WaybackMiner
```

Stdlib only. Python 3.8+.

## Usage

```bash
python3 waybackminer.py example.com
python3 waybackminer.py example.com --js-only
python3 waybackminer.py example.com --params-only
python3 waybackminer.py example.com --interesting-only
python3 waybackminer.py example.com --json
python3 waybackminer.py example.com --subdomains-only  # per-host URL counts
python3 waybackminer.py example.com --limit 5000 -o urls.txt
python3 waybackminer.py example.com --include-status 301,403  # also mine redirect/forbidden captures
python3 waybackminer.py example.com --ext php,js       # keep only .php/.js URLs
python3 waybackminer.py example.com --no-ext bak,log   # drop backup/log captures
python3 waybackminer.py example.com --interesting-exts env,key,pem  # custom interesting set
python3 waybackminer.py example.com --mimetype image/,application/javascript  # only image + JS captures
python3 waybackminer.py example.com --collapse digest    # one row per unique response body
python3 waybackminer.py example.com --cdx-filter original:.*\.pdf  # raw CDX filter, e.g. only PDF captures
python3 waybackminer.py example.com --since 2020 --until 2024  # mine the 2020-2024 era only
python3 waybackminer.py example.com --stale-since 2020  # every URL not re-captured since 2020 (abandoned pages)
python3 waybackminer.py example.com --dump-js js.txt --dump-params params.txt  # per-bucket files for pipelines
python3 waybackminer.py example.com --dump-stale stale.txt  # stale captures: 'url last_seen' rows, oldest first
python3 waybackminer.py example.com --dump-newest newest.txt  # newest captures: 'url last_seen' rows, newest first
python3 waybackminer.py example.com --robots-drift --dump-drift drift.txt  # robots drift: 'url pattern' rows
python3 waybackminer.py example.com --dump-shared shared.txt  # shared paths: 'path host_count host1,host2' rows
python3 waybackminer.py example.com --dump-longest longest.txt  # longest URLs: 'url length' rows, longest first
python3 waybackminer.py example.com --dump-canonical canonical.txt  # canonical paths: 'base variants url1,url2' rows
python3 waybackminer.py example.com --dump-gaps gaps.txt  # capture gaps: 'url first_seen last_seen gap_days' rows, longest first
python3 waybackminer.py example.com --dump-most-captured most.txt  # most-captured URLs: 'url captures' rows, most captures first
python3 waybackminer.py example.com --dump-status-changes sc.txt  # status changes: 'url status1,status2' rows
python3 waybackminer.py example.com --dump-digest digest.txt  # digest clusters: 'digest count url1,url2' rows, largest first
python3 waybackminer.py example.com --dump-largest largest.txt  # largest captures: 'url length' rows, largest first
python3 waybackminer.py example.com --stale-since 2020 --dump-stale-since stale-since.txt  # stale-since records: 'url last_seen' rows, oldest first
python3 waybackminer.py example.com --exclude-host blog.example.com  # drop one subdomain's captures
python3 waybackminer.py example.com --exclude-path /admin/  # drop captures under a path prefix
python3 waybackminer.py example.com --min-depth 2 --max-depth 3  # keep only depth 2-3 URLs
python3 waybackminer.py example.com --min-captures 3 --collapse digest  # keep only URLs captured 3+ times
python3 waybackminer.py example.com --min-length 100  # keep only URLs 100+ chars long
python3 waybackminer.py example.com --only-scheme http  # keep only http captures (the legacy surface)
python3 waybackminer.py example.com --robots-drift  # archived URLs now blocked by robots.txt
python3 waybackminer.py example.com --csv           # CSV: url,first_seen,last_seen,statuscode,depth
python3 waybackminer.py example.com --csv -o out.csv  # write CSV to file
python3 waybackminer.py example.com --snapshot-links  # Wayback snapshot URL per URL (newest capture)
python3 waybackminer.py example.com --timeline-only  # one 'url first_seen last_seen' row per URL
```

## Sample run

The sample below shows the exact output format (command and result), using
`target.example` as the placeholder domain. WaybackMiner is passive recon: it
only queries `web.archive.org` and never touches the target itself.

```console
$ python3 waybackminer.py target.example --limit 2000
Archived URLs : 137
JS files      : 6
With params   : 41
Interesting   : 3
Subdomains    : 4

[!] Interesting files:
  http://target.example/backup.sql
  http://target.example/config.json
  http://target.example/debug.log

[?] URLs with parameters (first 20):
  http://target.example/search?q=test
  http://target.example/product?id=128
  ...

[*] JS files (first 20):
  http://target.example/static/app.js
  http://target.example/static/vendor/analytics.js
  ...

[#] Subdomains (top 20):
      89  target.example
      24  blog.target.example
  ...
```

When `--include-status` spans several codes, the summary gains a
`[=] Status codes` section showing how many deduped URLs were captured with
each code (missing codes are grouped under `?`) — the same breakdown is in
the `--json` report under the `statuses` key.

The summary also rolls archived URLs up by path depth (a `[=] Path depths`
section, plus the ten deepest URLs — a fast way to spot deep admin trees),
and the `--json` report carries the same counts under the `depths` key.
`--min-depth N` / `--max-depth N` keep only URLs within a path-depth range
(depth 0 = the bare host, trailing slashes ignored), applied before
bucketing so every mode, rollup, and `--json`/`--csv` stays consistent —
use them to focus on the shallow surface or on deep admin trees. A
`--min-depth` greater than `--max-depth`, or a negative depth, fails fast
with exit 2.

`--min-captures N` keeps only URLs captured at least N times — the
long-lived pages the crawler kept re-visiting. It counts CDX rows that pass
the other filters, like the most-captured view, and is applied before
bucketing so every mode, rollup, and `--json`/`--csv` stays consistent. It
only bites with `--collapse digest`, since the default `urlkey` collapse
yields one row per URL; a threshold below 1 fails fast with exit 2.

`--only-scheme http|https` keeps only URLs with that scheme —
`--only-scheme http` focuses on the legacy http-only surface,
`--only-scheme https` on the current surface. It is applied before
bucketing so every mode, rollup, and `--json`/`--csv` stays consistent
(the `schemes` rollup of a filtered run has a single key); scheme-less
URLs are dropped when a scheme is given, and anything but `http` or
`https` fails fast with exit 2.

`--only-host HOST` keeps only URLs under one host — the inverse of
`--exclude-host`, for focusing on a single subdomain's archived
surface (e.g. `--only-host blog.example.com`). The match is an exact
hostname match, case-insensitive, with ports ignored; sibling
subdomains are dropped, hostless URLs are dropped, and a bad hostname
fails fast with exit 2. It is applied before bucketing so every mode,
rollup, and `--json`/`--csv` stays consistent (the `subdomains`
rollup of a filtered run has a single key).

`--min-length N` keeps only archived URLs at least N characters long,
measured on the whole URL string (scheme + host + path + query), so a
run focuses on the long parameterized URLs the longest-URL view
surfaces (e.g. `--min-length 100` keeps deep query-string URLs and
drops short bare paths). It is applied before bucketing so every mode,
rollup, and `--json`/`--csv` stays consistent, and a threshold below 1
fails fast with exit 2.

It also rolls them up by first-capture year (a `[=] First-seen years`
section counting deduped URLs per year of first capture, so you can see
when the archived surface grew); the `--json` report carries the same
counts under the `years` key. URLs with no known capture timestamp are
skipped from this rollup.

It also rolls them up by CDX mimetype (a `[=] Mimetypes` section with the
top 20 types, count desc); the `--json` report carries the same counts
under the `mimetypes` key. Mimetypes are lowercased, and entries with no
mimetype land under `?`.

It also lists the largest archived responses (a `[=] Largest captures`
section, top 10 by CDX `length` in bytes, length desc) so heavy payloads
such as large dumps stand out; the `--json` report carries the same
records under the `largest_captures` key. Captures with no usable length
are skipped. The `--dump-largest FILE` flag writes the same records as
`url length` rows, one per line, largest first, for heavy-payload triage.

It also lists the longest archived URLs (a `[=] Longest URLs` section,
top 10 by character length, length desc) so deep parameterized URLs
stand out; the `--json` report carries the same records under the
`longest_urls` key. The `--dump-longest FILE` flag writes the same
records as `url length` rows, one per line, longest first, for
long-parameterized-URL triage.

It also rolls them up by URL scheme (a `[=] Schemes` section, count desc)
so a legacy http-only slice of the archived surface stands out against
the https majority; the `--json` report carries the same counts under
the `schemes` key. Schemes are lowercased, and scheme-less entries land
under `?`.

It also counts deduped URLs per query-parameter name (a `[=] Parameter
names` section, top 20, count desc) so the most-used parameters surface
at a glance — the parameter a tester should probe first; the `--json`
report carries the same counts under the `param_freq` key. A URL carrying
the same parameter twice counts once for that name, so the rollup is
about how widely a parameter is used across the archived surface, not
how often it repeats inside one URL.

It also flags paths served under two or more hosts (a `[=] Shared paths`
section, host count desc — mirrors and staging copies of the same path);
the `--json` report carries them under the `shared_paths` key as
path/host_count/hosts/urls records. Query strings are ignored for
grouping and hostnames are case-insensitive, so `/app/login` on
`example.com` and `staging.example.com` is one shared path. The
`--dump-shared FILE` flag writes the same records as
`path host_count host1,host2` rows, one per line, for mirror/staging
triage.

With `--js-only`, the tool prints just the JS URL list (one per line) so you
can pipe it straight into other tools. With `--params-only`, it prints the
unique query-parameter names across the domain (sorted, one per line) — a
ready seed list for wordlist builders like ParamMiner. With
`--interesting-only`, it prints just the interesting-file URLs (`.bak`,
`.sql`, `.env`, …), one per line, for piping into downloaders or scanners.
With `--subdomains-only`, it prints per-subdomain archived-URL counts
(`host: count`, sorted by count) — a quick read of where the archived
surface actually lives. With `--timeline-only`, it prints one
`url first_seen last_seen` row per archived URL (sorted by URL, timestamps
empty when unknown — a dateless URL is just its URL), for feeding capture
timelines into other pipelines; combined with `--output`, the rows are
written to the file instead of stdout.

With `--csv`, the tool prints a CSV report to stdout (header:
`url,first_seen,last_seen,statuscode,depth`, one row per deduped archived URL
in sorted order). Combined with `--output`, the CSV is written to the file
instead of stdout. The `csv` module handles quoting, so URLs containing commas
are correctly escaped.

```console
$ python3 waybackminer.py target.example --params-only
id
q
session
```

With `--json`, the tool prints the full bucketed report (all URLs, JS files,
param URLs, param names, interesting files) as machine-readable JSON — handy
for piping into `jq` or other recon tooling. Combined with `--output`, the
JSON report is written to the file instead of the plain URL list.

```console
$ python3 waybackminer.py target.example --json | head -8
{
  "all": [
    "http://target.example/about",
    "http://target.example/app.js",
    "http://target.example/backup.sql",
    ...
```

Every URL also carries a `timeline` entry — the first and last Wayback
capture timestamps seen for it (`YYYYMMDDHHMMSS`, from the CDX history),
so you can tell whether a forgotten file is still being re-crawled. The
text summary shows the overall capture window too, plus a `[~] Stale
captures` section listing the URLs whose last capture is the oldest (the
pages most likely abandoned); the same top-10 is in the `--json` report
under the `stale` key. With `--stale-since DATE` the summary instead lists
every URL whose last capture is before that date (a `[~] Stale since ...`
section, oldest first, no top-10 cap) for threshold-based abandoned-pages
triage; the same records are in the `--json` report under the
`stale_since` key. The `--dump-stale-since FILE` flag writes the same
records as `url last_seen` rows, one per line, oldest first, for
threshold-based abandoned-page triage. A `[+] Newest captures` section mirrors it with
the URLs whose last capture is the newest (the pages still being
re-crawled); the same top-10 is under the `newest` key.

It also counts CDX rows per URL (a `[=] Most-captured URLs` section, top
10 by row count, count desc) surfacing the pages the crawler re-captured
most often; the `--json` report carries the same records under the
`most_captured` key as url/captures records. The section only prints when
at least one URL has more than one row: with the default `--collapse
urlkey` each URL yields a single CDX row, so re-capture counts surface
when running `--collapse digest`, where a URL re-captured with changed
content returns one row per distinct response body. Counts are computed
after the include/exclude/depth filters, like the other rollups. The
`--dump-most-captured FILE` flag writes the same records as `url captures`
rows, one per line, most captures first, for most-frequently
re-captured-page triage.

A `[!] Status changes` section (top 10, status count desc) flags the URLs
whose captures span two or more status codes — pages that flip-flopped
over time, e.g. 200 then 404 (removed) or 200 then 301 (moved); the
`--json` report carries the same records under the `status_changes` key
as url/statuses records (statuses numeric asc, "?" last for a missing
statuscode). Like the most-captured view it only surfaces with
`--collapse digest`, since the default `--collapse urlkey` yields one
row per URL, and only rows that pass the filters count. The
`--dump-status-changes FILE` flag writes the same records as
`url status1,status2` rows, one per line, for flip-flopped-page triage.

## Screenshots

Real run against `example.com` (a documentation-reserved domain — WaybackMiner
only queries `web.archive.org`, never the target itself):

![WaybackMiner sample run on example.com](assets/screenshots/sample-run.png)

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT
