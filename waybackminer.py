#!/usr/bin/env python3
"""WaybackMiner - mine the Wayback Machine for a domain's forgotten attack surface.

Queries web.archive.org's CDX API and surfaces:
  - all archived URLs (deduped)
  - JavaScript files (prime recon targets)
  - URLs with query parameters (injection surface)
  - interesting files (.php, .bak, .sql, .env, .json, .xml, ...)

Stdlib only. Passive recon - makes requests only to web.archive.org,
never touches the target itself.
"""
import argparse
import csv
import datetime
import json
import re
import sys
import urllib.parse
import urllib.request

CDX_URL = "https://web.archive.org/cdx/search/cdx"

INTERESTING_EXTS = {
    ".php", ".asp", ".aspx", ".jsp", ".do", ".action",
    ".bak", ".old", ".backup", ".sql", ".db", ".env",
    ".json", ".xml", ".yml", ".yaml", ".txt", ".log",
    ".git", ".svn", ".zip", ".tar", ".gz",
}


def parse_statuses(value):
    """Parse '--include-status 301,403' into a sorted list of unique ints.

    Raises argparse.ArgumentTypeError on bad input so argparse exits 2
    with a usage error (fail fast, like the other CLI validations).
    """
    codes = []
    for token in value.split(","):
        token = token.strip()
        if not token.isdigit():
            raise argparse.ArgumentTypeError(
                f"invalid status code {token!r}: expected a number 100-599")
        code = int(token)
        if not 100 <= code <= 599:
            raise argparse.ArgumentTypeError(
                f"invalid status code {code}: expected 100-599")
        codes.append(code)
    if not codes:
        raise argparse.ArgumentTypeError("expected at least one status code")
    return sorted(set(codes))


_DATE_BOUND_LENGTHS = (4, 6, 8, 10, 12, 14)


def parse_date_bound(value):
    """Parse '--since/--until 2020' into a CDX from/to date bound.

    Accepts zero-padded digits in year, year+month, year+month+day, ...
    up to a full YYYYMMDDHHMMSS timestamp (CDX from/to params accept all
    these lengths). Ranges (month 01-12, day 01-31, hour 00-23,
    minute/second 00-59) are sanity-checked; the string is returned as-is
    for the CDX query. Raises argparse.ArgumentTypeError on bad input so
    argparse exits 2 with a usage error (fail fast, like the others).
    """
    value = value.strip()
    if not value.isdigit() or len(value) not in _DATE_BOUND_LENGTHS:
        raise argparse.ArgumentTypeError(
            f"invalid date {value!r}: expected digits like '2020', "
            "'202001', '20200115', or '20200115000000'")
    parts = [(4, 6, 1, 12), (6, 8, 1, 31), (8, 10, 0, 23),
             (10, 12, 0, 59), (12, 14, 0, 59)]
    names = {4: "month", 6: "day", 8: "hour", 10: "minute", 12: "second"}
    for start, end, lo, hi in parts:
        if len(value) >= end:
            num = int(value[start:end])
            if not lo <= num <= hi:
                raise argparse.ArgumentTypeError(
                    f"invalid date {value!r}: {names[start]} out of range")
    return value


def _padded_bound(value, fill):
    """Pad a date bound to full-timestamp length so two bounds of different
    lengths (e.g. '2020' vs '20200115') compare chronologically."""
    return value.ljust(14, fill)


_MIMETYPE_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.\-+]*(/[a-z0-9!#$&^_.\-+]+)?/?$")


def parse_mimetypes(value):
    """Parse '--mimetype text/html,image/' into a sorted list of normalized
    mimetype prefixes/types.

    Each token may be a full 'type/subtype' (exact match), a 'type/' prefix,
    or a bare 'type' (equivalent to 'type/'). Normalized to lowercase.
    Raises argparse.ArgumentTypeError on bad input so argparse exits 2
    with a usage error (fail fast, like the other CLI validations).
    """
    mts = []
    for token in value.split(","):
        token = token.strip().lower()
        if not token or not _MIMETYPE_RE.match(token):
            raise argparse.ArgumentTypeError(
                f"invalid mimetype {token!r}: expected e.g. "
                "'text/html', 'image/', or 'image'")
        mts.append(token)
    if not mts:
        raise argparse.ArgumentTypeError("expected at least one mimetype")
    return sorted(set(mts))


def parse_extensions(value):
    """Parse '--ext php,js' into a sorted list of normalized '.ext' strings.

    Bare names gain a leading dot, everything is lowercased. Raises
    argparse.ArgumentTypeError on bad input so argparse exits 2 with a
    usage error (fail fast, like the other CLI validations).
    """
    exts = []
    for token in value.split(","):
        token = token.strip().lower()
        if not token:
            raise argparse.ArgumentTypeError(
                "empty extension in --ext: expected e.g. 'php,js'")
        if not token.startswith("."):
            token = "." + token
        body = token[1:]
        if not body or not all(c.isalnum() or c in "-_" for c in body):
            raise argparse.ArgumentTypeError(
                f"invalid extension {token!r}: expected e.g. 'php' or '.php'")
        exts.append(token)
    if not exts:
        raise argparse.ArgumentTypeError("expected at least one extension")
    return sorted(set(exts))


_HOST_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)*$")


def parse_exclude_host(value):
    """Parse '--exclude-host blog.example.com' into a normalized hostname.

    Case-insensitive, a trailing dot is stripped, and a port or scheme in
    the value is ignored (matching is by hostname only). Raises
    argparse.ArgumentTypeError on bad input so argparse exits 2 with a
    usage error (fail fast, like the other CLI validations).
    """
    raw = value.strip().lower()
    if not raw or any(c.isspace() for c in raw):
        raise argparse.ArgumentTypeError(
            f"invalid host {value!r}: expected e.g. 'blog.example.com'")
    if "://" in raw:
        host = urllib.parse.urlparse(raw).hostname
    elif "/" in raw:
        raise argparse.ArgumentTypeError(
            f"invalid host {value!r}: expected a bare hostname, not a path")
    else:
        host = urllib.parse.urlparse("//" + raw).hostname
    if not host:
        raise argparse.ArgumentTypeError(
            f"invalid host {value!r}: expected e.g. 'blog.example.com'")
    host = host.rstrip(".")
    if not _HOST_RE.match(host):
        raise argparse.ArgumentTypeError(
            f"invalid host {value!r}: expected e.g. 'blog.example.com'")
    return host


def parse_only_host(value):
    """Parse '--only-host blog.example.com' into a normalized hostname.

    The inverse of --exclude-host: keep only captures under this host.
    Same normalization and fail-fast validation as parse_exclude_host
    (case-insensitive, trailing dot stripped, scheme/port ignored),
    so the two flags agree on what a hostname is.
    """
    return parse_exclude_host(value)


def parse_exclude_path(value):
    """Parse '--exclude-path /admin/' into a path prefix to drop.

    Paths are case-sensitive, so the value is returned exactly as given
    (no lowercasing, no trailing-slash stripping). Raises
    argparse.ArgumentTypeError on bad input so argparse exits 2 with a
    usage error (fail fast, like the other CLI validations).
    """
    prefix = value.strip()
    if not prefix:
        raise argparse.ArgumentTypeError(
            "invalid path prefix: expected e.g. '/admin/'")
    if any(c.isspace() for c in prefix):
        raise argparse.ArgumentTypeError(
            f"invalid path prefix {value!r}: must not contain whitespace")
    if not prefix.startswith("/"):
        raise argparse.ArgumentTypeError(
            f"invalid path prefix {value!r}: expected a path starting "
            "with '/', e.g. '/admin/'")
    return prefix


def parse_depth_bound(value):
    """Parse '--min-depth/--max-depth 2' into a non-negative int depth.

    Raises argparse.ArgumentTypeError on bad input so argparse exits 2
    with a usage error (fail fast, like the other CLI validations).
    """
    value = value.strip()
    if not value.isdigit():
        raise argparse.ArgumentTypeError(
            f"invalid depth {value!r}: expected a non-negative integer")
    return int(value)


def parse_min_captures(value):
    """Parse '--min-captures 3' into a positive int capture count.

    A threshold below 1 would keep every URL (0) or nothing sensible,
    so it fails fast like the other CLI validations.
    Raises argparse.ArgumentTypeError on bad input so argparse exits 2
    with a usage error.
    """
    value = value.strip()
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError(
            f"invalid capture count {value!r}: expected a positive "
            "integer, e.g. '3'")
    return int(value)


def parse_min_length(value):
    """Parse '--min-length 100' into a positive int URL length.

    A threshold below 1 would keep every URL (0) or nothing sensible,
    so it fails fast like the other CLI validations.
    Raises argparse.ArgumentTypeError on bad input so argparse exits 2
    with a usage error.
    """
    value = value.strip()
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError(
            f"invalid URL length {value!r}: expected a positive "
            "integer, e.g. '100'")
    return int(value)


def parse_only_scheme(value):
    """Parse '--only-scheme https' into a normalized scheme string.

    Only 'http' and 'https' make sense for archived URLs; anything else
    is a typo that would silently return nothing, so it fails fast like
    the other CLI validations. Case-insensitive.
    Raises argparse.ArgumentTypeError on bad input so argparse exits 2
    with a usage error.
    """
    scheme = value.strip().lower()
    if scheme not in ("http", "https"):
        raise argparse.ArgumentTypeError(
            f"invalid scheme {value!r}: expected 'http' or 'https'")
    return scheme


def parse_cdx_filter(value):
    """Parse '--cdx-filter original:.*\\.pdf' into a raw CDX filter
    expression, passed through verbatim to the CDX API.

    A CDX filter is '<field>:<expression>' (e.g. 'original:.*\\.pdf',
    'urlkey:.*login.*'), so the value must be non-empty and contain a
    colon; anything else is a typo that would silently return nothing,
    so it fails fast like the other CLI validations. Raises
    argparse.ArgumentTypeError on bad input so argparse exits 2 with a
    usage error.
    """
    value = value.strip()
    if not value:
        raise argparse.ArgumentTypeError(
            "invalid CDX filter: expected e.g. 'original:.*\\.pdf'")
    if ":" not in value:
        raise argparse.ArgumentTypeError(
            f"invalid CDX filter {value!r}: expected '<field>:<expression>', "
            "e.g. 'original:.*\\.pdf'")
    return value


def _passes_prefilters(url, ext, depth, inc, exc, exc_hosts, exc_paths,
                       min_depth, max_depth, only_scheme=None,
                       only_host=None, min_length=None):
    """True if a CDX row passes the pre-bucketing filters.

    Host, path-prefix, depth-range, scheme, extension and URL-length
    filters, shared by the main bucketing loop and the --min-captures
    pre-pass so both agree on which rows count (a row that would be
    filtered out of the buckets must not count toward its URL's capture
    total either).
    """
    if min_length is not None and len(url) < min_length:
        return False
    if only_scheme is not None:
        if urllib.parse.urlparse(url).scheme.lower() != only_scheme:
            return False
    if only_host is not None:
        entry_host = urllib.parse.urlparse(url).hostname
        if (not entry_host
                or entry_host.lower().rstrip(".") != only_host):
            return False
    entry_host = urllib.parse.urlparse(url).hostname
    if entry_host and entry_host.lower().rstrip(".") in exc_hosts:
        return False
    entry_path = urllib.parse.urlparse(url).path
    if any(entry_path.startswith(p) for p in exc_paths):
        return False
    if min_depth is not None and depth < min_depth:
        return False
    if max_depth is not None and depth > max_depth:
        return False
    if inc and ext not in inc:
        return False
    if ext and ext in exc:
        return False
    return True


def fetch_cdx(domain, limit=20000, timeout=120, statuses=(200,),
               mimetypes=None, collapse="urlkey", since=None, until=None,
               cdx_filters=None):
    """Fetch archived URLs for domain/* from the CDX API. Returns list of dicts.

    statuses: HTTP status codes to include in the CDX filter (default: only
    200). Multiple codes are OR-ed with a single regex-alternation filter
    (e.g. statuscode:(301|403)), so one CDX request covers them all.
    mimetypes: optional list of mimetype prefixes or full types to include
    (e.g. ['text/', 'image/png']) — OR-ed with one regex-alternation filter
    (e.g. mimetype:(text/.*|image/png)). A value without a '/' matches any
    subtype ('image' == 'image/'); a full 'type/subtype' matches exactly.
    collapse: CDX collapse mode — 'urlkey' (default, one row per URL; the
    per-URL first_seen/last_seen timeline needs this) or 'digest' (one row
    per unique response body — merges URLs that served identical content,
    useful for finding how many distinct page variants were served).
    since/until: optional capture-date bounds ('2020', '202001', '20200115',
    ... up to 'YYYYMMDDHHMMSS') sent as the CDX 'from'/'to' params.
    cdx_filters: optional list of raw CDX `filter` expressions (e.g.
    ['original:.*\\.pdf']) sent verbatim as extra `filter` params, for
    power-user queries the built-in flags cannot express — they combine
    with (AND) the statuscode/mimetype filters above.
    The CDX `digest` field is also fetched: identical digests across
    different URLs mean the same response body was served at many paths
    (see the `digest_clusters` bucket in analyze()). The CDX `length`
    field is fetched too: it is the archived response's byte size, used
    for the `largest_captures` view in analyze().
    """
    expr = "|".join(str(s) for s in statuses)
    if len(statuses) > 1:
        expr = f"({expr})"
    params = [
        ("url", f"{domain}/*"),
        ("output", "json"),
        ("fl", "timestamp,original,statuscode,mimetype,digest,length"),
        ("filter", f"statuscode:{expr}"),
        ("collapse", collapse),
        ("limit", str(limit)),
    ]
    if since is not None:
        params.append(("from", since))
    if until is not None:
        params.append(("to", until))
    if mimetypes:
        alts = []
        for mt in mimetypes:
            mt = mt.strip().lower()
            if mt.endswith("/") or "/" not in mt:
                alts.append(re.escape(mt.rstrip("/") + "/") + ".*")
            else:
                alts.append(re.escape(mt))
        expr = "|".join(alts)
        if len(alts) > 1:
            expr = f"({expr})"
        params.insert(-1, ("filter", f"mimetype:{expr}"))
    for raw_filter in (cdx_filters or ()):
        params.append(("filter", raw_filter))
    url = CDX_URL + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "WaybackMiner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if not data:
        return []
    header, rows = data[0], data[1:]
    return [dict(zip(header, row)) for row in rows]


def _ext(url):
    path = urllib.parse.urlparse(url).path
    dot = path.rfind(".")
    slash = path.rfind("/")
    return path[dot:].lower() if dot > slash else ""


def _parse_length(value):
    """CDX `length` (archived response byte size) as an int, or None.

    The CDX API returns the size as a digit string; "-" (unknown) and
    missing/non-numeric values are not sizes, so they yield None rather
    than a made-up zero — a missing length must not outrank a real one
    or masquerade as an empty response.
    """
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        value = value.strip()
        if value.isdigit():
            return int(value)
    return None


# Response-size bands for the size_bands rollup, in ascending order:
# (upper bound in bytes, label). A length lands in the first band whose
# bound it is below; lengths at or above the last bound land in ">1MB".
SIZE_BANDS = [(10 * 1024, "<10KB"), (100 * 1024, "10-100KB"),
              (1024 * 1024, "100KB-1MB")]


def _size_band(length):
    """Length band for one archived response byte size, or "?".

    Bands are <10KB, 10-100KB, 100KB-1MB, and >1MB (bounds are binary
    KiB/MiB, lower bound inclusive). A missing/unusable length is not a
    size claim, so it lands under "?" like the other rollups.
    """
    if length is None:
        return "?"
    for bound, label in SIZE_BANDS:
        if length < bound:
            return label
    return ">1MB"


def _percentile(sorted_values, pct):
    """P-th percentile of an ascending list, nearest-rank method.

    rank = ceil(pct / 100 * n), clamped to [1, n], so the result is
    always an actual observation from the data — the median of an
    even-sized set is the lower middle value, not an interpolated
    average. Returns None for an empty input.
    """
    if not sorted_values:
        return None
    n = len(sorted_values)
    rank = (pct * n + 99) // 100  # ceil(pct / 100 * n) in integer math
    index = max(1, min(rank, n)) - 1
    return sorted_values[index]


def _url_depth(url):
    """Number of path segments in a URL (depth 0 = the bare host).

    Trailing slashes are normalized away and the query string/fragment are
    ignored, so '/a/b/' and '/a/b?x=1' both have depth 2.
    """
    path = urllib.parse.urlparse(url).path.rstrip("/")
    return len([seg for seg in path.split("/") if seg])


def _first_segment(url):
    """First path segment of a URL ("" when there is none).

    The query string/fragment are ignored and empty segments are
    skipped, so '/blog/post?x=1' and '/blog/' both yield 'blog', while
    the bare host and '/' yield "". Case is preserved: URL paths are
    case-sensitive, so '/Blog' and '/blog' are different sections.
    """
    path = urllib.parse.urlparse(url).path
    segments = [seg for seg in path.split("/") if seg]
    return segments[0] if segments else ""


def _canonical_base(url):
    """Base of an archived URL with the query string and fragment
    stripped: scheme and host lowercased, path kept as-is (paths are
    case-sensitive, so '/Search' and '/search' are different bases).
    Two archived URLs sharing a base differ only by query string.
    """
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))


def analyze(entries, include_exts=None, exclude_exts=None,
            interesting_exts=None, exclude_hosts=None,
            exclude_paths=None, min_depth=None, max_depth=None,
            min_captures=None, robots_disallow=None, robots_allow=None,
            only_scheme=None, only_host=None, min_length=None,
            stale_since=None):
    """Split entries into js / params / param_names / interesting / all buckets
    (deduped, sorted), plus a first_seen/last_seen timeline per URL from the
    CDX `timestamp` field (timestamps are zero-padded YYYYMMDDHHMMSS, so
    lexicographic min/max is chronological).

    include_exts: keep only entries whose path extension is in this set
    (extensionless URLs are dropped). exclude_exts: drop entries whose
    extension is in this set, applied after include_exts. interesting_exts:
    override the hard-coded INTERESTING_EXTS set used for the
    interesting-files bucket. exclude_hosts: drop entries whose hostname
    (exact match, case-insensitive, ports ignored) is in this set, before
    bucketing, so every mode, the subdomain rollup, and --json stay
    consistent. exclude_paths: drop entries whose URL path starts with
    any of these prefixes (literal prefix match, case-sensitive, query
    strings ignored), also before bucketing. min_depth/max_depth: keep
    only entries whose path depth (see _url_depth) is within the range,
    also before bucketing, so every mode, rollup, and --json/--csv stays
    consistent. min_captures: keep only URLs with at least that many CDX
    rows (captures), so a run focuses on long-lived pages the crawler
    kept re-visiting. The count is taken over the rows that pass the
    other pre-bucketing filters above (a filtered-out row never counts
    toward its URL's total), and the threshold is applied before
    bucketing, so every mode, rollup, and --json/--csv stays consistent
    like the other filters. Note the default `--collapse urlkey` yields
    one row per URL, so the filter only bites with `--collapse digest`,
    where a re-captured URL returns one row per distinct response body
    — the same caveat as the `most_captured` view.
    only_scheme: keep only entries whose URL scheme is this value
    ('http' or 'https'), so a run focuses on the legacy http-only
    surface or the current https surface. Scheme-less entries have no
    scheme to match, so they are dropped when a scheme is given.
    Applied before bucketing, like the other filters, so every mode,
    rollup, and --json/--csv stays consistent; the `schemes` rollup of
    a filtered run has a single key.
    only_host: keep only entries whose hostname is this value (exact
    match, case-insensitive, ports ignored), the inverse of
    exclude_hosts, so a run focuses on one subdomain's archived
    surface. Hostless entries have no host to match, so they are
    dropped when a host is given. Applied before bucketing, like the
    other filters, so every mode, rollup, and --json/--csv stays
    consistent; the `subdomains` rollup of a filtered run has a single
    key.
    min_length: keep only entries whose full URL string is at least
    this many characters long, so a run focuses on the long
    parameterized URLs the `longest_urls` view surfaces. The length
    is measured on the whole URL (scheme + host + path + query), so a
    threshold of e.g. 100 keeps deep query-string URLs and drops
    short bare paths. Applied before bucketing, like the other
    filters, so every mode, rollup, and --json/--csv stays consistent.
    stale_since: a parse_date_bound value (e.g. '2020', '20200115');
    the `stale_since` bucket lists every URL whose last_seen is
    strictly before this date (oldest first, no top-10 cap) — a
    threshold-based abandoned-pages view, unlike the top-10 stale
    bucket. URLs with no known last capture are skipped. None (the
    default) leaves the bucket empty.
    All default to None, meaning
    no filtering and the built-in interesting set.

    The `statuses` bucket maps each HTTP status code to the count of deduped
    URLs captured with it (entries with no statuscode field land under "?"),
    so multi-code runs (--include-status 200,301,403) show where the
    archived surface actually lives.

    The `depths` bucket maps each URL path depth to the count of deduped
    URLs at that depth (depth 0 = the bare host), ascending, so deep
    directory trees stand out.

    The `years` bucket maps each first-capture year to the count of deduped
    URLs first seen in that year (from the timeline's `first_seen`, so a
    URL re-captured later still counts under its earliest year), ascending,
    so the years the archived surface grew stand out. URLs with no known
    capture timestamp are skipped — a year is a date claim, not a
    data-absence claim.

    The `mimetypes` bucket maps each CDX mimetype to the count of deduped
    URLs captured with it (normalized to lowercase, entries with no
    mimetype land under "?"), sorted by count desc then mimetype asc, so
    the makeup of the archived surface (how much is HTML vs JS vs images)
    is visible at a glance.

    The `extensions` bucket maps each file extension to the count of
    deduped URLs carrying it (from the URL path, lowercased; extensionless
    URLs land under "?"), sorted by count desc then extension asc, so the
    makeup of the archived surface — how much of it is .php vs .js vs
    extensionless routes — is visible at a glance. Extension counts are
    computed after the include/exclude/depth filters, like the other
    rollups, so a filtered run's rollup describes the filtered set.

    The `schemes` bucket maps each URL scheme to the count of deduped
    URLs captured with it (normalized to lowercase, scheme-less entries
    land under "?"), sorted by count desc then scheme asc, so legacy
    http-only surface stands out against the https majority.

    The `stale` bucket lists the URLs whose `last_seen` is the oldest (top
    10, as url/last_seen records) — the pages most likely abandoned.

    The `newest` bucket mirrors it: the URLs whose `last_seen` is the
    newest (top 10, as url/last_seen records) — the pages still being
    re-crawled most recently, i.e. the live end of the archived surface.

    The `capture_gaps` bucket lists the deduped URLs with the longest
    span between first and last capture (top 10, as
    url/first_seen/last_seen/gap_days records sorted by gap desc then
    URL asc) — dormant pages re-captured years later, i.e. pages that
    were forgotten and then came back. Same-day re-captures (a 0-day
    gap) are excluded, and URLs with a missing or malformed timestamp
    are skipped — a gap is a date claim, not a data-absence one.

    The `status_changes` bucket lists the deduped URLs whose captures
    span two or more HTTP status codes (top 10, as url/statuses
    records sorted by status count desc then URL asc) — pages that
    flip-flopped over time, e.g. 200 then 404 (removed) or 200 then
    301 (moved). Statuses are sorted numeric asc with "?" (missing
    statuscode) last. Only rows that pass the include/exclude/depth
    filters count, so a filtered run's changes describe the filtered
    set; like `most_captured`, it only bites with `--collapse digest`,
    since the default `--collapse urlkey` yields one row per URL.

    The `digest_clusters` bucket lists groups of two or more deduped URLs
    that share one CDX `digest` (the same response body served at many
    paths), as digest/count/urls records sorted by group size desc then
    digest asc. Entries with no digest (or a duplicate URL seen again)
    contribute nothing: a URL's digest is the one from its first entry,
    and a group of one is not a cluster.

    robots_disallow/robots_allow: the current robots.txt patterns (from
    parse_robots, only consulted when disallows are given). The
    `robots_drift` bucket lists deduped archived URLs whose path (plus
    query) is now disallowed — paths that were crawlable when archived
    but are blocked today — as url/pattern records sorted by URL.
    Without patterns the bucket is empty.

    The `shared_paths` bucket lists URL paths served under two or more
    hosts (mirrors, staging copies) as path/host_count/hosts/urls
    records, sorted by host count desc then path asc. Query strings are
    ignored for grouping and hostnames are case-insensitive; a path seen
    under only one host is not a shared path.

    The `canonical_paths` bucket lists archived URLs that differ only
    by query string, grouped under their shared base (scheme + host +
    path, host lowercased, path case-sensitive) as base/variants/urls
    records sorted by variant count desc then base asc — so a
    parameterized endpoint archived under many query strings surfaces
    as one row instead of many. Fragments are stripped with the query;
    a base seen with a single URL is not a cluster.

    The `largest_captures` bucket lists the deduped URLs with the
    biggest archived responses (top 10, as url/length records sorted by
    length desc then URL asc) from the CDX `length` field — the
    heaviest archived payloads, e.g. large dumps or media files.
    Entries with no usable length ("-", missing, non-numeric) are
    skipped, and a duplicate capture does not change its URL's length:
    the first entry's length wins, matching the digest handling.

    The `longest_urls` bucket lists the deduped URLs with the longest
    character length (top 10, as url/length records sorted by length
    desc then URL asc) — deep parameterized URLs stand out, e.g. long
    search/filter URLs with many query parameters. Length is the full
    URL string's character count, computed on deduped URLs after the
    filters, so a filtered run's longest URLs describe the filtered
    set.

    The `most_captured` bucket lists the deduped URLs with the most
    CDX rows (top 10, as url/captures records sorted by capture count
    desc then URL asc) — the pages the Wayback crawler re-captured
    most often, i.e. the pages that kept changing or stayed important.
    Only rows that pass the include/exclude/depth filters are counted,
    so a filtered run's counts describe the filtered set; a URL seen
    once has 1 capture.

    The `size_bands` bucket maps each CDX `length` band to the count of
    deduped URLs whose archived response falls in it (<10KB, 10-100KB,
    100KB-1MB, >1MB), in ascending band order, so the payload-size
    makeup of the archived surface is visible at a glance. URLs with
    no usable length land under "?" (last); a duplicate capture does
    not change its URL's length — the first entry's length wins,
    matching the largest_captures handling.

    The `first_segments` bucket maps each top-level path segment to the
    count of deduped URLs under it (from the URL path, query ignored;
    bare-host and root URLs land under "?"), sorted by count desc then
    segment asc, so the biggest site sections — /blog vs /admin vs
    /shop — stand out at a glance. Segment counts are computed after
    the include/exclude/depth filters, like the other rollups.

    The `param_freq` bucket maps each query-parameter name to the count
    of deduped URLs carrying it, sorted by count desc then name asc
    (same ordering as the extension rollup), so the most-used parameters
    surface at a glance — the parameter a tester should probe first.
    A URL carrying the same parameter twice still counts once for that
    name: the rollup is about how widely a parameter is used across
    the archived surface, not how often it repeats inside one URL.
    Param-name counts are computed after the include/exclude/depth
    filters, like the other rollups.
    """
    inc = set(include_exts or ())
    exc = set(exclude_exts or ())
    exc_hosts = {h.lower().rstrip(".") for h in (exclude_hosts or ())}
    only_host = only_host.lower().rstrip(".") if only_host else None
    exc_paths = list(exclude_paths or ())
    interesting = (set(interesting_exts) if interesting_exts is not None
                   else INTERESTING_EXTS)
    seen = set()
    param_names = set()
    first_seen, last_seen = {}, {}
    buckets = {"all": [], "js": [], "params": [], "param_names": [], "interesting": []}
    rollup = {}
    status_counts = {}
    url_status = {}
    url_statuses = {}
    depth_counts = {}
    ext_counts = {}
    segment_counts = {}
    param_freq_counts = {}
    mimetype_counts = {}
    scheme_counts = {}
    digest_groups = {}
    path_groups = {}
    canonical_groups = {}
    url_length = {}
    capture_counts = {}
    robots_drift = []
    disallow_patterns = list(robots_disallow or ())
    allow_patterns = list(robots_allow or ())
    # --min-captures pre-pass: count CDX rows per URL over the rows that
    # pass the pre-bucketing filters, so the threshold describes the
    # filtered set (a filtered-out row never counts toward its URL's
    # total). The main loop below recounts the same rows for kept URLs,
    # so the most_captured bucket stays identical with or without the
    # filter.
    prepass_counts = {}
    if min_captures is not None:
        for e in entries:
            pre_url = e.get("original", "")
            if not pre_url:
                continue
            if not _passes_prefilters(pre_url, _ext(pre_url),
                                      _url_depth(pre_url), inc, exc,
                                      exc_hosts, exc_paths,
                                      min_depth, max_depth,
                                      only_scheme=only_scheme,
                                      only_host=only_host,
                                      min_length=min_length):
                continue
            prepass_counts[pre_url] = prepass_counts.get(pre_url, 0) + 1
    for e in entries:
        url = e.get("original", "")
        if not url:
            continue
        depth = _url_depth(url)
        ext = _ext(url)
        if not _passes_prefilters(url, ext, depth, inc, exc, exc_hosts,
                                  exc_paths, min_depth, max_depth,
                                  only_scheme=only_scheme,
                                  only_host=only_host,
                                  min_length=min_length):
            continue
        if (min_captures is not None
                and prepass_counts.get(url, 0) < min_captures):
            continue
        ts = e.get("timestamp") or None
        if url in seen:
            # duplicate capture of a known URL: only the timeline advances
            # (and the per-URL capture count — a repeat CDX row is a
            # re-capture of the same page), plus the set of status codes
            # the URL was ever captured with (the status-change view)
            capture_counts[url] += 1
            url_statuses[url].add(str(e.get("statuscode") or "?"))
            if ts is not None:
                if first_seen[url] is None or ts < first_seen[url]:
                    first_seen[url] = ts
                if last_seen[url] is None or ts > last_seen[url]:
                    last_seen[url] = ts
            continue
        seen.add(url)
        capture_counts[url] = 1
        buckets["all"].append(url)
        first_seen[url] = last_seen[url] = ts
        code = str(e.get("statuscode") or "?")
        url_status[url] = code
        url_statuses[url] = {code}
        digest = e.get("digest") or None
        if digest:
            digest_groups.setdefault(digest, []).append(url)
        length = _parse_length(e.get("length"))
        if length is not None:
            url_length[url] = length
        if disallow_patterns:
            parsed = urllib.parse.urlparse(url)
            path_q = parsed.path + ("?" + parsed.query if parsed.query else "")
            blocked, pattern = robots_disallowed(path_q, disallow_patterns,
                                                 allow_patterns)
            if blocked:
                robots_drift.append({"url": url, "pattern": pattern})
        status_counts[code] = status_counts.get(code, 0) + 1
        mt = (e.get("mimetype") or "").strip().lower() or "?"
        mimetype_counts[mt] = mimetype_counts.get(mt, 0) + 1
        scheme = urllib.parse.urlparse(url).scheme.lower() or "?"
        scheme_counts[scheme] = scheme_counts.get(scheme, 0) + 1
        depth_counts[depth] = depth_counts.get(depth, 0) + 1
        ext_key = ext or "?"
        ext_counts[ext_key] = ext_counts.get(ext_key, 0) + 1
        seg_key = _first_segment(url) or "?"
        segment_counts[seg_key] = segment_counts.get(seg_key, 0) + 1
        host = urllib.parse.urlparse(url).hostname
        if host:
            rollup[host] = rollup.get(host, 0) + 1
            entry_path = urllib.parse.urlparse(url).path
            group = path_groups.setdefault(entry_path, {"hosts": set(),
                                                        "urls": []})
            group["hosts"].add(host.lower())
            group["urls"].append(url)
        # canonical grouping: same base (scheme + host + path) under
        # different query strings is one parameterized endpoint
        canonical_groups.setdefault(_canonical_base(url), []).append(url)
        if ext == ".js" or e.get("mimetype", "").find("javascript") != -1:
            buckets["js"].append(url)
        query = urllib.parse.urlparse(url).query
        if query:
            buckets["params"].append(url)
            # distinct names only: a URL with ?id=1&id=2 counts once
            # for "id" — the frequency rollup is about how widely a
            # parameter is used, not how often it repeats in one URL
            names = {name for name, _value in urllib.parse.parse_qsl(
                query, keep_blank_values=True)}
            param_names |= names
            for name in names:
                param_freq_counts[name] = param_freq_counts.get(name, 0) + 1
        if ext in interesting:
            buckets["interesting"].append(url)
    buckets["param_names"] = sorted(param_names)
    buckets["timeline"] = {u: {"first_seen": first_seen[u], "last_seen": last_seen[u]}
                           for u in sorted(first_seen)}
    # per-URL status code: url -> statuscode string ('?' when missing),
    # ordered by URL (same ordering as timeline) for deterministic JSON output
    buckets["url_status"] = {u: url_status[u] for u in sorted(url_status)}
    # subdomain rollup: host -> count of archived (deduped) URLs,
    # sorted by count desc then hostname asc
    buckets["subdomains"] = {h: rollup[h] for h in
                             sorted(rollup, key=lambda h: (-rollup[h], h))}
    # status breakdown: numeric codes ascending, non-numeric (e.g. "?") last
    buckets["statuses"] = {c: status_counts[c] for c in
                           sorted(status_counts,
                                  key=lambda c: (0, int(c)) if c.isdigit()
                                  else (1, c))}
    # path-depth rollup: depth -> count of archived (deduped) URLs,
    # sorted by depth ascending (depth 0 = the bare host)
    buckets["depths"] = {d: depth_counts[d] for d in sorted(depth_counts)}
    # first-seen year rollup: year -> count of deduped URLs first captured
    # in that year, sorted by year ascending; derived from the timeline so
    # a re-captured URL still counts under its earliest year, and URLs
    # with no known timestamp are skipped
    year_counts = {}
    for ts in first_seen.values():
        if ts and len(ts) >= 4 and ts[:4].isdigit():
            year = ts[:4]
            year_counts[year] = year_counts.get(year, 0) + 1
    buckets["years"] = {y: year_counts[y] for y in sorted(year_counts)}
    # extension rollup: extension -> count of deduped URLs, sorted by
    # count desc then extension asc (same ordering as the mimetype rollup)
    buckets["extensions"] = {e: ext_counts[e] for e in
                             sorted(ext_counts,
                                    key=lambda e: (-ext_counts[e], e))}
    # first-path-segment rollup: top-level segment -> count of deduped
    # URLs, sorted by count desc then segment asc (same ordering as the
    # extension rollup); bare-host/root URLs land under "?"
    buckets["first_segments"] = {s: segment_counts[s] for s in
                                 sorted(segment_counts,
                                        key=lambda s: (-segment_counts[s], s))}
    # param-name frequency: query-param name -> count of deduped URLs
    # carrying it, sorted by count desc then name asc (same ordering as
    # the extension rollup); a URL counts once per name even when the
    # name repeats in its query string
    buckets["param_freq"] = {n: param_freq_counts[n] for n in
                             sorted(param_freq_counts,
                                    key=lambda n: (-param_freq_counts[n], n))}
    # mimetype rollup: mimetype -> count of deduped URLs, sorted by count
    # desc then mimetype asc (same ordering as the subdomain rollup)
    buckets["mimetypes"] = {m: mimetype_counts[m] for m in
                            sorted(mimetype_counts,
                                   key=lambda m: (-mimetype_counts[m], m))}
    # scheme rollup: scheme -> count of deduped URLs, sorted by count
    # desc then scheme asc (same ordering as the mimetype rollup)
    buckets["schemes"] = {s: scheme_counts[s] for s in
                          sorted(scheme_counts,
                                 key=lambda s: (-scheme_counts[s], s))}
    # stale captures: the URLs whose last capture is the oldest (top 10),
    # i.e. the pages most likely abandoned — carried as url/last_seen records
    buckets["stale"] = [{"url": u, "last_seen": ts}
                        for u, ts in oldest_captures(buckets["timeline"])]
    # stale-since: every URL whose last capture is before the given date
    # (oldest first, no top-10 cap) — a threshold-based abandoned-pages
    # view, unlike the top-10 stale bucket; empty unless --stale-since
    # is given, and dateless URLs are skipped like in oldest_captures
    buckets["stale_since"] = (
        [{"url": u, "last_seen": ts}
         for u, ts in stale_before(buckets["timeline"], stale_since)]
        if stale_since is not None else [])
    # newest captures: the mirror of stale — the URLs whose last capture
    # is the newest (top 10), i.e. the pages still being re-crawled
    buckets["newest"] = [{"url": u, "last_seen": ts}
                         for u, ts in newest_captures(buckets["timeline"])]
    # capture gaps: the URLs with the longest span between first and
    # last capture (top 10, as url/first_seen/last_seen/gap_days
    # records) — dormant pages re-captured years later; same-day
    # re-captures (0-day gap) are excluded, dateless URLs skipped
    buckets["capture_gaps"] = [
        {"url": u, "first_seen": first, "last_seen": last, "gap_days": days}
        for u, first, last, days in capture_gaps(buckets["timeline"])]
    # status changes: URLs captured with two or more status codes
    # (top 10, status count desc then URL asc) — pages that were
    # removed, moved, or came back; statuses numeric asc, "?" last
    changed = [u for u in url_statuses if len(url_statuses[u]) >= 2]
    changed.sort(key=lambda u: (-len(url_statuses[u]), u))
    buckets["status_changes"] = [
        {"url": u,
         "statuses": sorted(url_statuses[u],
                            key=lambda c: (0, int(c)) if c.isdigit()
                            else (1, c))}
        for u in changed[:10]]
    # digest clusters: same response body at two or more deduped URLs,
    # largest groups first, digest asc as the tiebreak
    buckets["digest_clusters"] = [
        {"digest": d, "count": len(urls), "urls": sorted(urls)}
        for d, urls in sorted(digest_groups.items(),
                              key=lambda kv: (-len(kv[1]), kv[0]))
        if len(urls) >= 2]
    # shared paths: the same URL path served under two or more hosts
    # (mirrors, staging copies), as path/host_count/hosts/urls records
    # sorted by host count desc then path asc; query strings are ignored
    # for grouping, hostnames are case-insensitive, single-host paths
    # are not shared paths
    buckets["shared_paths"] = [
        {"path": p, "host_count": len(g["hosts"]),
         "hosts": sorted(g["hosts"]), "urls": sorted(g["urls"])}
        for p, g in sorted(path_groups.items(),
                           key=lambda kv: (-len(kv[1]["hosts"]), kv[0]))
        if len(g["hosts"]) >= 2]
    # canonical paths: archived URLs differing only by query string,
    # grouped under their shared base as base/variants/urls records,
    # variant count desc then base asc; a base with one URL is not a
    # cluster (grouping runs on deduped URLs after the filters, so a
    # filtered run's clusters describe the filtered set)
    buckets["canonical_paths"] = [
        {"base": b, "variants": len(urls), "urls": sorted(urls)}
        for b, urls in sorted(canonical_groups.items(),
                              key=lambda kv: (-len(kv[1]), kv[0]))
        if len(urls) >= 2]
    # robots drift: archived URLs now blocked by the live robots.txt,
    # sorted by URL (drift is computed per deduped URL, so already unique)
    buckets["robots_drift"] = sorted(robots_drift, key=lambda r: r["url"])
    # largest captures: biggest archived responses first (top 10),
    # length desc then URL asc as the tiebreak; length-less URLs skipped
    buckets["largest_captures"] = [
        {"url": u, "length": url_length[u]}
        for u in sorted(url_length, key=lambda u: (-url_length[u], u))[:10]]
    # longest URLs: longest archived URLs by character length (top 10),
    # length desc then URL asc as the tiebreak; computed on deduped URLs
    # after the filters, so a filtered run's longest URLs describe the
    # filtered set — deep parameterized URLs stand out
    buckets["longest_urls"] = [
        {"url": u, "length": len(u)}
        for u in sorted(buckets["all"], key=lambda u: (-len(u), u))[:10]]
    # most-captured URLs: most CDX rows first (top 10), capture count
    # desc then URL asc as the tiebreak — the pages re-captured most
    buckets["most_captured"] = [
        {"url": u, "captures": capture_counts[u]}
        for u in sorted(capture_counts,
                        key=lambda u: (-capture_counts[u], u))[:10]]
    # response-size bands: deduped-URL counts per CDX length band, in
    # ascending band order with "?" (no usable length) last; computed
    # from url_length so a duplicate capture keeps its first length
    band_counts = {}
    for length in url_length.values():
        band = _size_band(length)
        band_counts[band] = band_counts.get(band, 0) + 1
    unknown = len(seen) - len(url_length)
    if unknown:
        band_counts["?"] = unknown
    band_order = [label for _bound, label in SIZE_BANDS] + [">1MB", "?"]
    buckets["size_bands"] = {b: band_counts[b] for b in band_order
                             if b in band_counts}
    # response-size percentiles: median and p90 of the deduped per-URL
    # CDX lengths (first length wins, length-less URLs excluded), so one
    # huge dump does not hide the typical response size; empty when no
    # URL has a usable length, so the summary line hides like the other
    # empty buckets
    lengths = sorted(url_length.values())
    buckets["size_percentiles"] = (
        {"median": _percentile(lengths, 50),
         "p90": _percentile(lengths, 90),
         "count": len(lengths)} if lengths else {})
    for k in buckets:
        if k not in ("param_names", "timeline", "url_status", "subdomains",
                     "statuses", "depths", "years", "extensions",
                     "mimetypes", "schemes", "size_bands",
                     "size_percentiles",
                     "first_segments", "param_freq",
                     "largest_captures", "longest_urls", "most_captured", "stale",
                     "newest", "capture_gaps", "status_changes",
                     "digest_clusters", "robots_drift", "shared_paths",
                     "canonical_paths", "stale_since"):
            buckets[k].sort()
    return buckets


def capture_window(timeline):
    """Earliest first_seen and latest last_seen across the timeline, or None."""
    firsts = [v["first_seen"] for v in timeline.values() if v["first_seen"]]
    lasts = [v["last_seen"] for v in timeline.values() if v["last_seen"]]
    if not firsts or not lasts:
        return None
    return min(firsts), max(lasts)


def oldest_captures(timeline, n=10):
    """Return the (url, last_seen) pairs with the oldest last_seen, oldest
    first, capped at n. Timestamps are zero-padded YYYYMMDDHHMMSS, so
    lexicographic order is chronological. URLs whose last capture timestamp
    is unknown are skipped — staleness is a date claim, not a data-absence
    one. Abandoned pages (oldest last_seen) are the most likely forgotten.
    """
    dated = [(u, v["last_seen"]) for u, v in timeline.items()
             if v.get("last_seen")]
    dated.sort(key=lambda pair: pair[1])
    return dated[:n]


def newest_captures(timeline, n=10):
    """Return the (url, last_seen) pairs with the newest last_seen, newest
    first, capped at n. The mirror of oldest_captures: timestamps are
    zero-padded YYYYMMDDHHMMSS, so lexicographic order is chronological.
    URLs whose last capture timestamp is unknown are skipped. Recently
    re-captured pages are the live end of the archived surface.
    """
    dated = [(u, v["last_seen"]) for u, v in timeline.items()
             if v.get("last_seen")]
    dated.sort(key=lambda pair: pair[1], reverse=True)
    return dated[:n]


def stale_before(timeline, since):
    """Return the (url, last_seen) pairs whose last_seen is strictly before
    the given date, oldest first, with no cap. `since` is a parse_date_bound
    value (4-14 digits, e.g. '2020', '20200115'); it is compared against
    _padded_bound(since, "0") so '2020' means before 2020-01-01 00:00:00.
    URLs whose last capture timestamp is unknown are skipped — staleness is
    a date claim, not a data-absence one. Abandoned pages (last_seen before
    a threshold) are the most likely forgotten.
    """
    threshold = _padded_bound(since, "0")
    dated = [(u, v["last_seen"]) for u, v in timeline.items()
             if v.get("last_seen") and v["last_seen"] < threshold]
    dated.sort(key=lambda pair: pair[1])
    return dated


def _parse_cdx_timestamp(ts):
    """Parse a zero-padded YYYYMMDDHHMMSS CDX timestamp, or None.

    CDX timestamps are 14 zero-padded digits; anything else (short,
    non-numeric, out-of-range) is not a date claim, so it yields None
    instead of raising — a gap is a date claim, not a data-absence one.
    """
    if not isinstance(ts, str) or len(ts) != 14 or not ts.isdigit():
        return None
    try:
        return datetime.datetime.strptime(ts, "%Y%m%d%H%M%S")
    except ValueError:
        return None


def capture_gaps(timeline, n=10):
    """Return the (url, first_seen, last_seen, gap_days) records with the
    longest span between first and last capture, longest first, capped
    at n. The gap is whole days between the two timestamps (floor), so a
    URL re-captured on the same day has a 0-day gap and is excluded —
    the view is about dormant pages re-captured years later, not
    same-day noise. URLs missing either timestamp, or with a malformed
    one, are skipped. Ties break by URL asc for a deterministic order.
    """
    gaps = []
    for url, v in timeline.items():
        first = _parse_cdx_timestamp(v.get("first_seen"))
        last = _parse_cdx_timestamp(v.get("last_seen"))
        if first is None or last is None:
            continue
        days = (last - first).days
        if days <= 0:
            continue
        gaps.append((url, v["first_seen"], v["last_seen"], days))
    gaps.sort(key=lambda rec: (-rec[3], rec[0]))
    return gaps[:n]


def _robots_pattern_regex(pattern):
    """Compile one robots.txt Disallow/Allow pattern to a regex.

    `*` matches any sequence, a trailing `$` anchors the end of the path;
    otherwise the pattern is a prefix match (the robots.txt rule). The
    path tested includes the query string, per the robots spec.
    """
    anchored = pattern.endswith("$")
    body = pattern[:-1] if anchored else pattern
    out = []
    for ch in body:
        out.append(".*" if ch == "*" else re.escape(ch))
    suffix = r"\Z" if anchored else ""
    return re.compile("^" + "".join(out) + suffix)


def robots_path_match(path, pattern):
    """True if a robots.txt pattern matches this path (path + query)."""
    return _robots_pattern_regex(pattern).match(path) is not None


def parse_robots(text):
    """Parse robots.txt into (disallows, allows) from `User-agent: *` groups.

    Only wildcard groups apply to every crawler, so agent-specific groups
    are ignored. Comments are stripped, keys are case-insensitive, and an
    empty Disallow (allow-all) contributes nothing. Returns two lists of
    raw patterns, in file order.
    """
    disallows, allows = [], []
    agents, seen_rule = [], False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent":
            if seen_rule:
                agents, seen_rule = [], False
            agents.append(value.lower())
        elif key in ("disallow", "allow"):
            seen_rule = True
            if "*" in agents and value:
                (disallows if key == "disallow" else allows).append(value)
    return disallows, allows


def robots_disallowed(path, disallows, allows):
    """Longest-match robots decision for a path: (disallowed, pattern).

    The longest matching pattern wins; on a tie Allow wins (RFC 9309).
    Returns (False, None) when no Disallow pattern matches the path.
    """
    best_dis = max((len(p) for p in disallows
                    if robots_path_match(path, p)), default=None)
    if best_dis is None:
        return False, None
    best_allow = max((len(p) for p in allows
                      if robots_path_match(path, p)), default=-1)
    if best_allow >= best_dis:
        return False, None
    pattern = next(p for p in disallows
                   if len(p) == best_dis and robots_path_match(path, p))
    return True, pattern


def fetch_robots_disallow(domain, timeout=30):
    """Fetch a domain's public robots.txt and return (disallows, allows).

    This is the one request WaybackMiner makes to the target host itself
    (everything else goes to web.archive.org); callers treat it as
    opt-in. Raises on network/HTTP failure so the caller can warn and
    continue without drift data.
    """
    url = f"https://{domain}/robots.txt"
    req = urllib.request.Request(url, headers={"User-Agent": "WaybackMiner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", "replace")
    return parse_robots(text)


def snapshot_url(url, timestamp=None):
    """Wayback snapshot URL for an archived URL.

    With a timestamp (the URL's newest capture, its `last_seen`) the link
    opens that exact capture; without one it is the bare
    https://web.archive.org/web/<url> form, which redirects to the newest
    capture. Plain form (no `id_` suffix) so the link opens the archived
    page in the browser with the Wayback toolbar, for direct browsing.
    """
    if timestamp:
        return f"https://web.archive.org/web/{timestamp}/{url}"
    return f"https://web.archive.org/web/{url}"


def render_json(buckets):
    """Return the full bucketed report as machine-readable JSON."""
    return json.dumps(buckets, indent=2)


def render_csv(buckets, file=None):
    """Write a CSV report to *file* (default: sys.stdout).

    Header: url,first_seen,last_seen,statuscode,depth
    One row per deduped archived URL, in buckets['all'] order (sorted).
    first_seen/last_seen come from buckets['timeline'] (empty string when
    unknown). statuscode comes from buckets['url_status']. depth is
    computed via _url_depth(). Uses Python's csv module so commas/quotes
    in any field are handled correctly.
    """
    if file is None:
        file = sys.stdout
    writer = csv.writer(file, lineterminator="\n")
    writer.writerow(["url", "first_seen", "last_seen", "statuscode", "depth"])
    timeline = buckets.get("timeline", {})
    url_status = buckets.get("url_status", {})
    for url in buckets["all"]:
        tl = timeline.get(url, {})
        first = tl.get("first_seen") or ""
        last = tl.get("last_seen") or ""
        code = url_status.get(url, "?")
        depth = _url_depth(url)
        writer.writerow([url, first, last, code, depth])


def render_timeline_rows(buckets):
    """One 'url first_seen last_seen' row per deduped archived URL, in
    buckets['all'] (sorted) order, for timeline pipelines.

    Timestamps come from buckets['timeline'] and are empty when unknown;
    trailing empty fields are dropped, so a dateless URL is just its URL
    instead of a row of trailing spaces.
    """
    rows = []
    for url in buckets["all"]:
        tl = buckets.get("timeline", {}).get(url, {})
        first = tl.get("first_seen") or ""
        last = tl.get("last_seen") or ""
        rows.append(f"{url} {first} {last}".rstrip())
    return rows


def render_timestamped_rows(records):
    """Format url/last_seen records as 'url last_seen' rows, in the given
    order — the row shape the stale/newest per-bucket dumps write, so a
    pipeline gets both the URL and the capture date that makes the bucket
    meaningful (a bare URL list would lose the staleness date).
    """
    return [f"{r['url']} {r['last_seen']}" for r in records]


def render_drift_rows(records):
    """Format robots-drift records as 'url pattern' rows, in the given
    order — the row shape the --dump-drift file writes, so a pipeline
    gets both the archived URL and the Disallow pattern that now blocks
    it (a bare URL list would lose which robots rule applies).
    """
    return [f"{r['url']} {r['pattern']}" for r in records]


def render_shared_rows(records):
    """Format shared-paths records as 'path host_count host1,host2' rows,
    in the given order — the row shape the --dump-shared file writes, so
    a pipeline gets the path, how many hosts serve it, and which hosts
    (a bare path list would lose the mirror/staging detail).
    """
    return [f"{r['path']} {r['host_count']} {','.join(r['hosts'])}"
            for r in records]


def render_longest_rows(records):
    """Format longest-URL records as 'url length' rows, in the given
    order — the row shape the --dump-longest file writes, so a pipeline
    gets both the URL and its character length (a bare URL list would
    lose the ranking that makes the bucket useful for triage).
    """
    return [f"{r['url']} {r['length']}" for r in records]


def render_canonical_rows(records):
    """Format canonical-paths records as 'base variants url1,url2' rows,
    in the given order — the row shape the --dump-canonical file writes,
    so a pipeline gets the base path, how many query-string variants it
    has, and the variant URLs themselves (a bare base list would lose
    which parameterized URLs make up the cluster).
    """
    return [f"{r['base']} {r['variants']} {','.join(r['urls'])}"
            for r in records]


def render_gap_rows(records):
    """Format capture-gap records as 'url first_seen last_seen gap_days'
    rows, in the given order — the row shape the --dump-gaps file writes,
    so a pipeline gets the dormant URL plus the capture span that makes
    the gap meaningful (a bare URL list would lose how long the page sat
    untouched between captures).
    """
    return [f"{r['url']} {r['first_seen']} {r['last_seen']} "
            f"{r['gap_days']}" for r in records]


def render_most_captured_rows(records):
    """Format most-captured records as 'url captures' rows, in the given
    order — the row shape the --dump-most-captured file writes, so a
    pipeline gets the URL and its capture count (a bare URL list would
    lose the ranking that makes the bucket useful for triage).
    """
    return [f"{r['url']} {r['captures']}" for r in records]


def render_status_changes_rows(records):
    """Format status-changes records as 'url status1,status2' rows, in
    the given order — the row shape the --dump-status-changes file
    writes, so a pipeline gets the URL and the comma-joined set of HTTP
    status codes its captures spanned (a bare URL list would lose the
    status-change detail that makes the bucket useful for triage).
    Statuses are already in numeric-asc order with '?' last, matching
    the bucket's own ordering from analyze().
    """
    return [f"{r['url']} {','.join(r['statuses'])}" for r in records]


def render_digest_rows(records):
    """Format digest-clusters records as 'digest count url1,url2' rows, in
    the given order — the row shape the --dump-digest file writes, so a
    pipeline gets the digest, how many URLs share it, and which URLs (a
    bare digest list would lose the cluster detail that makes the bucket
    useful for triage). Count descending then digest ascending comes from
    analyze().
    """
    return [f"{r['digest']} {r['count']} {','.join(r['urls'])}"
            for r in records]


def render_largest_rows(records):
    """Format largest-captures records as 'url length' rows, in the given
    order — the row shape the --dump-largest file writes, so a pipeline
    gets both the URL and its CDX response size in bytes (a bare URL list
    would lose the ranking that makes the bucket useful for triage).
    """
    return [f"{r['url']} {r['length']}" for r in records]


def print_report(buckets, js_only=False, params_only=False, interesting_only=False,
               json_only=False, subdomains_only=False, csv_only=False,
               snapshot_links=False, timeline_only=False, stale_since=None):
    if json_only:
        print(render_json(buckets))
        return
    if csv_only:
        render_csv(buckets)
        return
    if snapshot_links:
        for u in buckets["all"]:
            last = buckets["timeline"][u]["last_seen"]
            print(snapshot_url(u, last))
        return
    if timeline_only:
        for row in render_timeline_rows(buckets):
            print(row)
        return
    if js_only:
        for u in buckets["js"]:
            print(u)
        return
    if params_only:
        for name in buckets["param_names"]:
            print(name)
        return
    if interesting_only:
        for u in buckets["interesting"]:
            print(u)
        return
    if subdomains_only:
        for host, count in buckets["subdomains"].items():
            print(f"{host}: {count}")
        return
    print(f"Archived URLs : {len(buckets['all'])}")
    print(f"JS files      : {len(buckets['js'])}")
    print(f"With params   : {len(buckets['params'])}")
    print(f"Interesting   : {len(buckets['interesting'])}")
    print(f"Subdomains    : {len(buckets['subdomains'])}")
    window = capture_window(buckets["timeline"])
    if window:
        print(f"Capture window: {window[0]} .. {window[1]}")
    if buckets["stale"]:
        print(f"\n[~] Stale captures (oldest last_seen, "
              f"first {len(buckets['stale'])}):")
        for row in buckets["stale"]:
            print(f"  {row['last_seen']}  {row['url']}")
    if buckets["stale_since"]:
        print(f"\n[~] Stale since {stale_since} (last_seen before "
              f"{stale_since}, {len(buckets['stale_since'])} URLs):")
        for row in buckets["stale_since"]:
            print(f"  {row['last_seen']}  {row['url']}")
    if buckets["newest"]:
        print(f"\n[+] Newest captures (newest last_seen, "
              f"first {len(buckets['newest'])}):")
        for row in buckets["newest"]:
            print(f"  {row['last_seen']}  {row['url']}")
    if buckets["capture_gaps"]:
        print(f"\n[~] Capture gaps (longest first_seen..last_seen span, "
              f"top {len(buckets['capture_gaps'])}):")
        for row in buckets["capture_gaps"]:
            print(f"  {row['gap_days']:>6}d  "
                  f"{row['first_seen']}..{row['last_seen']}  {row['url']}")
    if buckets["status_changes"]:
        print(f"\n[!] Status changes (captures span multiple status codes, "
              f"top {len(buckets['status_changes'])}):")
        for row in buckets["status_changes"]:
            print(f"  {','.join(row['statuses'])}  {row['url']}")
    if buckets["most_captured"] and buckets["most_captured"][0]["captures"] > 1:
        print(f"\n[=] Most-captured URLs (by CDX rows per URL, "
              f"top {len(buckets['most_captured'])}):")
        for row in buckets["most_captured"]:
            print(f"  {row['captures']:>6}  {row['url']}")
    if len(buckets["statuses"]) > 1:
        print("\n[=] Status codes (deduped URLs per code):")
        for code, count in buckets["statuses"].items():
            print(f"  {count:>6}  {code}")
    if buckets["interesting"]:
        print("\n[!] Interesting files:")
        for u in buckets["interesting"]:
            print(f"  {u}")
    if buckets["params"]:
        print("\n[?] URLs with parameters (first 20):")
        for u in buckets["params"][:20]:
            print(f"  {u}")
    if buckets["js"]:
        print("\n[*] JS files (first 20):")
        for u in buckets["js"][:20]:
            print(f"  {u}")
    if buckets["subdomains"]:
        print("\n[#] Subdomains (top 20):")
        for host, count in list(buckets["subdomains"].items())[:20]:
            print(f"  {count:>6}  {host}")
    if buckets["depths"]:
        print("\n[=] Path depths (deduped URLs per depth):")
        for depth, count in buckets["depths"].items():
            print(f"  {count:>6}  depth {depth}")
        per_url = {u: _url_depth(u) for u in buckets["all"]}
        deepest = max(per_url.values())
        if deepest:
            shown = [u for u in buckets["all"] if per_url[u] == deepest][:10]
            print(f"\n[#] Deepest URLs (depth {deepest}, first {len(shown)}):")
            for u in shown:
                print(f"  {u}")
    if buckets["years"]:
        print("\n[=] First-seen years (deduped URLs per first-capture year):")
        for year, count in buckets["years"].items():
            print(f"  {count:>6}  {year}")
    if buckets["mimetypes"]:
        print("\n[=] Mimetypes (deduped URLs per CDX mimetype, top 20):")
        for mt, count in list(buckets["mimetypes"].items())[:20]:
            print(f"  {count:>6}  {mt}")
        if len(buckets["mimetypes"]) > 20:
            print(f"  ... and {len(buckets['mimetypes']) - 20} more")
    if buckets["extensions"]:
        print("\n[=] Extensions (deduped URLs per file extension, top 20):")
        for ext, count in list(buckets["extensions"].items())[:20]:
            print(f"  {count:>6}  {ext}")
        if len(buckets["extensions"]) > 20:
            print(f"  ... and {len(buckets['extensions']) - 20} more")
    if buckets["first_segments"]:
        print("\n[=] First path segments (deduped URLs per top-level "
              "path segment, top 20):")
        for seg, count in list(buckets["first_segments"].items())[:20]:
            label = f"/{seg}" if seg != "?" else "?"
            print(f"  {count:>6}  {label}")
        if len(buckets["first_segments"]) > 20:
            print(f"  ... and {len(buckets['first_segments']) - 20} more")
    if buckets["param_freq"]:
        print("\n[=] Parameter names (deduped URLs per query-param name, "
              "top 20):")
        for name, count in list(buckets["param_freq"].items())[:20]:
            print(f"  {count:>6}  {name}")
        if len(buckets["param_freq"]) > 20:
            print(f"  ... and {len(buckets['param_freq']) - 20} more")
    if buckets["schemes"]:
        print("\n[=] Schemes (deduped URLs per scheme):")
        for scheme, count in buckets["schemes"].items():
            print(f"  {count:>6}  {scheme}")
    if buckets["largest_captures"]:
        print("\n[=] Largest captures (by CDX response length, "
              f"top {len(buckets['largest_captures'])}):")
        for row in buckets["largest_captures"]:
            print(f"  {row['length']:>10}  {row['url']}")
    if buckets["longest_urls"]:
        print("\n[=] Longest URLs (by character length, "
              f"top {len(buckets['longest_urls'])}):")
        for row in buckets["longest_urls"]:
            print(f"  {row['length']:>6}  {row['url']}")
    if buckets["size_bands"]:
        print("\n[=] Response sizes (deduped URLs per CDX length band):")
        for band, count in buckets["size_bands"].items():
            print(f"  {count:>6}  {band}")
        if buckets["size_percentiles"]:
            pct = buckets["size_percentiles"]
            print(f"  median {pct['median']} bytes, p90 {pct['p90']} bytes "
                  f"(n={pct['count']} with a recorded length)")
    if buckets["digest_clusters"]:
        print("\n[=] Duplicate content (same CDX digest, multiple URLs):")
        for cluster in buckets["digest_clusters"][:10]:
            print(f"  {cluster['count']:>6}  {cluster['digest']}")
            for u in cluster["urls"][:5]:
                print(f"           {u}")
            if len(cluster["urls"]) > 5:
                print(f"           ... and {len(cluster['urls']) - 5} more")
    if buckets["shared_paths"]:
        print("\n[=] Shared paths (same path under multiple hosts, "
              f"first {min(10, len(buckets['shared_paths']))}):")
        for row in buckets["shared_paths"][:10]:
            print(f"  {row['host_count']:>6} hosts  {row['path']}")
            print(f"           {', '.join(row['hosts'])}")
    if buckets["canonical_paths"]:
        print("\n[=] Canonical paths (same base, different query strings, "
              f"first {min(10, len(buckets['canonical_paths']))}):")
        for row in buckets["canonical_paths"][:10]:
            print(f"  {row['variants']:>6}  {row['base']}")
            for u in row["urls"][:3]:
                print(f"           {u}")
            if len(row["urls"]) > 3:
                print(f"           ... and {len(row['urls']) - 3} more")
    if buckets["robots_drift"]:
        print("\n[!] Now disallowed by robots.txt "
              f"(archived but blocked today, first 20):")
        for row in buckets["robots_drift"][:20]:
            print(f"  {row['pattern']}  {row['url']}")
        if len(buckets["robots_drift"]) > 20:
            print(f"  ... and {len(buckets['robots_drift']) - 20} more")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Mine the Wayback Machine for a domain's archived URLs.")
    ap.add_argument("domain", help="domain to mine, e.g. example.com")
    ap.add_argument("--limit", type=int, default=20000,
                    help="max CDX rows to fetch (default: 20000)")
    ap.add_argument("--include-status", type=parse_statuses, default=[200],
                    metavar="CODES",
                    help="comma-separated HTTP status codes to include in the "
                         "CDX query (default: 200, e.g. '301,403' to also mine "
                         "redirect and forbidden captures)")
    ap.add_argument("--mimetype", type=parse_mimetypes, default=None,
                    metavar="TYPES",
                    help="comma-separated mimetypes to include in the CDX "
                         "query, e.g. 'text/html' (exact), 'image/' (any "
                         "image), or 'image' (same as 'image/'); OR-ed with "
                         "one CDX regex filter")
    ap.add_argument("--collapse", choices=["urlkey", "digest"],
                    default="urlkey",
                    help="CDX collapse mode: 'urlkey' (default, one row per "
                         "URL — needed for the per-URL first_seen/last_seen "
                         "timeline) or 'digest' (one row per unique response "
                         "body; merges URLs that served identical content)")
    ap.add_argument("--since", type=parse_date_bound, default=None,
                    metavar="DATE",
                    help="only include captures from this date on (e.g. "
                         "'2020', '202001', '20200115', or a full "
                         "'YYYYMMDDHHMMSS' timestamp; CDX 'from' param)")
    ap.add_argument("--until", type=parse_date_bound, default=None,
                    metavar="DATE",
                    help="only include captures up to this date (same format "
                         "as --since; CDX 'to' param)")
    ap.add_argument("--stale-since", dest="stale_since",
                    type=parse_date_bound, default=None,
                    metavar="DATE",
                    help="list every URL whose last capture is before this "
                         "date (e.g. '2020', '202001', '20200115', or a full "
                         "'YYYYMMDDHHMMSS' timestamp) — a threshold-based "
                         "abandoned-pages view, unlike the top-10 "
                         "stale-captures section; URLs with no known last "
                         "capture are skipped")
    ap.add_argument("--cdx-filter", dest="cdx_filter",
                    action="append", type=parse_cdx_filter,
                    default=None, metavar="REGEX",
                    help="repeatable: pass a raw CDX 'filter' expression "
                         "through to the API, e.g. "
                         "'--cdx-filter original:.*\\.pdf' (field:regex, "
                         "sent verbatim as an extra 'filter' param); for "
                         "power-user queries the built-in flags cannot "
                         "express — it combines with the statuscode and "
                         "mimetype filters")
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--js-only", action="store_true",
                       help="print only JavaScript file URLs")
    modes.add_argument("--params-only", action="store_true",
                       help="print only unique query-parameter names (sorted)")
    modes.add_argument("--interesting-only", action="store_true",
                       help="print only interesting-file URLs (one per line)")
    modes.add_argument("--json", action="store_true",
                       help="print the full report as machine-readable JSON")
    modes.add_argument("--subdomains-only", action="store_true",
                       help="print per-subdomain archived-URL counts "
                            "(sorted by count, one per line)")
    modes.add_argument("--csv", action="store_true",
                       help="print a CSV report to stdout with header "
                            "'url,first_seen,last_seen,statuscode,depth' "
                            "and one row per deduped archived URL (sorted); "
                            "combined with --output the CSV is written to "
                            "the file instead")
    modes.add_argument("--snapshot-links", action="store_true",
                       help="print a Wayback snapshot URL per archived URL "
                            "(newest capture) instead of the original URL, "
                            "for direct archive browsing; combined with "
                            "--output the snapshot URLs are written to the "
                            "file instead")
    modes.add_argument("--timeline-only", action="store_true",
                       help="print one 'url first_seen last_seen' row per "
                            "archived URL (timestamps empty when unknown), "
                            "sorted by URL, for timeline pipelines; combined "
                            "with --output the rows are written to the file "
                            "instead")
    ap.add_argument("--output", "-o", help="write full URL list to file")
    ap.add_argument("--dump-js", dest="dump_js", metavar="FILE",
                    help="write the JavaScript-file URLs bucket to FILE, one "
                         "per line, for piping into other tools (independent "
                         "of the printed output mode)")
    ap.add_argument("--dump-params", dest="dump_params", metavar="FILE",
                    help="write the URLs-with-parameters bucket to FILE, one "
                         "per line (the URLs themselves, not the parameter "
                         "names that --params-only prints)")
    ap.add_argument("--dump-stale", dest="dump_stale", metavar="FILE",
                    help="write the stale-captures bucket to FILE, one "
                         "'url last_seen' row per line (oldest first, so a "
                         "pipeline gets both the abandoned URL and the date "
                         "of its last capture), independent of the printed "
                         "output mode")
    ap.add_argument("--dump-newest", dest="dump_newest", metavar="FILE",
                    help="write the newest-captures bucket to FILE, one "
                         "'url last_seen' row per line (newest first), "
                         "mirroring --dump-stale for the pages still being "
                         "re-crawled most recently")
    ap.add_argument("--dump-drift", dest="dump_drift", metavar="FILE",
                    help="write the robots-drift bucket to FILE, one "
                         "'url pattern' row per line (the archived URL and "
                         "the Disallow pattern that now blocks it), "
                         "mirroring --dump-stale / --dump-newest; the "
                         "bucket is empty unless --robots-drift is also "
                         "given, in which case an empty file is written")
    ap.add_argument("--dump-shared", dest="dump_shared", metavar="FILE",
                    help="write the shared-paths bucket to FILE, one "
                         "'path host_count host1,host2' row per line (the "
                         "path, how many hosts serve it, and which hosts), "
                         "mirroring --dump-stale / --dump-newest / "
                         "--dump-drift, for mirror/staging triage; the "
                         "bucket is empty when no path is served under two "
                         "or more hosts, in which case an empty file is "
                         "written")
    ap.add_argument("--dump-longest", dest="dump_longest", metavar="FILE",
                    help="write the longest-URLs bucket to FILE, one "
                         "'url length' row per line (the URL and its "
                         "character length, longest first), mirroring "
                         "--dump-stale / --dump-newest / --dump-drift / "
                         "--dump-shared, for long-parameterized-URL triage; "
                         "the bucket holds at most 10 rows, and an empty "
                         "archived set writes an empty file")
    ap.add_argument("--dump-canonical", dest="dump_canonical",
                    metavar="FILE",
                    help="write the canonical-paths bucket to FILE, one "
                         "'base variants url1,url2' row per line (the base "
                         "path, how many query-string variants it has, and "
                         "the variant URLs, variant-count desc), mirroring "
                         "--dump-stale / --dump-newest / --dump-drift / "
                         "--dump-shared / --dump-longest, for "
                         "parameterized-URL cluster triage; the bucket is "
                         "empty when no base has two or more variants, in "
                         "which case an empty file is written")
    ap.add_argument("--dump-gaps", dest="dump_gaps", metavar="FILE",
                    help="write the capture-gaps bucket to FILE, one "
                         "'url first_seen last_seen gap_days' row per line "
                         "(the URL and the capture span in whole days, "
                         "longest gap first), mirroring --dump-stale / "
                         "--dump-newest / --dump-drift / --dump-shared / "
                         "--dump-longest / --dump-canonical, for dormant-page "
                         "triage; the bucket holds at most 10 rows and is "
                         "empty when no URL spans more than a day between "
                         "captures, in which case an empty file is written")
    ap.add_argument("--dump-most-captured", dest="dump_most_captured",
                    metavar="FILE",
                    help="write the most-captured bucket to FILE, one "
                         "'url captures' row per line (the URL and its "
                         "capture count, most captures first), mirroring "
                         "--dump-stale / --dump-newest / --dump-drift / "
                         "--dump-shared / --dump-longest / --dump-canonical / "
                         "--dump-gaps, for most-frequently re-captured-page "
                         "triage; the bucket holds at most 10 rows")
    ap.add_argument("--dump-status-changes",
                    dest="dump_status_changes",
                    metavar="FILE",
                    help="write the status-changes bucket to FILE, one "
                         "'url status1,status2' row per line (the URL and "
                         "its comma-joined status codes, statuses numeric "
                         "asc with '?' last), mirroring --dump-stale / "
                         "--dump-newest / --dump-drift / --dump-shared / "
                         "--dump-longest / --dump-canonical / --dump-gaps / "
                         "--dump-most-captured, for flip-flopped-page "
                         "triage; the bucket holds at most 10 rows and is "
                         "empty when no URL spans two or more status codes "
                         "(the default --collapse urlkey yields one row per "
                         "URL, so it only bites with --collapse digest), "
                         "in which case an empty file is written")
    ap.add_argument("--dump-digest",
                    dest="dump_digest",
                    metavar="FILE",
                    help="write the digest-clusters bucket to FILE, one "
                         "'digest count url1,url2' row per line (digest, "
                         "count, comma-joined member URLs, largest cluster "
                         "first), mirroring --dump-stale / --dump-newest / "
                         "--dump-drift / --dump-shared / --dump-longest / "
                         "--dump-canonical / --dump-gaps / "
                         "--dump-most-captured / --dump-status-changes, for "
                         "duplicate-content triage; the bucket holds at most "
                         "10 rows and is empty when no digest is shared by "
                         "two or more URLs, in which case an empty file is "
                         "written")
    ap.add_argument("--dump-largest",
                    dest="dump_largest",
                    metavar="FILE",
                    help="write the largest-captures bucket to FILE, one "
                         "'url length' row per line (the URL and its CDX "
                         "response size in bytes, largest first), mirroring "
                         "--dump-stale / --dump-newest / --dump-drift / "
                         "--dump-shared / --dump-longest / --dump-canonical / "
                         "--dump-gaps / --dump-most-captured / "
                         "--dump-status-changes / --dump-digest, for "
                         "heavy-payload triage; the bucket holds at most "
                         "10 rows, and an empty archived set or no captures "
                         "with a usable length writes an empty file")
    ap.add_argument("--dump-stale-since",
                    dest="dump_stale_since",
                    metavar="FILE",
                    help="write the stale-since records to FILE, one "
                         "'url last_seen' row per line (oldest first), "
                         "mirroring --dump-stale / --dump-newest / "
                         "--dump-drift / --dump-shared / --dump-longest / "
                         "--dump-canonical / --dump-gaps / "
                         "--dump-most-captured / --dump-status-changes / "
                         "--dump-digest / --dump-largest, for "
                         "threshold-based abandoned-page triage; the bucket "
                         "is empty unless --stale-since is also given, in "
                         "which case an empty file is written")
    ap.add_argument("--ext", type=parse_extensions, default=None,
                    metavar="EXTS",
                    help="comma-separated file extensions to keep, e.g. "
                         "'php,js' (bare or dotted); URLs with other "
                         "extensions (and extensionless URLs) are dropped")
    ap.add_argument("--no-ext", dest="no_ext", type=parse_extensions,
                    default=None, metavar="EXTS",
                    help="comma-separated file extensions to drop, e.g. "
                         "'bak,log'; applied after --ext")
    ap.add_argument("--exclude-host", dest="exclude_host",
                    action="append", type=parse_exclude_host,
                    default=None, metavar="HOST",
                    help="repeatable: drop captures under this host, e.g. "
                         "'--exclude-host blog.example.com' (exact hostname "
                         "match, case-insensitive, ports ignored; sibling "
                         "subdomains are kept); applied before bucketing so "
                         "all modes and --json stay consistent")
    ap.add_argument("--exclude-path", dest="exclude_path",
                    action="append", type=parse_exclude_path,
                    default=None, metavar="PREFIX",
                    help="repeatable: drop archived URLs whose path starts "
                         "with this prefix, e.g. '--exclude-path /admin/' "
                         "(literal prefix match, case-sensitive, query "
                         "strings ignored); applied before bucketing so "
                         "all modes and --json/--csv stay consistent")
    ap.add_argument("--min-depth", dest="min_depth",
                    type=parse_depth_bound, default=None, metavar="N",
                    help="keep only archived URLs with path depth >= N "
                         "(depth 0 = the bare host, e.g. '--min-depth 2' "
                         "focuses on deeper trees); applied before "
                         "bucketing so all modes and --json/--csv stay "
                         "consistent")
    ap.add_argument("--max-depth", dest="max_depth",
                    type=parse_depth_bound, default=None, metavar="N",
                    help="keep only archived URLs with path depth <= N "
                         "(e.g. '--max-depth 1' focuses on the shallow "
                         "surface); applied before bucketing so all "
                         "modes and --json/--csv stay consistent")
    ap.add_argument("--min-captures", dest="min_captures",
                    type=parse_min_captures, default=None, metavar="N",
                    help="keep only archived URLs captured at least N "
                         "times (e.g. '--min-captures 3' focuses on "
                         "long-lived pages the crawler kept re-visiting); "
                         "counts CDX rows that pass the other filters, "
                         "like the most-captured view, and is applied "
                         "before bucketing so all modes and --json/--csv "
                         "stay consistent; only bites with "
                         "'--collapse digest', since the default "
                         "'urlkey' collapse yields one row per URL")
    ap.add_argument("--min-length", dest="min_length",
                    type=parse_min_length, default=None, metavar="N",
                    help="keep only archived URLs at least N characters "
                         "long, measured on the whole URL string "
                         "(e.g. '--min-length 100' focuses on the long "
                         "parameterized URLs the longest-URL view "
                         "surfaces); applied before bucketing so all "
                         "modes and --json/--csv stay consistent; a "
                         "threshold below 1 fails fast with exit 2")
    ap.add_argument("--only-scheme", dest="only_scheme",
                    type=parse_only_scheme, default=None, metavar="SCHEME",
                    help="keep only archived URLs with this scheme, 'http' "
                         "or 'https' (e.g. '--only-scheme http' focuses on "
                         "the legacy http-only surface, '--only-scheme "
                         "https' on the current surface); applied before "
                         "bucketing so all modes and --json/--csv stay "
                         "consistent; anything else fails fast with exit 2")
    ap.add_argument("--only-host", dest="only_host",
                    type=parse_only_host, default=None, metavar="HOST",
                    help="keep only archived URLs under this host, e.g. "
                         "'--only-host blog.example.com' (exact hostname "
                         "match, case-insensitive, ports ignored; the "
                         "inverse of --exclude-host, for focusing on one "
                         "subdomain's archived surface); applied before "
                         "bucketing so all modes and --json/--csv stay "
                         "consistent; a bad hostname fails fast with "
                         "exit 2")
    ap.add_argument("--interesting-exts", dest="interesting_exts",
                    type=parse_extensions, default=None, metavar="EXTS",
                    help="override the built-in interesting-file extension set, "
                         "e.g. '--interesting-exts env,key,pem' for a "
                         "secrets-focused run")
    ap.add_argument("--robots-drift", dest="robots_drift",
                    action="store_true",
                    help="compare archived paths against the domain's live "
                         "robots.txt and report archived URLs that are now "
                         "Disallow-blocked; this is the one request made to "
                         "the target host itself (its public robots.txt) — "
                         "everything else still goes only to web.archive.org; "
                         "a robots.txt fetch failure warns and continues "
                         "without drift data")
    args = ap.parse_args(argv)

    if (args.since is not None and args.until is not None
            and _padded_bound(args.since, "0") > _padded_bound(args.until, "9")):
        ap.error("--since must not be after --until")

    if (args.min_depth is not None and args.max_depth is not None
            and args.min_depth > args.max_depth):
        ap.error("--min-depth must not be greater than --max-depth")

    try:
        entries = fetch_cdx(args.domain, limit=args.limit,
                            statuses=args.include_status,
                            mimetypes=args.mimetype,
                            collapse=args.collapse,
                            since=args.since, until=args.until,
                            cdx_filters=args.cdx_filter)
    except Exception as exc:  # noqa: BLE001 - report cleanly for CLI use
        print(f"error: could not query the CDX API: {exc}", file=sys.stderr)
        return 1
    if not entries:
        print("no archived URLs found for this domain.")
        return 0

    disallows, allows = [], []
    if args.robots_drift:
        try:
            disallows, allows = fetch_robots_disallow(args.domain)
        except Exception as exc:  # noqa: BLE001 - drift is auxiliary
            print(f"warning: could not fetch robots.txt: {exc}; "
                  f"continuing without robots drift", file=sys.stderr)
    buckets = analyze(entries, include_exts=args.ext,
                      exclude_exts=args.no_ext,
                      interesting_exts=args.interesting_exts,
                      exclude_hosts=args.exclude_host,
                      exclude_paths=args.exclude_path,
                      min_depth=args.min_depth, max_depth=args.max_depth,
                      min_captures=args.min_captures,
                      robots_disallow=disallows, robots_allow=allows,
                      only_scheme=args.only_scheme,
                      only_host=args.only_host,
                      min_length=args.min_length,
                      stale_since=args.stale_since)
    print_report(buckets, js_only=args.js_only, params_only=args.params_only,
                 interesting_only=args.interesting_only, json_only=args.json,
                 subdomains_only=args.subdomains_only, csv_only=args.csv,
                 snapshot_links=args.snapshot_links,
                 timeline_only=args.timeline_only,
                 stale_since=args.stale_since)
    for path, items in ((args.dump_js, buckets["js"]),
                        (args.dump_params, buckets["params"]),
                        (args.dump_stale,
                         render_timestamped_rows(buckets["stale"])),
                        (args.dump_newest,
                         render_timestamped_rows(buckets["newest"])),
                        (args.dump_drift,
                         render_drift_rows(buckets["robots_drift"])),
                        (args.dump_shared,
                         render_shared_rows(buckets["shared_paths"])),
                        (args.dump_longest,
                         render_longest_rows(buckets["longest_urls"])),
                        (args.dump_canonical,
                         render_canonical_rows(
                             buckets["canonical_paths"])),
                        (args.dump_gaps,
                         render_gap_rows(buckets["capture_gaps"])),
                        (args.dump_most_captured,
                         render_most_captured_rows(
                             buckets["most_captured"])),
                        (args.dump_status_changes,
                         render_status_changes_rows(
                             buckets["status_changes"])),
                        (args.dump_digest,
                         render_digest_rows(
                             buckets["digest_clusters"])),
                        (args.dump_largest,
                         render_largest_rows(
                             buckets["largest_captures"])),
                        (args.dump_stale_since,
                         render_timestamped_rows(
                             buckets["stale_since"]))):
        if path is None:
            continue
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("".join(u + "\n" for u in items))
        except OSError as exc:
            print(f"error: could not write {path}: {exc}", file=sys.stderr)
            return 2
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            if args.json:
                fh.write(render_json(buckets) + "\n")
            elif args.csv:
                render_csv(buckets, file=fh)
            elif args.snapshot_links:
                fh.write("".join(
                    snapshot_url(u, buckets["timeline"][u]["last_seen"]) + "\n"
                    for u in buckets["all"]))
            elif args.timeline_only:
                fh.write("\n".join(render_timeline_rows(buckets)) + "\n")
            else:
                fh.write("\n".join(buckets["all"]) + "\n")
        print(f"\nwrote {len(buckets['all'])} URLs to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
