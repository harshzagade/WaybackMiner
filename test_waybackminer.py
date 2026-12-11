"""Tests for WaybackMiner. HTTP is mocked - no network access."""
import argparse
import io
import json
import unittest
import urllib.parse
from unittest import mock

import waybackminer as wm

SAMPLE_CDX = [
    ["timestamp", "original", "statuscode", "mimetype"],
    ["20240101000000", "http://example.com/", "200", "text/html"],
    ["20240102000000", "http://example.com/app.js", "200", "application/javascript"],
    ["20240103000000", "http://example.com/search?q=test", "200", "text/html"],
    ["20240104000000", "http://example.com/backup.sql", "200", "application/sql"],
    ["20240105000000", "http://example.com/app.js", "200", "application/javascript"],  # dup
    ["20240106000000", "http://example.com/old.bak", "404", "text/html"],  # filtered by API
]


def _fake_urlopen(*args, **kwargs):
    payload = json.dumps(SAMPLE_CDX).encode()
    resp = mock.MagicMock()
    resp.read.return_value = payload
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


class TestAnalyze(unittest.TestCase):
    def setUp(self):
        header, *rows = SAMPLE_CDX
        self.entries = [dict(zip(header, r)) for r in rows if r[2] == "200"]

    def test_dedupes_urls(self):
        buckets = wm.analyze(self.entries)
        self.assertEqual(len(buckets["all"]), 4)  # dup app.js counted once

    def test_js_bucket(self):
        buckets = wm.analyze(self.entries)
        self.assertEqual(buckets["js"], ["http://example.com/app.js"])

    def test_params_bucket(self):
        buckets = wm.analyze(self.entries)
        self.assertEqual(buckets["params"], ["http://example.com/search?q=test"])

    def test_interesting_bucket(self):
        buckets = wm.analyze(self.entries)
        self.assertIn("http://example.com/backup.sql", buckets["interesting"])
        self.assertNotIn("http://example.com/", buckets["interesting"])

    def test_sorted(self):
        buckets = wm.analyze(self.entries)
        self.assertEqual(buckets["all"], sorted(buckets["all"]))


class TestFetchCdx(unittest.TestCase):
    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_parses_rows(self, _):
        entries = wm.fetch_cdx("example.com", limit=10)
        self.assertEqual(len(entries), 6)
        self.assertEqual(entries[0]["original"], "http://example.com/")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_sends_domain_wildcard(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            req = m.call_args[0][0]
            self.assertIn("example.com%2F%2A", req.full_url)


class TestCli(unittest.TestCase):
    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_js_only_output(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "http://example.com/app.js")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_params_only_output(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--params-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "q")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_params_only_reports_unique_names(self, _):
        entries = [
            {"original": "http://example.com/a?z=1&q=2", "statuscode": "200",
             "mimetype": "text/html"},
            {"original": "http://example.com/b?q=3&a=4", "statuscode": "200",
             "mimetype": "text/html"},
            {"original": "http://example.com/a?z=1&q=2", "statuscode": "200",
             "mimetype": "text/html"},  # dup URL: must not double-count names
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(buckets["param_names"], ["a", "q", "z"])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets, params_only=True)
        self.assertEqual(buf.getvalue().splitlines(), ["a", "q", "z"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_interesting_only_output(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--interesting-only"])
        self.assertEqual(rc, 0)
        # note: the mock skips the API's statuscode filter, so the .bak row
        # with status 404 still shows up here; the real CDX filter removes it
        self.assertEqual(buf.getvalue().splitlines(),
                         ["http://example.com/backup.sql",
                          "http://example.com/old.bak"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_interesting_only_is_sorted(self, _):
        entries = [
            {"original": "http://example.com/z.zip", "statuscode": "200",
             "mimetype": "application/zip"},
            {"original": "http://example.com/a.bak", "statuscode": "200",
             "mimetype": "text/plain"},
        ]
        buckets = wm.analyze(entries)
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets, interesting_only=True)
        self.assertEqual(buf.getvalue().splitlines(),
                         ["http://example.com/a.bak", "http://example.com/z.zip"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_json_mode_outputs_valid_json(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(set(data), {"all", "js", "params", "param_names",
                                     "interesting", "timeline", "subdomains",
                                     "statuses", "depths", "years", "mimetypes",
                                     "extensions",
                                     "schemes", "largest_captures",
                                     "longest_urls",
                                     "most_captured", "size_bands",
                                     "size_percentiles",
                                     "first_segments", "param_freq",
                                     "stale", "stale_since", "newest", "capture_gaps",
                                     "status_changes",
                                     "digest_clusters",
                                     "robots_drift", "url_status",
                                     "shared_paths", "canonical_paths"})
        self.assertEqual(data["js"], ["http://example.com/app.js"])
        self.assertEqual(data["params"], ["http://example.com/search?q=test"])
        self.assertEqual(data["param_names"], ["q"])
        self.assertIn("http://example.com/backup.sql", data["interesting"])
        self.assertEqual(data["all"], sorted(data["all"]))
        self.assertEqual(data["subdomains"], {"example.com": 5})

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_json_output_flag_writes_json_report(self, _):
        with mock.patch("builtins.open", mock.mock_open()) as m:
            rc = wm.main(["example.com", "--json", "-o", "out.json"])
        self.assertEqual(rc, 0)
        written = "".join(c.args[0] for c in
                          m.return_value.write.call_args_list)
        data = json.loads(written)
        self.assertIn("interesting", data)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_json_conflicts_with_other_modes(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--json", "--js-only"])
        self.assertEqual(cm.exception.code, 2)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_timeline_first_last_seen(self, _):
        entries = [
            {"original": "http://example.com/app.js", "statuscode": "200",
             "mimetype": "application/javascript", "timestamp": "20240301000000"},
            {"original": "http://example.com/app.js", "statuscode": "200",
             "mimetype": "application/javascript", "timestamp": "20240101000000"},
            {"original": "http://example.com/app.js", "statuscode": "200",
             "mimetype": "application/javascript", "timestamp": "20240601000000"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(buckets["timeline"]["http://example.com/app.js"],
                         {"first_seen": "20240101000000",
                          "last_seen": "20240601000000"})
        # dupes must not re-add to the url buckets
        self.assertEqual(buckets["all"], ["http://example.com/app.js"])

    def test_timeline_missing_timestamps(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html"},  # no timestamp key at all
            {"original": "http://example.com/b", "statuscode": "200",
             "mimetype": "text/html", "timestamp": "20240501000000"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(buckets["timeline"]["http://example.com/a"],
                         {"first_seen": None, "last_seen": None})
        self.assertIsNone(wm.capture_window({}))
        # mixed: None entries are skipped when computing the window
        self.assertEqual(wm.capture_window(buckets["timeline"]),
                         ("20240501000000", "20240501000000"))

    def test_timeline_sorted_by_url(self):
        entries = [
            {"original": "http://example.com/z", "statuscode": "200",
             "mimetype": "text/html", "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html", "timestamp": "20240201000000"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(list(buckets["timeline"]),
                         ["http://example.com/a", "http://example.com/z"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_summary_shows_capture_window(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com"])
        self.assertEqual(rc, 0)
        self.assertIn("Capture window: 20240101000000 .. 20240106000000",
                      buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_summary_counts(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Archived URLs : 5", out)  # all rows incl. the 404 one
        self.assertIn("JS files      : 1", out)


class TestCsv(unittest.TestCase):
    """Tests for the --csv output mode and render_csv() helper."""

    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html", "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "301",
             "mimetype": "text/html", "timestamp": "20240201000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html", "timestamp": "20240301000000"},  # dup
        ]

    def test_header_row(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        wm.render_csv(buckets, file=buf)
        lines = buf.getvalue().splitlines()
        self.assertEqual(lines[0], "url,first_seen,last_seen,statuscode,depth")

    def test_rows_for_sample_entries(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        wm.render_csv(buckets, file=buf)
        lines = buf.getvalue().splitlines()
        # two deduped URLs: /a and /b (sorted)
        self.assertEqual(len(lines), 3)  # header + 2 data rows
        self.assertEqual(lines[1],
                         "http://example.com/a,20240101000000,20240301000000,200,1")
        self.assertEqual(lines[2],
                         "http://example.com/b,20240201000000,20240201000000,301,1")

    def test_unknown_timestamp_is_empty_string(self):
        entries = [
            {"original": "http://example.com/nodate", "statuscode": "200",
             "mimetype": "text/html"},  # no timestamp key
        ]
        buckets = wm.analyze(entries)
        buf = io.StringIO()
        wm.render_csv(buckets, file=buf)
        lines = buf.getvalue().splitlines()
        self.assertEqual(lines[1], "http://example.com/nodate,,,200,1")

    def test_missing_statuscode_is_question_mark(self):
        entries = [
            {"original": "http://example.com/nostatus", "mimetype": "text/html",
             "timestamp": "20240101000000"},  # no statuscode key
        ]
        buckets = wm.analyze(entries)
        buf = io.StringIO()
        wm.render_csv(buckets, file=buf)
        lines = buf.getvalue().splitlines()
        self.assertIn(",?,", lines[1])

    def test_csv_quoting_for_url_containing_comma(self):
        # Synthesise a bucket with a URL that contains a comma (unusual but
        # parseable via the csv module's quoting rules)
        entries = [
            {"original": "http://example.com/path,with,commas", "statuscode": "200",
             "mimetype": "text/html", "timestamp": "20240101000000"},
        ]
        buckets = wm.analyze(entries)
        buf = io.StringIO()
        wm.render_csv(buckets, file=buf)
        lines = buf.getvalue().splitlines()
        # The URL field must be quoted because it contains commas
        self.assertTrue(lines[1].startswith('"http://example.com/path,with,commas"'))

    def test_depth_values_in_csv(self):
        entries = [
            {"original": "http://example.com/", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a/b/c", "statuscode": "200",
             "timestamp": "20240101000000"},
        ]
        buckets = wm.analyze(entries)
        buf = io.StringIO()
        wm.render_csv(buckets, file=buf)
        lines = buf.getvalue().splitlines()
        # host-only URL: depth 0
        root_row = next(l for l in lines[1:] if "/a/b/c" not in l)
        self.assertTrue(root_row.endswith(",0"))
        # /a/b/c: depth 3
        deep_row = next(l for l in lines[1:] if "/a/b/c" in l)
        self.assertTrue(deep_row.endswith(",3"))

    def test_url_status_bucket_in_analyze(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200"},
            {"original": "http://example.com/b"},  # missing statuscode -> "?"
        ]
        buckets = wm.analyze(entries)
        self.assertIn("url_status", buckets)
        self.assertEqual(buckets["url_status"]["http://example.com/a"], "200")
        self.assertEqual(buckets["url_status"]["http://example.com/b"], "?")

    def test_url_status_not_sorted_as_list(self):
        """url_status must not be sorted as a list (it's a dict; sort loop
        must exclude it)."""
        entries = [
            {"original": "http://example.com/z", "statuscode": "301"},
            {"original": "http://example.com/a", "statuscode": "200"},
        ]
        buckets = wm.analyze(entries)
        self.assertIsInstance(buckets["url_status"], dict)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_csv_cli_flag_outputs_csv(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--csv"])
        self.assertEqual(rc, 0)
        lines = buf.getvalue().splitlines()
        self.assertEqual(lines[0], "url,first_seen,last_seen,statuscode,depth")
        # There should be one data row per deduped URL from SAMPLE_CDX (5 rows)
        self.assertEqual(len(lines), 6)  # header + 5 data rows

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_csv_conflicts_with_json(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--csv", "--json"])
        self.assertEqual(cm.exception.code, 2)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_csv_conflicts_with_js_only(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--csv", "--js-only"])
        self.assertEqual(cm.exception.code, 2)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_csv_output_flag_writes_csv_file(self, _):
        with mock.patch("builtins.open", mock.mock_open()) as m:
            rc = wm.main(["example.com", "--csv", "-o", "out.csv"])
        self.assertEqual(rc, 0)
        written = "".join(c.args[0] for c in
                          m.return_value.write.call_args_list)
        self.assertIn("url,first_seen,last_seen,statuscode,depth", written)

    def test_json_includes_url_status_bucket(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
        ]
        buckets = wm.analyze(entries)
        parsed = json.loads(wm.render_json(buckets))
        self.assertIn("url_status", parsed)
        self.assertEqual(parsed["url_status"]["http://example.com/a"], "200")


class TestIncludeStatus(unittest.TestCase):
    def test_parse_single(self):
        self.assertEqual(wm.parse_statuses("200"), [200])

    def test_parse_multiple_sorted_unique(self):
        self.assertEqual(wm.parse_statuses("403, 301,403"), [301, 403])

    def test_parse_rejects_non_numeric(self):
        import argparse
        with self.assertRaises(argparse.ArgumentTypeError):
            wm.parse_statuses("abc")

    def test_parse_rejects_out_of_range(self):
        import argparse
        for bad in ("99", "600", "0", "9999"):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_statuses(bad)

    def test_parse_rejects_empty(self):
        import argparse
        with self.assertRaises(argparse.ArgumentTypeError):
            wm.parse_statuses("")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_default_filter_is_status_200(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            req = m.call_args[0][0]
            self.assertIn("filter=statuscode%3A200", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_multiple_statuses_or_filter(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", statuses=[301, 403])
            req = m.call_args[0][0]
            self.assertIn("filter=statuscode%3A%28301%7C403%29", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--include-status", "301,403"])
            self.assertEqual(rc, 0)
            req = m.call_args[0][0]
            self.assertIn("filter=statuscode%3A%28301%7C403%29", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_bad_status(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--include-status", "abc"])
        self.assertEqual(cm.exception.code, 2)


class TestMimetypeFilter(unittest.TestCase):
    def test_parse_mimetypes_normalizes(self):
        self.assertEqual(wm.parse_mimetypes("TEXT/HTML,image"),
                         ["image", "text/html"])

    def test_parse_mimetypes_rejects_bad(self):
        for bad in ("foo bar", "///", "", "a/b/c", "text/html;level=1"):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_mimetypes(bad)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_exact_mimetype_filter(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", mimetypes=["text/html"])
            req = m.call_args[0][0]
            self.assertIn("filter=mimetype%3Atext%2Fhtml", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_prefix_mimetype_filter(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", mimetypes=["image/"])
            req = m.call_args[0][0]
            self.assertIn("filter=mimetype%3Aimage%2F.%2A", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_multiple_mimetypes_or_filter(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", mimetypes=["image/", "text/html"])
            req = m.call_args[0][0]
            self.assertIn("filter=mimetype%3A%28image%2F.%2A%7Ctext%2Fhtml%29",
                          req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_no_mimetype_filter_by_default(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            req = m.call_args[0][0]
            self.assertNotIn("filter=mimetype", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_mimetype_flows_through(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--mimetype", "text/html"])
            self.assertEqual(rc, 0)
            req = m.call_args[0][0]
            self.assertIn("filter=mimetype%3Atext%2Fhtml", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_bad_mimetype(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--mimetype", "not a type"])
        self.assertEqual(cm.exception.code, 2)


class TestCollapse(unittest.TestCase):
    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_default_collapse_is_urlkey(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            req = m.call_args[0][0]
            self.assertIn("collapse=urlkey", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_digest_collapse(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", collapse="digest")
            req = m.call_args[0][0]
            self.assertIn("collapse=digest", req.full_url)
            self.assertNotIn("collapse=urlkey", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_collapse_flows_through(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--collapse", "digest"])
            self.assertEqual(rc, 0)
            req = m.call_args[0][0]
            self.assertIn("collapse=digest", req.full_url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_bad_collapse(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--collapse", "bogus"])
        self.assertEqual(cm.exception.code, 2)


class TestCdxFilter(unittest.TestCase):
    def test_parse_keeps_valid_expression(self):
        self.assertEqual(wm.parse_cdx_filter("original:.*\\.pdf"),
                         "original:.*\\.pdf")

    def test_parse_strips_surrounding_whitespace(self):
        self.assertEqual(wm.parse_cdx_filter("  urlkey:.*login.*  "),
                         "urlkey:.*login.*")

    def test_parse_rejects_empty(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            wm.parse_cdx_filter("   ")

    def test_parse_rejects_missing_colon(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            wm.parse_cdx_filter("original")

    def _request_params(self, req):
        return urllib.parse.parse_qsl(
            urllib.parse.urlparse(req.full_url).query)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_fetch_sends_raw_filter(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", cdx_filters=["original:.*\\.pdf"])
            params = self._request_params(m.call_args[0][0])
        self.assertIn(("filter", "original:.*\\.pdf"), params)
        # the built-in statuscode filter is still sent alongside it
        self.assertIn(("filter", "statuscode:200"), params)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_fetch_sends_multiple_filters(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", cdx_filters=["original:.*\\.pdf",
                                                     "urlkey:.*login.*"])
            params = self._request_params(m.call_args[0][0])
        self.assertIn(("filter", "original:.*\\.pdf"), params)
        self.assertIn(("filter", "urlkey:.*login.*"), params)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--cdx-filter",
                              "original:.*\\.pdf",
                              "--cdx-filter", "urlkey:.*login.*"])
            self.assertEqual(rc, 0)
            params = self._request_params(m.call_args[0][0])
        self.assertIn(("filter", "original:.*\\.pdf"), params)
        self.assertIn(("filter", "urlkey:.*login.*"), params)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_bad_filter(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--cdx-filter", "nocolon"])
        self.assertEqual(cm.exception.code, 2)


class TestSubdomainRollup(unittest.TestCase):
    ENTRIES = [
        {"original": "http://example.com/a", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://blog.example.com/p", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://blog.example.com/q", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://shop.example.com/", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://blog.example.com/p", "statuscode": "200",
         "mimetype": "text/html"},  # dup: counted once
        {"original": "HTTP://EXAMPLE.COM:8080/up", "statuscode": "200",
         "mimetype": "text/html"},  # host normalized: port stripped, lowercased
        {"original": "not a url at all", "statuscode": "200",
         "mimetype": "text/html"},  # no host: skipped from rollup
        {"original": "", "statuscode": "200",
         "mimetype": "text/html"},  # empty: skipped entirely
    ]

    def test_counts_deduped_urls_per_host(self):
        buckets = wm.analyze(self.ENTRIES)
        self.assertEqual(buckets["subdomains"],
                         {"blog.example.com": 2, "example.com": 2,
                          "shop.example.com": 1})

    def test_sorted_by_count_then_host(self):
        buckets = wm.analyze(self.ENTRIES)
        self.assertEqual(list(buckets["subdomains"]),
                         ["blog.example.com", "example.com",
                          "shop.example.com"])

    def test_empty_entries_gives_empty_rollup(self):
        self.assertEqual(wm.analyze([])["subdomains"], {})

    def test_subdomains_only_output(self):
        buckets = wm.analyze(self.ENTRIES)
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets, subdomains_only=True)
        self.assertEqual(buf.getvalue().splitlines(),
                         ["blog.example.com: 2", "example.com: 2",
                          "shop.example.com: 1"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_summary_shows_subdomain_count(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com"])
        self.assertEqual(rc, 0)
        self.assertIn("Subdomains    : 1", buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_subdomain_section_lists_top_hosts(self, _):
        entries = [
            {"original": f"http://sub{i}.example.com/x", "statuscode": "200",
             "mimetype": "text/html"}
            for i in range(25)
        ] + [
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html"},
            {"original": "http://example.com/b", "statuscode": "200",
             "mimetype": "text/html"},
        ]
        buckets = wm.analyze(entries)
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[#] Subdomains (top 20):", out)
        self.assertIn("       2  example.com", out)  # count-desc sorting

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_subdomains_only_conflicts_with_json(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--subdomains-only", "--json"])
        self.assertEqual(cm.exception.code, 2)




class TestParseExtensions(unittest.TestCase):
    def test_normalizes_bare_and_dotted(self):
        self.assertEqual(wm.parse_extensions("php,.JS"),
                         [".js", ".php"])  # sorted, lowercased, dotted

    def test_dedupes_case_variants(self):
        self.assertEqual(wm.parse_extensions("js,JS,.js"), [".js"])

    def test_empty_token_fails(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            wm.parse_extensions("php,,js")

    def test_empty_value_fails(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            wm.parse_extensions("")

    def test_bad_characters_fail(self):
        for bad in ("..", ".", "p hp", "a/b", ".tar.gz"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                wm.parse_extensions(bad)


class TestExtFilter(unittest.TestCase):
    ENTRIES = [
        {"original": "http://example.com/app.js", "statuscode": "200",
         "mimetype": "application/javascript"},
        {"original": "http://example.com/login.php", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://example.com/backup.bak", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://example.com/", "statuscode": "200",
         "mimetype": "text/html"},
        {"original": "http://example.com/mime-js-no-ext", "statuscode": "200",
         "mimetype": "application/javascript"},
    ]

    def test_include_keeps_matching_exts_only(self):
        buckets = wm.analyze(self.ENTRIES, include_exts=[".js"])
        self.assertEqual(buckets["all"], ["http://example.com/app.js"])

    def test_include_drops_extensionless_urls(self):
        buckets = wm.analyze(self.ENTRIES, include_exts=[".js"])
        self.assertNotIn("http://example.com/", buckets["all"])
        self.assertNotIn("http://example.com/mime-js-no-ext", buckets["all"])

    def test_include_matches_case_insensitively(self):
        entries = [{"original": "http://example.com/STYLE.CSS",
                    "statuscode": "200", "mimetype": "text/css"}]
        self.assertEqual(wm.analyze(entries, include_exts=[".css"])["all"],
                         ["http://example.com/STYLE.CSS"])

    def test_exclude_drops_matching_exts(self):
        buckets = wm.analyze(self.ENTRIES, exclude_exts=[".bak"])
        self.assertNotIn("http://example.com/backup.bak", buckets["all"])
        self.assertIn("http://example.com/app.js", buckets["all"])

    def test_exclude_leaves_extensionless_urls(self):
        buckets = wm.analyze(self.ENTRIES, exclude_exts=[".bak"])
        self.assertIn("http://example.com/", buckets["all"])

    def test_include_then_exclude(self):
        buckets = wm.analyze(self.ENTRIES, include_exts=[".js", ".php"],
                             exclude_exts=[".php"])
        self.assertEqual(buckets["all"], ["http://example.com/app.js"])

    def test_no_filters_by_default(self):
        buckets = wm.analyze(self.ENTRIES)
        self.assertEqual(len(buckets["all"]), 5)

    def test_filtered_entries_do_not_pollute_other_buckets(self):
        buckets = wm.analyze(self.ENTRIES, include_exts=[".js"])
        self.assertEqual(buckets["interesting"], [])
        self.assertEqual(buckets["subdomains"], {"example.com": 1})


class TestExtCli(unittest.TestCase):
    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_ext_filters_cli_output(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--ext", "js"])
        self.assertEqual(rc, 0)
        self.assertIn("Archived URLs : 1", buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_no_ext_filters_cli_output(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--no-ext", "sql,bak"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Archived URLs : 3", out)
        self.assertIn("Interesting   : 0", out)

    def test_invalid_ext_exits_2(self):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--ext", ""])
        self.assertEqual(cm.exception.code, 2)


class TestOnlyScheme(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "https://example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "https://example.com/c", "statuscode": "200",
             "timestamp": "20240103000000"},
            {"original": "http://example.com/d", "statuscode": "200",
             "timestamp": "20240104000000"},
            {"original": "example.com/schemeless", "statuscode": "200",
             "timestamp": "20240105000000"},
        ]

    def test_keeps_only_http(self):
        buckets = wm.analyze(self._entries(), only_scheme="http")
        self.assertEqual(buckets["all"], [
            "http://example.com/a",
            "http://example.com/d"])

    def test_keeps_only_https(self):
        buckets = wm.analyze(self._entries(), only_scheme="https")
        self.assertEqual(buckets["all"], [
            "https://example.com/b",
            "https://example.com/c"])

    def test_scheme_less_entries_are_dropped_when_filtered(self):
        # a scheme-less URL has no scheme to match, so it is dropped
        # under either filter — but kept with no filter
        self.assertIn("example.com/schemeless",
                      wm.analyze(self._entries())["all"])
        self.assertNotIn("example.com/schemeless",
                         wm.analyze(self._entries(),
                                    only_scheme="http")["all"])
        self.assertNotIn("example.com/schemeless",
                         wm.analyze(self._entries(),
                                    only_scheme="https")["all"])

    def test_rollups_follow_the_filter(self):
        buckets = wm.analyze(self._entries(), only_scheme="https")
        self.assertEqual(buckets["schemes"], {"https": 2})
        self.assertEqual(buckets["subdomains"], {"example.com": 2})
        self.assertEqual(buckets["depths"], {1: 2})

    def test_filtered_rows_do_not_count_toward_min_captures(self):
        # /a has 2 rows, but one is https, so with --only-scheme http
        # only 1 counts — a threshold of 2 must drop it
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "https://example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},
        ]
        buckets = wm.analyze(entries, min_captures=2, only_scheme="http")
        self.assertEqual(buckets["all"], [])

    def test_parse_rejects_anything_but_http_or_https(self):
        for bad in ("ftp", "http2", "", "http://", "httpss", "HTTPX"):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_only_scheme(bad)

    def test_parse_accepts_both_schemes_case_insensitively(self):
        self.assertEqual(wm.parse_only_scheme("http"), "http")
        self.assertEqual(wm.parse_only_scheme("HTTPS"), "https")
        self.assertEqual(wm.parse_only_scheme(" Http "), "http")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        # SAMPLE_CDX rows are all http, so --only-scheme https keeps
        # nothing and --only-scheme http keeps everything
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--only-scheme", "https",
                          "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "")
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--only-scheme", "http",
                          "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(),
                         "http://example.com/app.js")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_other_schemes(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--only-scheme", "ftp"])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()


class TestInterestingExtsOverride(unittest.TestCase):
    ENTRIES = [
        {"original": "http://example.com/backup.sql", "statuscode": "200",
         "mimetype": "application/sql"},
        {"original": "http://example.com/app.js", "statuscode": "200",
         "mimetype": "application/javascript"},
        {"original": "http://example.com/key.pem", "statuscode": "200",
         "mimetype": "text/plain"},
    ]

    def test_default_set_unchanged(self):
        buckets = wm.analyze(self.ENTRIES)
        self.assertEqual(buckets["interesting"],
                         ["http://example.com/backup.sql"])

    def test_override_replaces_set(self):
        buckets = wm.analyze(self.ENTRIES, interesting_exts=[".pem"])
        self.assertEqual(buckets["interesting"],
                         ["http://example.com/key.pem"])

    def test_override_composes_with_ext_filter(self):
        buckets = wm.analyze(self.ENTRIES, include_exts=[".js", ".sql"],
                             interesting_exts=[".pem"])
        self.assertEqual(buckets["all"],
                         ["http://example.com/app.js",
                          "http://example.com/backup.sql"])
        self.assertEqual(buckets["interesting"], [])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--interesting-exts", "js"])
        self.assertEqual(rc, 0)
        self.assertIn("Interesting   : 1", buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_composes_with_ext(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--ext", "js", "--interesting-exts", "sql"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Archived URLs : 1", out)
        self.assertIn("Interesting   : 0", out)


class TestDateBounds(unittest.TestCase):
    def test_parse_accepts_lengths(self):
        for good in ("2020", "202001", "20200115", "2020011503",
                     "202001150330", "20200115033045"):
            self.assertEqual(wm.parse_date_bound(good), good)

    def test_parse_rejects_bad(self):
        for bad in ("", "abc", "202", "2020011", "20213", "20200230X",
                    "202013", "2020-01", "20200132", "2020011524",
                    "202001151260"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                wm.parse_date_bound(bad)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_from_to_params_sent(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com", since="2020", until="20240115")
            url = m.call_args[0][0].full_url
            self.assertIn("from=2020", url)
            self.assertIn("to=20240115", url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_no_bounds_by_default(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            url = m.call_args[0][0].full_url
            self.assertNotIn("from=", url)
            self.assertNotIn("to=", url)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flags_flow_through(self, _):
        with mock.patch("urllib.request.urlopen", wraps=_fake_urlopen) as m:
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--since", "202001",
                              "--until", "2024"])
            self.assertEqual(rc, 0)
            url = m.call_args[0][0].full_url
            self.assertIn("from=202001", url)
            self.assertIn("to=2024", url)

    def test_cli_since_after_until_exits_2(self):
        with self.assertRaises(SystemExit) as cm:
            with mock.patch("urllib.request.urlopen",
                            side_effect=_fake_urlopen):
                wm.main(["example.com", "--since", "2024",
                         "--until", "2020"])
        self.assertEqual(cm.exception.code, 2)

    def test_cli_mixed_lengths_ok(self):
        # --since 2024 vs --until 2024 means "all of 2024": valid
        with mock.patch("urllib.request.urlopen",
                        side_effect=_fake_urlopen) as m:
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--since", "2024",
                              "--until", "2024"])
            self.assertEqual(rc, 0)


class TestStatusBreakdown(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "301",
             "timestamp": "20240102000000"},
            {"original": "http://example.com/c", "statuscode": "403",
             "timestamp": "20240103000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240201000000"},  # dup URL: counted once
            {"original": "http://example.com/d",
             "timestamp": "20240104000000"},  # no statuscode -> "?"
        ]

    def test_counts_deduped_urls_per_code(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["statuses"],
                         {"200": 1, "301": 1, "403": 1, "?": 1})

    def test_missing_statuscode_lands_under_question_mark(self):
        buckets = wm.analyze([{"original": "http://example.com/a"}])
        self.assertEqual(buckets["statuses"], {"?": 1})

    def test_summary_shows_section_for_multiple_codes(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Status codes", out)
        self.assertIn(" 200", out)
        self.assertIn(" 403", out)

    def test_summary_hides_section_for_single_code(self):
        buckets = wm.analyze([{"original": "http://example.com/a",
                               "statuscode": "200"}])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertNotIn("[=] Status codes", buf.getvalue())

    def test_json_includes_statuses(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["statuses"]["301"], 1)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_multi_code_sample_shows_section(self, _):
        # the mock skips the CDX status filter, so the 404 row is analyzed
        # alongside the 200 rows: the breakdown section appears
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com"])
        self.assertEqual(rc, 0)
        self.assertIn("[=] Status codes", buf.getvalue())


class TestUrlDepth(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/", "statuscode": "200"},
            {"original": "http://example.com/a", "statuscode": "200"},
            {"original": "http://example.com/a/b/", "statuscode": "200"},
            {"original": "http://example.com/a/b/c?q=1", "statuscode": "200"},
            {"original": "http://example.com/a/b/c?q=1",  # dup: counted once
             "statuscode": "200"},
        ]

    def test_depth_helper(self):
        self.assertEqual(wm._url_depth("http://example.com/"), 0)
        self.assertEqual(wm._url_depth("http://example.com"), 0)
        self.assertEqual(wm._url_depth("http://example.com/a"), 1)
        self.assertEqual(wm._url_depth("http://example.com/a/b/"), 2)
        self.assertEqual(wm._url_depth("http://example.com/a/b?q=1#x"), 2)
        self.assertEqual(wm._url_depth("http://example.com/a//b"), 2)

    def test_depths_bucket_counts_deduped_urls(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["depths"], {0: 1, 1: 1, 2: 1, 3: 1})

    def test_summary_shows_depth_section_and_deepest_urls(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Path depths", out)
        self.assertIn("depth 3", out)
        self.assertIn("[#] Deepest URLs (depth 3, first 1):", out)
        self.assertIn("http://example.com/a/b/c", out)

    def test_summary_hides_deepest_list_when_flat(self):
        # all URLs at depth 0: nothing deep to surface
        buckets = wm.analyze([{"original": "http://example.com/"},
                              {"original": "http://example.com/?ref=1"}])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Path depths", out)
        self.assertNotIn("[#] Deepest URLs", out)

    def test_json_includes_depths(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["depths"], {"0": 1, "1": 1, "2": 1, "3": 1})


class TestFirstSeenYears(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20230101000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240201000000"},  # dup: still counts under 2024
            {"original": "http://example.com/nodate", "statuscode": "200"},
            {"original": "http://example.com/also-old", "statuscode": "200",
             "timestamp": "20191231000000"},
        ]

    def test_years_bucket_counts_deduped_urls_by_first_seen_year(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["years"],
                         {"2019": 2, "2023": 1, "2024": 1})

    def test_earlier_duplicate_moves_url_to_earlier_year(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20180101000000"},  # earlier dup advances first_seen
        ]
        self.assertEqual(wm.analyze(entries)["years"], {"2018": 1})

    def test_summary_shows_year_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] First-seen years", out)
        self.assertIn("2019", out)
        self.assertIn("2024", out)

    def test_json_includes_years(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["years"], {"2019": 2, "2023": 1, "2024": 1})


class TestMimetypeRollup(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html"},
            {"original": "http://example.com/b", "statuscode": "200",
             "mimetype": "Text/HTML"},  # case-insensitive: same bucket
            {"original": "http://example.com/c.js", "statuscode": "200",
             "mimetype": "application/javascript"},
            {"original": "http://example.com/a", "statuscode": "200",
             "mimetype": "text/html"},  # dup URL: counted once
            {"original": "http://example.com/d", "statuscode": "200"},
            # no mimetype -> "?"
        ]

    def test_mimetypes_bucket_counts_deduped_urls(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["mimetypes"],
                         {"text/html": 2, "application/javascript": 1,
                          "?": 1})

    def test_mimetypes_sorted_by_count_desc_then_name(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(list(buckets["mimetypes"]),
                         ["text/html", "?", "application/javascript"])

    def test_summary_shows_mimetype_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Mimetypes", out)
        self.assertIn("text/html", out)

    def test_json_includes_mimetypes(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["mimetypes"]["text/html"], 2)


class TestOldestCaptures(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20230101000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240106000000"},  # dup: advances last_seen
            {"original": "http://example.com/nodate", "statuscode": "200"},
        ]

    def test_orders_oldest_first(self):
        timeline = {u: {"first_seen": f, "last_seen": f} for u, f in [
            ("http://example.com/a", "20240101000000"),
            ("http://example.com/b", "20190101000000"),
            ("http://example.com/c", "20220101000000")]}
        self.assertEqual(wm.oldest_captures(timeline),
                         [("http://example.com/b", "20190101000000"),
                          ("http://example.com/c", "20220101000000"),
                          ("http://example.com/a", "20240101000000")])

    def test_skips_urls_without_last_seen_and_caps_at_n(self):
        timeline = {f"http://example.com/{i}":
                    {"first_seen": "20200101000000",
                     "last_seen": None if i % 2 else f"2020010{i+1}000000"}
                    for i in range(6)}
        got = wm.oldest_captures(timeline, n=2)
        self.assertEqual(len(got), 2)
        self.assertTrue(all(ts is not None for _, ts in got))
        self.assertEqual(got[0][1], "20200101000000")

    def test_analyze_stale_bucket(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["stale"],
                         [{"url": "http://example.com/old",
                           "last_seen": "20190601000000"},
                          {"url": "http://example.com/mid",
                           "last_seen": "20230101000000"},
                          {"url": "http://example.com/new",
                           "last_seen": "20240106000000"}])

    def test_summary_shows_stale_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[~] Stale captures (oldest last_seen, first 3):", out)
        self.assertIn("20190601000000  http://example.com/old", out)
        # the dup's later capture advanced last_seen, so the newer row shows
        self.assertIn("20240106000000  http://example.com/new", out)

    def test_json_includes_stale(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["stale"][0]["url"], "http://example.com/old")
        self.assertEqual(parsed["stale"][0]["last_seen"], "20190601000000")


class TestStaleSince(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20230101000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240106000000"},  # dup: advances last_seen
            {"original": "http://example.com/nodate", "statuscode": "200"},
        ]

    def test_stale_before_orders_oldest_first_and_skips_dateless(self):
        timeline = {
            "http://example.com/old": {"last_seen": "20190601000000"},
            "http://example.com/mid": {"last_seen": "20230101000000"},
            "http://example.com/new": {"last_seen": "20240106000000"},
            "http://example.com/nodate": {"last_seen": None},
        }
        # /mid's last_seen is exactly the cutoff — strict before excludes it
        self.assertEqual(wm.stale_before(timeline, "20230101"),
                         [("http://example.com/old", "20190601000000")])

    def test_analyze_stale_since_bucket(self):
        buckets = wm.analyze(self._entries(), stale_since="20230101")
        self.assertEqual(buckets["stale_since"],
                         [{"url": "http://example.com/old",
                           "last_seen": "20190601000000"}])
        # empty unless the flag is given
        self.assertEqual(wm.analyze(self._entries())["stale_since"], [])

    def test_stale_since_short_date_means_start_of_year(self):
        buckets = wm.analyze(self._entries(), stale_since="2020")
        self.assertEqual(buckets["stale_since"],
                         [{"url": "http://example.com/old",
                           "last_seen": "20190601000000"}])

    def test_summary_shows_stale_since_section(self):
        buckets = wm.analyze(self._entries(), stale_since="20230101")
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets, stale_since="20230101")
        out = buf.getvalue()
        self.assertIn("[~] Stale since 20230101 (last_seen before 20230101, "
                      "1 URLs):", out)
        self.assertIn("20190601000000  http://example.com/old", out)
        # no flag, no section
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(wm.analyze(self._entries()))
        self.assertNotIn("Stale since", buf.getvalue())

    def test_json_includes_stale_since(self):
        buckets = wm.analyze(self._entries(), stale_since="20230101")
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["stale_since"][0],
                         {"url": "http://example.com/old",
                          "last_seen": "20190601000000"})

    def test_cli_stale_since_flag_flows_through(self):
        with mock.patch("waybackminer.fetch_cdx",
                        return_value=self._entries()):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--stale-since", "20230101"])
            self.assertEqual(rc, 0)
            self.assertIn("Stale since 20230101", buf.getvalue())

    def test_cli_stale_since_bad_date_exits_2(self):
        with self.assertRaises(SystemExit) as cm:
            wm.main(["example.com", "--stale-since", "20201301"])
        self.assertEqual(cm.exception.code, 2)


class TestNewestCaptures(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20230101000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240106000000"},  # dup: advances last_seen
            {"original": "http://example.com/nodate", "statuscode": "200"},
        ]

    def test_orders_newest_first(self):
        timeline = {u: {"first_seen": f, "last_seen": f} for u, f in [
            ("http://example.com/a", "20240101000000"),
            ("http://example.com/b", "20190101000000"),
            ("http://example.com/c", "20220101000000")]}
        self.assertEqual(wm.newest_captures(timeline),
                         [("http://example.com/a", "20240101000000"),
                          ("http://example.com/c", "20220101000000"),
                          ("http://example.com/b", "20190101000000")])

    def test_skips_urls_without_last_seen_and_caps_at_n(self):
        timeline = {f"http://example.com/{i}":
                    {"first_seen": "20200101000000",
                     "last_seen": None if i % 2 else f"2020010{i+1}000000"}
                    for i in range(6)}
        got = wm.newest_captures(timeline, n=2)
        self.assertEqual(len(got), 2)
        self.assertTrue(all(ts is not None for _, ts in got))
        self.assertEqual(got[0][1], "20200105000000")

    def test_analyze_newest_bucket(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["newest"],
                         [{"url": "http://example.com/new",
                           "last_seen": "20240106000000"},
                          {"url": "http://example.com/mid",
                           "last_seen": "20230101000000"},
                          {"url": "http://example.com/old",
                           "last_seen": "20190601000000"}])

    def test_summary_shows_newest_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[+] Newest captures (newest last_seen, first 3):", out)
        self.assertIn("20240106000000  http://example.com/new", out)
        # the dup's later capture advanced last_seen, so the newer row shows
        self.assertIn("20190601000000  http://example.com/old", out)

    def test_json_includes_newest(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["newest"][0]["url"], "http://example.com/new")
        self.assertEqual(parsed["newest"][0]["last_seen"], "20240106000000")


class TestCaptureGaps(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20240101000000"},  # dup: widens the gap
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20230101000000"},  # single capture: 0-day gap
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240106000000"},  # dup: 1-day gap
            {"original": "http://example.com/nodate", "statuscode": "200"},
            {"original": "http://example.com/sameday", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/sameday", "statuscode": "200",
             "timestamp": "20200101120000"},  # dup same day: 0-day gap
        ]

    def test_orders_longest_first(self):
        timeline = {
            "http://example.com/a": {"first_seen": "20190101000000",
                                     "last_seen": "20240101000000"},
            "http://example.com/b": {"first_seen": "20190601000000",
                                     "last_seen": "20240101000000"},
            "http://example.com/c": {"first_seen": "20200101000000",
                                     "last_seen": "20200102000000"}}
        self.assertEqual(wm.capture_gaps(timeline),
                         [("http://example.com/a", "20190101000000",
                           "20240101000000", 1826),
                          ("http://example.com/b", "20190601000000",
                           "20240101000000", 1675),
                          ("http://example.com/c", "20200101000000",
                           "20200102000000", 1)])

    def test_ties_break_by_url(self):
        timeline = {
            "http://example.com/z": {"first_seen": "20200101000000",
                                     "last_seen": "20200102000000"},
            "http://example.com/a": {"first_seen": "20200101000000",
                                     "last_seen": "20200102000000"}}
        got = wm.capture_gaps(timeline)
        self.assertEqual([u for u, _, _, _ in got],
                         ["http://example.com/a", "http://example.com/z"])

    def test_skips_dateless_malformed_and_zero_day_and_caps_at_n(self):
        timeline = {
            "http://example.com/nodate": {"first_seen": None,
                                          "last_seen": None},
            "http://example.com/short": {"first_seen": "20240101",
                                         "last_seen": "20240102000000"},
            "http://example.com/junk": {"first_seen": "not-a-date",
                                        "last_seen": "20240102000000"},
            "http://example.com/sameday": {"first_seen": "20200101000000",
                                           "last_seen": "20200101120000"},
            "http://example.com/real": {"first_seen": "20190101000000",
                                        "last_seen": "20240101000000"}}
        got = wm.capture_gaps(timeline, n=1)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], "http://example.com/real")
        self.assertEqual(got[0][3], 1826)

    def test_analyze_capture_gaps_bucket(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["capture_gaps"],
                         [{"url": "http://example.com/old",
                           "first_seen": "20190601000000",
                           "last_seen": "20240101000000",
                           "gap_days": 1675},
                          {"url": "http://example.com/new",
                           "first_seen": "20240105000000",
                           "last_seen": "20240106000000",
                           "gap_days": 1}])

    def test_summary_shows_capture_gaps_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[~] Capture gaps (longest first_seen..last_seen "
                      "span, top 2):", out)
        self.assertIn("    1675d  20190601000000..20240101000000  "
                      "http://example.com/old", out)

    def test_summary_hides_section_when_no_positive_gap(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(buckets["capture_gaps"], [])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertNotIn("Capture gaps", buf.getvalue())

    def test_json_includes_capture_gaps(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["capture_gaps"][0]["url"],
                         "http://example.com/old")
        self.assertEqual(parsed["capture_gaps"][0]["gap_days"], 1675)


class TestStatusChanges(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/gone", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/gone", "statuscode": "404",
             "timestamp": "20240101000000"},  # 200 -> 404: removed
            {"original": "http://example.com/moved", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/moved", "statuscode": "301",
             "timestamp": "20220101000000"},
            {"original": "http://example.com/moved", "statuscode": "500",
             "timestamp": "20240101000000"},  # 3 statuses
            {"original": "http://example.com/stable", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/stable", "statuscode": "200",
             "timestamp": "20240101000000"},  # same code twice: no change
            {"original": "http://example.com/nocode", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/nocode",
             "timestamp": "20240101000000"},  # missing code -> "?"
        ]

    def test_analyze_status_changes_bucket(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["status_changes"],
                         [{"url": "http://example.com/moved",
                           "statuses": ["200", "301", "500"]},
                          {"url": "http://example.com/gone",
                           "statuses": ["200", "404"]},
                          {"url": "http://example.com/nocode",
                           "statuses": ["200", "?"]}])

    def test_caps_at_ten(self):
        entries = []
        for i in range(12):
            url = f"http://example.com/page{i:02d}"
            entries.append({"original": url, "statuscode": "200",
                            "timestamp": "20200101000000"})
            entries.append({"original": url, "statuscode": "404",
                            "timestamp": "20240101000000"})
        buckets = wm.analyze(entries)
        self.assertEqual(len(buckets["status_changes"]), 10)
        self.assertEqual(buckets["status_changes"][0]["url"],
                         "http://example.com/page00")
        self.assertEqual(buckets["status_changes"][-1]["url"],
                         "http://example.com/page09")

    def test_summary_shows_status_changes_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[!] Status changes (captures span multiple status "
                      "codes, top 3):", out)
        self.assertIn("  200,301,500  http://example.com/moved", out)
        self.assertIn("  200,404  http://example.com/gone", out)

    def test_summary_hides_section_when_no_status_change(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "http://example.com/b", "statuscode": "404",
             "timestamp": "20240102000000"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(buckets["status_changes"], [])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertNotIn("Status changes", buf.getvalue())

    def test_json_includes_status_changes(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["status_changes"][0],
                         {"url": "http://example.com/moved",
                          "statuses": ["200", "301", "500"]})

    def test_render_status_changes_rows(self):
        buckets = wm.analyze(self._entries())
        rows = wm.render_status_changes_rows(buckets["status_changes"])
        self.assertEqual(rows, ["http://example.com/moved 200,301,500",
                                "http://example.com/gone 200,404",
                                "http://example.com/nocode 200,?"])


class TestRenderStatusChangesRows(unittest.TestCase):
    def test_two_status_row(self):
        # 200 -> 404: the simplest flip-flop
        records = [{"url": "http://example.com/gone",
                    "statuses": ["200", "404"]}]
        self.assertEqual(wm.render_status_changes_rows(records),
                         ["http://example.com/gone 200,404"])

    def test_three_status_row(self):
        records = [{"url": "http://example.com/moved",
                    "statuses": ["200", "301", "500"]}]
        self.assertEqual(wm.render_status_changes_rows(records),
                         ["http://example.com/moved 200,301,500"])

    def test_question_mark_status_last(self):
        # "?" sorts last, matching the bucket's own ordering
        records = [{"url": "http://example.com/nocode",
                    "statuses": ["200", "?"]}]
        self.assertEqual(wm.render_status_changes_rows(records),
                         ["http://example.com/nocode 200,?"])

    def test_multiple_rows_keep_bucket_order(self):
        # most status codes first (moved before gone) — render preserves
        # the bucket's order, it does not re-sort
        records = [
            {"url": "http://example.com/moved",
             "statuses": ["200", "301", "500"]},
            {"url": "http://example.com/gone",
             "statuses": ["200", "404"]},
        ]
        self.assertEqual(wm.render_status_changes_rows(records),
                         ["http://example.com/moved 200,301,500",
                          "http://example.com/gone 200,404"])

    def test_empty_records_returns_empty_list(self):
        self.assertEqual(wm.render_status_changes_rows([]), [])


class TestBucketDumps(unittest.TestCase):
    def _run(self, args, tmp):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            return wm.main(["example.com"] + args)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_js_writes_js_urls(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "js.txt")
            self.assertEqual(self._run(["--dump-js", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "http://example.com/app.js\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_params_writes_param_urls_not_names(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "params.txt")
            self.assertEqual(self._run(["--dump-params", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # the params bucket holds URLs; --params-only names stay out
                self.assertEqual(fh.read(),
                                 "http://example.com/search?q=test\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_works_alongside_json_mode(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "js.txt")
            self.assertEqual(self._run(["--json", "--dump-js", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "http://example.com/app.js\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "js.txt")
            # --ext php leaves no JS URLs, so the dump is empty, not an error
            self.assertEqual(self._run(["--ext", "php", "--dump-js", path],
                                       tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_stale_writes_url_and_last_seen_rows(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stale.txt")
            self.assertEqual(self._run(["--dump-stale", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # oldest last_seen first; the dup app.js row advanced its
                # last_seen to 20240105; the 404 .bak row rides along here
                # because the mock skips the API's statuscode filter
                self.assertEqual(fh.read(),
                                 "http://example.com/ 20240101000000\n"
                                 "http://example.com/search?q=test "
                                 "20240103000000\n"
                                 "http://example.com/backup.sql "
                                 "20240104000000\n"
                                 "http://example.com/app.js 20240105000000\n"
                                 "http://example.com/old.bak 20240106000000\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_stale_works_alongside_json_mode(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stale.txt")
            self.assertEqual(self._run(["--json", "--dump-stale", path], tmp),
                             0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(first, "http://example.com/ 20240101000000\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_stale_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "stale.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-stale", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_newest_writes_url_and_last_seen_rows(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "newest.txt")
            self.assertEqual(self._run(["--dump-newest", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # newest last_seen first — the mirror of the stale dump
                self.assertEqual(fh.read(),
                                 "http://example.com/old.bak 20240106000000\n"
                                 "http://example.com/app.js 20240105000000\n"
                                 "http://example.com/backup.sql "
                                 "20240104000000\n"
                                 "http://example.com/search?q=test "
                                 "20240103000000\n"
                                 "http://example.com/ 20240101000000\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_newest_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "newest.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-newest", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_drift_writes_url_and_pattern_rows(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "drift.txt")
            # a blanket "/" Disallow blocks every sample URL, so the dump
            # lists each archived URL with the pattern that blocks it;
            # the 404 .bak row rides along because the mock skips the
            # API's statuscode filter
            with mock.patch("waybackminer.fetch_robots_disallow",
                            return_value=(["/"], [])):
                self.assertEqual(self._run(["--robots-drift",
                                            "--dump-drift", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(),
                                 "http://example.com/ /\n"
                                 "http://example.com/app.js /\n"
                                 "http://example.com/backup.sql /\n"
                                 "http://example.com/old.bak /\n"
                                 "http://example.com/search?q=test /\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_drift_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "drift.txt")
            # no --robots-drift, so the drift bucket is empty — an empty
            # file, not an error, like the other dump flags
            self.assertEqual(self._run(["--dump-drift", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_drift_works_alongside_json_mode(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "drift.txt")
            with mock.patch("waybackminer.fetch_robots_disallow",
                            return_value=(["/"], [])):
                self.assertEqual(self._run(["--json", "--robots-drift",
                                            "--dump-drift", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(first, "http://example.com/ /\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_drift_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "drift.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-drift", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_render_shared_rows_formats_path_count_and_hosts(self):
        records = [
            {"path": "/app/login", "host_count": 2,
             "hosts": ["example.com", "staging.example.com"],
             "urls": ["http://example.com/app/login",
                      "http://staging.example.com/app/login"]},
            {"path": "/only-here", "host_count": 3,
             "hosts": ["a.example.com", "b.example.com",
                       "example.com"],
             "urls": []},
        ]
        self.assertEqual(wm.render_shared_rows(records),
                         ["/app/login 2 example.com,staging.example.com",
                          "/only-here 3 a.example.com,b.example.com,"
                          "example.com"])

    def test_dump_shared_writes_path_count_and_host_rows(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/app/login",
             "statuscode": "200"},
            {"original": "http://staging.example.com/app/login",
             "statuscode": "200"},
            {"original": "http://example.com/solo", "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "shared.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-shared", path], tmp),
                                 0)
            with open(path, encoding="utf-8") as fh:
                # only /app/login is shared (2 hosts); /solo is not
                self.assertEqual(
                    fh.read(),
                    "/app/login 2 example.com,staging.example.com\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_shared_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "shared.txt")
            # the SAMPLE_CDX fixture has a single host, so no path is
            # shared — an empty file, not an error, like the other dumps
            self.assertEqual(self._run(["--dump-shared", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_shared_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/app/login",
             "statuscode": "200"},
            {"original": "http://staging.example.com/app/login",
             "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "shared.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-shared",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(
                first, "/app/login 2 example.com,staging.example.com\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_shared_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "shared.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-shared", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_render_longest_rows_formats_url_and_length(self):
        records = [
            {"url": "http://example.com/search?q=test&lang=en", "length": 40},
            {"url": "http://example.com/app.js", "length": 25},
        ]
        self.assertEqual(wm.render_longest_rows(records),
                         ["http://example.com/search?q=test&lang=en 40",
                          "http://example.com/app.js 25"])

    def test_dump_longest_writes_url_length_rows_longest_first(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200"},
            {"original": "http://example.com/search?q=test&lang=en",
             "statuscode": "200"},
            {"original": "http://example.com/app.js", "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "longest.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-longest", path], tmp),
                                 0)
            with open(path, encoding="utf-8") as fh:
                # longest first: the parameterized search URL (40 chars),
                # then app.js (25), then /a (20)
                self.assertEqual(
                    fh.read(),
                    "http://example.com/search?q=test&lang=en 40\n"
                    "http://example.com/app.js 25\n"
                    "http://example.com/a 20\n")

    def test_dump_longest_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/search?q=test",
             "statuscode": "200"},
            {"original": "http://example.com/a", "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "longest.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-longest",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(
                first, "http://example.com/search?q=test 32\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_longest_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "longest.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-longest", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_render_canonical_rows_formats_base_count_and_urls(self):
        records = [
            {"base": "http://example.com/search", "variants": 2,
             "urls": ["http://example.com/search?q=a",
                      "http://example.com/search?q=b"]},
            {"base": "http://example.com/item", "variants": 3,
             "urls": ["http://example.com/item?id=1",
                      "http://example.com/item?id=2",
                      "http://example.com/item?id=3"]},
        ]
        self.assertEqual(wm.render_canonical_rows(records),
                         ["http://example.com/search 2 "
                          "http://example.com/search?q=a,"
                          "http://example.com/search?q=b",
                          "http://example.com/item 3 "
                          "http://example.com/item?id=1,"
                          "http://example.com/item?id=2,"
                          "http://example.com/item?id=3"])

    def test_dump_canonical_writes_base_count_and_variant_rows(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/search?q=a",
             "statuscode": "200"},
            {"original": "http://example.com/search?q=b",
             "statuscode": "200"},
            {"original": "http://example.com/solo", "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "canonical.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-canonical", path],
                                           tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # only /search clusters (2 variants); /solo has one URL
                self.assertEqual(
                    fh.read(),
                    "http://example.com/search 2 "
                    "http://example.com/search?q=a,"
                    "http://example.com/search?q=b\n")

    def test_dump_canonical_empty_bucket_writes_empty_file(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200"},
            {"original": "http://example.com/b", "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "canonical.txt")
            # distinct bases, no query variants — no canonical cluster,
            # an empty file, not an error, like the other dumps
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-canonical", path],
                                           tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_canonical_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/search?q=a",
             "statuscode": "200"},
            {"original": "http://example.com/search?q=b",
             "statuscode": "200"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "canonical.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-canonical",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(
                first,
                "http://example.com/search 2 "
                "http://example.com/search?q=a,"
                "http://example.com/search?q=b\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_canonical_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "canonical.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-canonical", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_render_gap_rows_formats_url_span_and_days(self):
        records = [
            {"url": "http://example.com/old",
             "first_seen": "20190601000000",
             "last_seen": "20240101000000", "gap_days": 1675},
            {"url": "http://example.com/new",
             "first_seen": "20240105000000",
             "last_seen": "20240106000000", "gap_days": 1},
        ]
        self.assertEqual(wm.render_gap_rows(records),
                         ["http://example.com/old 20190601000000 "
                          "20240101000000 1675",
                          "http://example.com/new 20240105000000 "
                          "20240106000000 1"])

    def test_dump_gaps_writes_url_span_and_days_rows_longest_first(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20240101000000"},  # dup: widens the gap
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20230101000000"},  # single capture: no gap
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/new", "statuscode": "200",
             "timestamp": "20240106000000"},  # dup: 1-day gap
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gaps.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-gaps", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # longest gap first; /mid has a 0-day gap and stays out
                self.assertEqual(
                    fh.read(),
                    "http://example.com/old 20190601000000 "
                    "20240101000000 1675\n"
                    "http://example.com/new 20240105000000 "
                    "20240106000000 1\n")

    def test_dump_gaps_empty_bucket_writes_empty_file(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gaps.txt")
            # single captures only — no URL spans more than a day, so
            # the bucket is empty; an empty file, not an error, like
            # the other dumps
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-gaps", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_gaps_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20190601000000"},
            {"original": "http://example.com/old", "statuscode": "200",
             "timestamp": "20240101000000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gaps.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-gaps",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(
                first,
                "http://example.com/old 20190601000000 "
                "20240101000000 1675\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_gaps_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "gaps.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-gaps", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_dump_most_captured_writes_url_and_count_rows_most_first(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240103000000"},  # /a has 3 captures
            {"original": "http://example.com/c", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/c", "statuscode": "200",
             "timestamp": "20240102000000"},  # /c has 2 captures
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},  # /b has 2 captures
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "most.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-most-captured",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # most captures first; ties by URL asc (/b before /c)
                self.assertEqual(
                    fh.read(),
                    "http://example.com/a 3\n"
                    "http://example.com/b 2\n"
                    "http://example.com/c 2\n")

    def test_render_most_captured_rows_empty(self):
        # the bucket is empty only when the archive is empty, and main()
        # returns before the dump loop on an empty archive — so the empty
        # case is covered at the helper level, like the other render tests
        self.assertEqual(wm.render_most_captured_rows([]), [])

    def test_dump_most_captured_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "most.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-most-captured",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(first, "http://example.com/a 2\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_most_captured_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "most.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-most-captured", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_dump_status_changes_writes_url_and_status_rows(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/gone", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/gone", "statuscode": "404",
             "timestamp": "20240101000000"},  # 200 -> 404: removed
            {"original": "http://example.com/moved", "statuscode": "200",
             "timestamp": "20200101000000"},
            {"original": "http://example.com/moved", "statuscode": "301",
             "timestamp": "20220101000000"},
            {"original": "http://example.com/moved", "statuscode": "500",
             "timestamp": "20240101000000"},  # 3 statuses: sorts first
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sc.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-status-changes",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # most status codes first; statuses comma-joined, no spaces
                self.assertEqual(
                    fh.read(),
                    "http://example.com/moved 200,301,500\n"
                    "http://example.com/gone 200,404\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_status_changes_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sc.txt")
            # the SAMPLE_CDX fixture has no URL with two different status
            # codes, so the bucket is empty and the dump is an empty file
            self.assertEqual(self._run(["--dump-status-changes", path],
                                       tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_status_changes_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "404",
             "timestamp": "20240102000000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sc.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json",
                                            "--dump-status-changes",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(first, "http://example.com/a 200,404\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_status_changes_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "sc.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-status-changes", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_dump_digest_writes_digest_count_and_url_rows(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "digest": "BBB"},
            {"original": "http://example.com/b", "statuscode": "200",
             "digest": "BBB"},
            {"original": "http://example.com/c", "statuscode": "200",
             "digest": "BBB"},
            {"original": "http://example.com/x", "statuscode": "200",
             "digest": "AAA"},
            {"original": "http://example.com/y", "statuscode": "200",
             "digest": "AAA"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "digest.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-digest", path],
                                           tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # largest cluster first; member URLs comma-joined, no spaces
                self.assertEqual(
                    fh.read(),
                    "BBB 3 http://example.com/a,http://example.com/b,"
                    "http://example.com/c\n"
                    "AAA 2 http://example.com/x,http://example.com/y\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_digest_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "digest.txt")
            # the SAMPLE_CDX fixture carries no digest field at all, so
            # the bucket is empty and the dump is an empty file
            self.assertEqual(self._run(["--dump-digest", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_digest_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "digest": "DUP1"},
            {"original": "http://example.com/b", "statuscode": "200",
             "digest": "DUP1"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "digest.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-digest",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(
                first,
                "DUP1 2 http://example.com/a,http://example.com/b\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_digest_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "digest.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-digest", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_dump_largest_writes_url_and_length_rows(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/small", "statuscode": "200",
             "timestamp": "20240101000000", "length": "100"},
            {"original": "http://example.com/huge", "statuscode": "200",
             "timestamp": "20240102000000", "length": "2000"},
            {"original": "http://example.com/tie-b", "statuscode": "200",
             "timestamp": "20240103000000", "length": "500"},
            {"original": "http://example.com/tie-a", "statuscode": "200",
             "timestamp": "20240104000000", "length": "500"},
            {"original": "http://example.com/nolength", "statuscode": "200",
             "timestamp": "20240105000000"},
            {"original": "http://example.com/badlen", "statuscode": "200",
             "timestamp": "20240106000000", "length": "n/a"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "largest.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--dump-largest", path],
                                           tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # largest first; the 500 tie breaks URL-asc; the
                # length-less and non-numeric rows are skipped
                self.assertEqual(
                    fh.read(),
                    "http://example.com/huge 2000\n"
                    "http://example.com/tie-a 500\n"
                    "http://example.com/tie-b 500\n"
                    "http://example.com/small 100\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_largest_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "largest.txt")
            # the SAMPLE_CDX fixture carries no length field at all, so
            # the bucket is empty and the dump is an empty file
            self.assertEqual(self._run(["--dump-largest", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_largest_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/mid", "statuscode": "200",
             "timestamp": "20240101000000", "length": "750"},
            {"original": "http://example.com/top", "statuscode": "200",
             "timestamp": "20240102000000", "length": "4096"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "largest.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(self._run(["--json", "--dump-largest",
                                            path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(first, "http://example.com/top 4096\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_largest_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "largest.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-largest", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    def test_dump_stale_since_writes_url_and_last_seen_rows(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/old1", "statuscode": "200",
             "timestamp": "20210315120000"},
            {"original": "http://example.com/old2", "statuscode": "200",
             "timestamp": "20220601000000"},
            {"original": "http://example.com/boundary", "statuscode": "200",
             "timestamp": "20230101000000"},  # exactly at bound — NOT included
            {"original": "http://example.com/new1", "statuscode": "200",
             "timestamp": "20231005000000"},
            {"original": "http://example.com/new2", "statuscode": "200",
             "timestamp": "20240210000000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stale-since.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(
                    self._run(["--stale-since", "2023",
                               "--dump-stale-since", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                # only pre-2023 rows, oldest first; boundary row excluded
                self.assertEqual(
                    fh.read(),
                    "http://example.com/old1 20210315120000\n"
                    "http://example.com/old2 20220601000000\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_stale_since_empty_bucket_writes_empty_file(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stale-since.txt")
            # no --stale-since given, so the bucket is empty
            self.assertEqual(
                self._run(["--dump-stale-since", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")

    def test_dump_stale_since_works_alongside_json_mode(self):
        import os, tempfile
        entries = [
            {"original": "http://example.com/early", "statuscode": "200",
             "timestamp": "20210101000000"},
            {"original": "http://example.com/later", "statuscode": "200",
             "timestamp": "20220601000000"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "stale-since.txt")
            with mock.patch("waybackminer.fetch_cdx",
                            return_value=entries):
                self.assertEqual(
                    self._run(["--json", "--stale-since", "2023",
                               "--dump-stale-since", path], tmp), 0)
            with open(path, encoding="utf-8") as fh:
                first = fh.readline()
            self.assertEqual(first, "http://example.com/early 20210101000000\n")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_stale_since_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "stale-since.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--stale-since", "2023",
                                "--dump-stale-since", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_dump_unwritable_path_returns_2(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing-dir", "js.txt")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = self._run(["--dump-js", bad], tmp)
            self.assertEqual(rc, 2)
            self.assertIn("could not write", err.getvalue())


class TestExcludeHost(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://blog.example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "http://BLOG.example.com:8080/c", "statuscode": "200",
             "timestamp": "20240103000000"},
            {"original": "http://other.example.com/d", "statuscode": "200",
             "timestamp": "20240104000000"},
        ]

    def test_drops_exact_host_only(self):
        buckets = wm.analyze(self._entries(),
                             exclude_hosts=["blog.example.com"])
        self.assertEqual(buckets["all"],
                         ["http://example.com/a",
                          "http://other.example.com/d"])
        # the subdomain rollup drops the excluded host too
        self.assertNotIn("blog.example.com", buckets["subdomains"])

    def test_match_is_case_insensitive_and_port_blind(self):
        buckets = wm.analyze(self._entries(),
                             exclude_hosts=["BLOG.EXAMPLE.COM"])
        self.assertNotIn("http://blog.example.com/b", buckets["all"])
        self.assertNotIn("http://BLOG.example.com:8080/c", buckets["all"])

    def test_parse_normalizes_scheme_port_trailing_dot(self):
        self.assertEqual(wm.parse_exclude_host("https://Blog.Example.COM:8080/"),
                         "blog.example.com")
        self.assertEqual(wm.parse_exclude_host("blog.example.com."),
                         "blog.example.com")

    def test_parse_rejects_garbage(self):
        for bad in ["", "bad host", "a/b", "http://", "exa_mple.com"]:
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_exclude_host(bad)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "js.txt")
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--exclude-host", "example.com",
                              "--dump-js", path])
            self.assertEqual(rc, 0)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "")  # all SAMPLE hosts excluded

    def test_cli_invalid_host_exits_2(self):
        with self.assertRaises(SystemExit) as cm:
            wm.main(["example.com", "--exclude-host", "bad host"])
        self.assertEqual(cm.exception.code, 2)


class TestDigestClusters(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "digest": "AAA"},
            {"original": "http://example.com/b", "statuscode": "200",
             "digest": "AAA"},
            {"original": "http://example.com/c", "statuscode": "200",
             "digest": "BBB"},
            {"original": "http://example.com/d", "statuscode": "200",
             "digest": "AAA"},
            {"original": "http://example.com/e", "statuscode": "200"},
            {"original": "http://example.com/a", "statuscode": "200",
             "digest": "ZZZ"},  # dup URL: first digest wins, no extra cluster
        ]

    def test_groups_same_digest_urls(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["digest_clusters"], [
            {"digest": "AAA", "count": 3,
             "urls": ["http://example.com/a", "http://example.com/b",
                      "http://example.com/d"]}])

    def test_singletons_and_missing_digests_are_not_clusters(self):
        buckets = wm.analyze(self._entries())
        digests = [c["digest"] for c in buckets["digest_clusters"]]
        self.assertNotIn("BBB", digests)  # only one URL
        self.assertNotIn("ZZZ", digests)  # dup URL's second digest ignored

    def test_sorted_by_count_desc_then_digest(self):
        entries = [
            {"original": "http://example.com/x1", "digest": "B"},
            {"original": "http://example.com/x2", "digest": "B"},
            {"original": "http://example.com/y1", "digest": "A"},
            {"original": "http://example.com/y2", "digest": "A"},
            {"original": "http://example.com/y3", "digest": "A"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual([c["digest"] for c in buckets["digest_clusters"]],
                         ["A", "B"])

    def test_summary_shows_cluster_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("Duplicate content", out)
        self.assertIn("AAA", out)
        self.assertIn("http://example.com/b", out)

    def test_no_cluster_section_when_none(self):
        buckets = wm.analyze([{"original": "http://example.com/a",
                               "digest": "ONLY"}])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertNotIn("Duplicate content", buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_fetch_requests_digest_field(self, _):
        with mock.patch("urllib.request.urlopen",
                        wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            req = m.call_args[0][0]
            self.assertIn("digest", req.full_url)


class TestRobotsDrift(unittest.TestCase):
    ROBOTS = """
        # a comment
        User-agent: *
        Disallow: /private/
        Disallow: /tmp/*.bak$
        Allow: /private/public/
        User-agent: googlebot
        Disallow: /google-only/
        """

    def test_parse_keeps_only_wildcard_group(self):
        dis, allow = wm.parse_robots(self.ROBOTS)
        self.assertEqual(dis, ["/private/", "/tmp/*.bak$"])
        self.assertEqual(allow, ["/private/public/"])

    def test_parse_ignores_empty_disallow_and_case(self):
        dis, allow = wm.parse_robots("USER-AGENT: *\nDISALLOW:\n"
                                     "Disallow: /x/\n")
        self.assertEqual(dis, ["/x/"])
        self.assertEqual(allow, [])

    def test_matcher_prefix_wildcard_and_anchor(self):
        self.assertTrue(wm.robots_path_match("/private/secret", "/private/"))
        self.assertFalse(wm.robots_path_match("/private", "/private/"))
        self.assertTrue(wm.robots_path_match("/tmp/a.bak", "/tmp/*.bak$"))
        self.assertFalse(wm.robots_path_match("/tmp/a.bak.txt",
                                              "/tmp/*.bak$"))
        self.assertTrue(wm.robots_path_match("/search?q=x",
                                             "/search?q=x"))

    def test_longest_match_wins_and_allow_wins_ties(self):
        blocked, pattern = wm.robots_disallowed(
            "/private/public/page", ["/private/"], ["/private/public/"])
        self.assertFalse(blocked)  # longer Allow overrides
        blocked, pattern = wm.robots_disallowed(
            "/private/secret", ["/private/"], ["/private/"])
        self.assertFalse(blocked)  # tie goes to Allow
        blocked, pattern = wm.robots_disallowed(
            "/private/secret", ["/private/"], [])
        self.assertTrue(blocked)
        self.assertEqual(pattern, "/private/")

    def test_analyze_drift_bucket(self):
        entries = [
            {"original": "http://example.com/private/secret"},
            {"original": "http://example.com/private/public/page"},
            {"original": "http://example.com/public"},
            {"original": "http://example.com/tmp/a.bak"},
        ]
        buckets = wm.analyze(entries,
                             robots_disallow=["/private/", "/tmp/*.bak$"],
                             robots_allow=["/private/public/"])
        self.assertEqual(buckets["robots_drift"], [
            {"url": "http://example.com/private/secret",
             "pattern": "/private/"},
            {"url": "http://example.com/tmp/a.bak",
             "pattern": "/tmp/*.bak$"}])

    def test_no_patterns_means_no_drift(self):
        buckets = wm.analyze([{"original": "http://example.com/a"}])
        self.assertEqual(buckets["robots_drift"], [])

    def test_summary_shows_drift_section(self):
        buckets = wm.analyze(
            [{"original": "http://example.com/private/secret"}],
            robots_disallow=["/private/"])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertIn("Now disallowed by robots.txt", buf.getvalue())
        self.assertIn("/private/secret", buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        with mock.patch("waybackminer.fetch_robots_disallow",
                        return_value=(["/private/"], [])):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--robots-drift"])
        self.assertEqual(rc, 0)
        # SAMPLE rows carry no /private/ path, so only the section
        # absence is asserted here; the analyze test covers the rows
        self.assertNotIn("Now disallowed", buf.getvalue())

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_robots_failure_warns_and_continues(self, _):
        with mock.patch("waybackminer.fetch_robots_disallow",
                        side_effect=RuntimeError("boom")):
            buf, err = io.StringIO(), io.StringIO()
            with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", err):
                rc = wm.main(["example.com", "--robots-drift"])
        self.assertEqual(rc, 0)
        self.assertIn("could not fetch robots.txt", err.getvalue())


class TestExcludePath(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/admin/dashboard",
             "statuscode": "200"},
            {"original": "http://example.com/administrator",
             "statuscode": "200"},
            {"original": "http://example.com/admin/?x=1",
             "statuscode": "200"},
            {"original": "http://example.com/Admin/page",
             "statuscode": "200"},
            {"original": "http://example.com/public/page",
             "statuscode": "200"},
            {"original": "http://example.com/", "statuscode": "200"},
        ]

    def test_drops_prefixed_paths(self):
        buckets = wm.analyze(self._entries(), exclude_paths=["/admin/"])
        self.assertEqual(buckets["all"], [
            "http://example.com/",
            "http://example.com/Admin/page",
            "http://example.com/administrator",
            "http://example.com/public/page"])

    def test_prefix_match_is_literal(self):
        # '/admin' is a literal prefix, so it also matches '/administrator'
        buckets = wm.analyze(self._entries(), exclude_paths=["/admin"])
        self.assertNotIn("http://example.com/administrator",
                         buckets["all"])
        self.assertNotIn("http://example.com/admin/dashboard",
                         buckets["all"])

    def test_query_string_ignored_for_matching(self):
        buckets = wm.analyze(self._entries(), exclude_paths=["/admin/"])
        self.assertNotIn("http://example.com/admin/?x=1", buckets["all"])

    def test_match_is_case_sensitive(self):
        buckets = wm.analyze(self._entries(), exclude_paths=["/admin/"])
        self.assertIn("http://example.com/Admin/page", buckets["all"])

    def test_multiple_prefixes_union(self):
        buckets = wm.analyze(self._entries(),
                             exclude_paths=["/admin/", "/public/"])
        self.assertEqual(buckets["all"], [
            "http://example.com/",
            "http://example.com/Admin/page",
            "http://example.com/administrator"])

    def test_none_changes_nothing(self):
        buckets = wm.analyze(self._entries(), exclude_paths=None)
        self.assertEqual(len(buckets["all"]), 6)

    def test_parse_accepts_path_prefix_unchanged(self):
        self.assertEqual(wm.parse_exclude_path("/admin/"), "/admin/")

    def test_parse_rejects_garbage(self):
        for bad in ("", "   ", "admin", "admin/", "/ad min/"):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_exclude_path(bad)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--exclude-path", "/app.js",
                          "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "")

    def test_cli_invalid_prefix_exits_2(self):
        with self.assertRaises(SystemExit) as cm:
            wm.main(["example.com", "--exclude-path", "admin"])
        self.assertEqual(cm.exception.code, 2)


class TestDepthBounds(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/", "statuscode": "200"},
            {"original": "http://example.com/a", "statuscode": "200"},
            {"original": "http://example.com/a/b", "statuscode": "200"},
            {"original": "http://example.com/a/b/c", "statuscode": "200"},
            {"original": "http://example.com/a/b/", "statuscode": "200"},
        ]

    def test_min_depth_keeps_deep_only(self):
        buckets = wm.analyze(self._entries(), min_depth=2)
        self.assertEqual(buckets["all"], [
            "http://example.com/a/b",
            "http://example.com/a/b/",
            "http://example.com/a/b/c"])

    def test_max_depth_keeps_shallow_only(self):
        buckets = wm.analyze(self._entries(), max_depth=1)
        self.assertEqual(buckets["all"], [
            "http://example.com/",
            "http://example.com/a"])

    def test_range_bounds_inclusive(self):
        buckets = wm.analyze(self._entries(), min_depth=1, max_depth=2)
        self.assertEqual(buckets["all"], [
            "http://example.com/a",
            "http://example.com/a/b",
            "http://example.com/a/b/"])

    def test_bounds_filter_rollups_too(self):
        buckets = wm.analyze(self._entries(), min_depth=3)
        self.assertEqual(buckets["depths"], {3: 1})
        self.assertEqual(buckets["all"],
                         ["http://example.com/a/b/c"])

    def test_trailing_slash_does_not_add_depth(self):
        buckets = wm.analyze(self._entries(), min_depth=2, max_depth=2)
        self.assertIn("http://example.com/a/b/", buckets["all"])

    def test_parse_rejects_negative_and_non_numeric(self):
        for bad in ("-1", "abc", "1.5", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_depth_bound(bad)

    def test_cli_min_greater_than_max_exits_2(self):
        with self.assertRaises(SystemExit) as cm:
            wm.main(["example.com", "--min-depth", "3",
                     "--max-depth", "1"])
        self.assertEqual(cm.exception.code, 2)

    def test_cli_negative_depth_exits_2(self):
        with self.assertRaises(SystemExit) as cm:
            wm.main(["example.com", "--min-depth", "-1"])
        self.assertEqual(cm.exception.code, 2)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--min-depth", "1", "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(),
                         "http://example.com/app.js")


class TestSharedPaths(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/app/login", "statuscode": "200"},
            {"original": "http://staging.example.com/app/login",
             "statuscode": "200"},
            {"original": "http://example.com/app/login?next=/home",
             "statuscode": "200"},
            {"original": "http://EXAMPLE.com/app/login", "statuscode": "200"},
            {"original": "http://example.com/only-here", "statuscode": "200"},
            {"original": "http://blog.example.com/only-here",
             "statuscode": "200"},
            {"original": "http://example.com/solo", "statuscode": "200"},
        ]

    def test_same_path_across_hosts_grouped(self):
        buckets = wm.analyze(self._entries())
        shared = {r["path"]: r for r in buckets["shared_paths"]}
        self.assertEqual(shared["/app/login"]["hosts"],
                         ["example.com", "staging.example.com"])
        self.assertEqual(shared["/app/login"]["host_count"], 2)
        self.assertIn("http://example.com/app/login?next=/home",
                      shared["/app/login"]["urls"])

    def test_host_case_does_not_create_extra_host(self):
        buckets = wm.analyze(self._entries())
        row = [r for r in buckets["shared_paths"]
               if r["path"] == "/app/login"][0]
        self.assertNotIn("EXAMPLE.com", row["hosts"])

    def test_single_host_path_not_shared(self):
        buckets = wm.analyze(self._entries())
        paths = [r["path"] for r in buckets["shared_paths"]]
        self.assertNotIn("/solo", paths)

    def test_sorted_by_host_count_then_path(self):
        entries = [
            {"original": "http://a.example.com/x", "statuscode": "200"},
            {"original": "http://b.example.com/x", "statuscode": "200"},
            {"original": "http://c.example.com/x", "statuscode": "200"},
            {"original": "http://a.example.com/y", "statuscode": "200"},
            {"original": "http://b.example.com/y", "statuscode": "200"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual([r["path"] for r in buckets["shared_paths"]],
                         ["/x", "/y"])

    def test_json_carries_shared_paths(self):
        buckets = wm.analyze(self._entries())
        data = json.loads(wm.render_json(buckets))
        self.assertIn("/only-here",
                      [r["path"] for r in data["shared_paths"]])

    def test_summary_shows_shared_paths_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertIn("Shared paths", buf.getvalue())
        self.assertIn("/app/login", buf.getvalue())


class TestCanonicalPaths(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/search?q=a", "statuscode": "200"},
            {"original": "http://example.com/search?q=b", "statuscode": "200"},
            {"original": "http://example.com/search?q=a&page=2",
             "statuscode": "200"},
            {"original": "http://example.com/search", "statuscode": "200"},
            {"original": "http://EXAMPLE.com/search?q=c", "statuscode": "200"},
            {"original": "http://example.com/search#frag", "statuscode": "200"},
            {"original": "http://example.com/SEARCH?q=a", "statuscode": "200"},
            {"original": "http://example.com/solo", "statuscode": "200"},
        ]

    def test_query_variants_group_under_one_base(self):
        buckets = wm.analyze(self._entries())
        groups = {r["base"]: r for r in buckets["canonical_paths"]}
        row = groups["http://example.com/search"]
        self.assertEqual(row["variants"], 6)
        self.assertEqual(row["urls"], [
            "http://EXAMPLE.com/search?q=c",
            "http://example.com/search",
            "http://example.com/search#frag",
            "http://example.com/search?q=a",
            "http://example.com/search?q=a&page=2",
            "http://example.com/search?q=b"])

    def test_host_case_does_not_split_a_group(self):
        buckets = wm.analyze(self._entries())
        bases = [r["base"] for r in buckets["canonical_paths"]]
        self.assertNotIn("http://EXAMPLE.com/search", bases)

    def test_path_case_does_split_a_group(self):
        buckets = wm.analyze(self._entries())
        bases = [r["base"] for r in buckets["canonical_paths"]]
        self.assertNotIn("http://example.com/SEARCH", bases)

    def test_single_variant_base_is_not_a_cluster(self):
        buckets = wm.analyze(self._entries())
        bases = [r["base"] for r in buckets["canonical_paths"]]
        self.assertNotIn("http://example.com/solo", bases)

    def test_sorted_by_variant_count_then_base(self):
        entries = [
            {"original": "http://example.com/a?x=1", "statuscode": "200"},
            {"original": "http://example.com/a?x=2", "statuscode": "200"},
            {"original": "http://example.com/b?x=1", "statuscode": "200"},
            {"original": "http://example.com/b?x=2", "statuscode": "200"},
            {"original": "http://example.com/b?x=3", "statuscode": "200"},
        ]
        buckets = wm.analyze(entries)
        self.assertEqual([r["base"] for r in buckets["canonical_paths"]],
                         ["http://example.com/b", "http://example.com/a"])

    def test_filtered_urls_do_not_form_clusters(self):
        # --exclude-path /search drops the query variants before
        # bucketing, so no canonical group survives the filter
        buckets = wm.analyze(self._entries(), exclude_paths=["/search"])
        self.assertEqual(buckets["canonical_paths"], [])

    def test_json_carries_canonical_paths(self):
        buckets = wm.analyze(self._entries())
        data = json.loads(wm.render_json(buckets))
        row = [r for r in data["canonical_paths"]
               if r["base"] == "http://example.com/search"][0]
        self.assertEqual(row["variants"], 6)

    def test_summary_shows_canonical_paths_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("Canonical paths", out)
        self.assertIn("http://example.com/search", out)


class TestSchemeRollup(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200"},
            {"original": "https://example.com/b", "statuscode": "200"},
            {"original": "HTTPS://example.com/c", "statuscode": "200"},
            {"original": "http://example.com/a", "statuscode": "200"},
            # dup URL: counted once
            {"original": "example.com/noscheme", "statuscode": "200"},
        ]

    def test_scheme_bucket_counts_deduped_urls(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["schemes"],
                         {"https": 2, "http": 1, "?": 1})

    def test_scheme_sorted_by_count_desc_then_name(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(list(buckets["schemes"]),
                         ["https", "?", "http"])

    def test_summary_shows_schemes_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Schemes", out)
        self.assertIn("https", out)

    def test_json_includes_schemes(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["schemes"]["https"], 2)


class TestLargestCaptures(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/small", "statuscode": "200",
             "length": "100"},
            {"original": "http://example.com/big", "statuscode": "200",
             "length": "99999"},
            {"original": "http://example.com/mid", "statuscode": "200",
             "length": "5000"},
            {"original": "http://example.com/unknown", "statuscode": "200",
             "length": "-"},
            {"original": "http://example.com/nolength", "statuscode": "200"},
            {"original": "http://example.com/big", "statuscode": "200",
             "length": "1"},  # dup URL: first length wins
        ]

    def test_sorted_by_length_desc(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual([(r["url"], r["length"])
                          for r in buckets["largest_captures"]],
                         [("http://example.com/big", 99999),
                          ("http://example.com/mid", 5000),
                          ("http://example.com/small", 100)])

    def test_unknown_and_missing_lengths_skipped(self):
        buckets = wm.analyze(self._entries())
        urls = [r["url"] for r in buckets["largest_captures"]]
        self.assertNotIn("http://example.com/unknown", urls)
        self.assertNotIn("http://example.com/nolength", urls)

    def test_top_ten_cap_and_url_tiebreak(self):
        entries = [{"original": f"http://example.com/f{i:02d}",
                    "statuscode": "200", "length": "1000"}
                   for i in range(12)]
        buckets = wm.analyze(entries)
        self.assertEqual(len(buckets["largest_captures"]), 10)
        self.assertEqual(buckets["largest_captures"][0]["url"],
                         "http://example.com/f00")

    def test_summary_shows_largest_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("Largest captures", out)
        self.assertIn("http://example.com/big", out)

    def test_json_carries_largest_captures(self):
        buckets = wm.analyze(self._entries())
        data = json.loads(wm.render_json(buckets))
        self.assertEqual(data["largest_captures"][0],
                         {"url": "http://example.com/big",
                          "length": 99999})

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_fetch_requests_length_field(self, _):
        with mock.patch("urllib.request.urlopen",
                        wraps=_fake_urlopen) as m:
            wm.fetch_cdx("example.com")
            req = m.call_args[0][0]
            self.assertIn("length", req.full_url)


class TestLongestUrls(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/short", "statuscode": "200"},
            {"original": "http://example.com/a/very/long/path?x=1&y=2&z=3",
             "statuscode": "200"},
            {"original": "http://example.com/medium-length-path",
             "statuscode": "200"},
            {"original": "http://example.com/a/very/long/path?x=1&y=2&z=3",
             "statuscode": "200"},  # dup URL: counted once
        ]

    def test_sorted_by_length_desc(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual([(r["url"], r["length"])
                          for r in buckets["longest_urls"]],
                         [("http://example.com/a/very/long/path?x=1&y=2&z=3",
                           47),
                          ("http://example.com/medium-length-path", 37),
                          ("http://example.com/short", 24)])

    def test_top_ten_cap_and_url_tiebreak(self):
        entries = [{"original": f"http://example.com/f{i:02d}",
                    "statuscode": "200"}
                   for i in range(12)]
        buckets = wm.analyze(entries)
        self.assertEqual(len(buckets["longest_urls"]), 10)
        self.assertEqual(buckets["longest_urls"][0]["url"],
                         "http://example.com/f00")

    def test_summary_shows_longest_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("Longest URLs", out)
        self.assertIn("http://example.com/a/very/long/path?x=1&y=2&z=3",
                      out)

    def test_json_carries_longest_urls(self):
        buckets = wm.analyze(self._entries())
        data = json.loads(wm.render_json(buckets))
        self.assertEqual(data["longest_urls"][0],
                         {"url": "http://example.com/a/very/long/path"
                                 "?x=1&y=2&z=3",
                          "length": 47})


class TestMostCaptured(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240103000000"},  # dup: 2nd capture of /a
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240104000000"},  # dup: 3rd capture of /a
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240105000000"},  # dup: 2nd capture of /b
            {"original": "http://example.com/c", "statuscode": "200",
             "timestamp": "20240106000000"},
        ]

    def test_counts_rows_per_url_sorted_by_count_desc(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["most_captured"],
                         [{"url": "http://example.com/a", "captures": 3},
                          {"url": "http://example.com/b", "captures": 2},
                          {"url": "http://example.com/c", "captures": 1}])

    def test_url_tiebreak_and_top_ten_cap(self):
        entries = [{"original": f"http://example.com/f{i:02d}",
                    "statuscode": "200", "timestamp": "20240101000000"}
                   for i in range(12)]
        entries.append({"original": "http://example.com/f00",
                        "statuscode": "200", "timestamp": "20240102000000"})
        buckets = wm.analyze(entries)
        self.assertEqual(len(buckets["most_captured"]), 10)
        self.assertEqual(buckets["most_captured"][0],
                         {"url": "http://example.com/f00", "captures": 2})
        # the other nine shown all have 1 capture, URL asc as tiebreak
        self.assertEqual(buckets["most_captured"][1]["url"],
                         "http://example.com/f01")

    def test_summary_shows_section_only_when_a_url_was_recaptured(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("Most-captured URLs", out)
        self.assertIn("3  http://example.com/a", out)
        once = wm.analyze([{"original": "http://example.com/a",
                            "statuscode": "200"},
                           {"original": "http://example.com/b",
                            "statuscode": "200"}])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(once)
        self.assertNotIn("Most-captured URLs", buf.getvalue())

    def test_json_carries_most_captured(self):
        buckets = wm.analyze(self._entries())
        data = json.loads(wm.render_json(buckets))
        self.assertEqual(data["most_captured"][0],
                         {"url": "http://example.com/a", "captures": 3})


class TestSnapshotLinks(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/page", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/page", "statuscode": "200",
             "timestamp": "20240601000000"},  # dup: newest capture wins
            {"original": "http://example.com/nodate", "statuscode": "200"},
            {"original": "http://example.com/app.js", "statuscode": "200",
             "mimetype": "application/javascript",
             "timestamp": "20240202000000"},
        ]

    def test_snapshot_url_with_timestamp(self):
        self.assertEqual(
            wm.snapshot_url("http://example.com/page", "20240601000000"),
            "https://web.archive.org/web/20240601000000/http://example.com/page")

    def test_snapshot_url_without_timestamp_redirects_to_newest(self):
        self.assertEqual(
            wm.snapshot_url("http://example.com/page"),
            "https://web.archive.org/web/http://example.com/page")

    def test_mode_prints_newest_capture_links(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets, snapshot_links=True)
        self.assertEqual(buf.getvalue().splitlines(), [
            "https://web.archive.org/web/20240202000000/http://example.com/app.js",
            "https://web.archive.org/web/http://example.com/nodate",
            "https://web.archive.org/web/20240601000000/http://example.com/page",
        ])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_mode_conflicts_with_json(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--snapshot-links", "--json"])
        self.assertEqual(cm.exception.code, 2)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_output_writes_snapshot_links(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "snaps.txt")
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--snapshot-links",
                              "-o", path])
            self.assertEqual(rc, 0)
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            # SAMPLE_CDX dedupes to 5 URLs; each line is a snapshot link
            self.assertEqual(len(lines), 5)
            self.assertTrue(all(
                l.startswith("https://web.archive.org/web/") for l in lines))
            self.assertIn(
                "https://web.archive.org/web/20240105000000/http://example.com/app.js",
                lines)


class TestExtensionRollup(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a.php", "statuscode": "200"},
            {"original": "http://example.com/b.php", "statuscode": "200"},
            {"original": "http://example.com/c.js", "statuscode": "200"},
            {"original": "http://example.com/d", "statuscode": "200"},
            {"original": "http://example.com/e", "statuscode": "200"},
            {"original": "http://example.com/f.PHP", "statuscode": "200"},
            {"original": "http://example.com/a.php", "statuscode": "200"},
        ]

    def test_extension_bucket_counts_deduped_urls(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["extensions"],
                         {".php": 3, "?": 2, ".js": 1})

    def test_extension_sorted_by_count_desc_then_name(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(list(buckets["extensions"]),
                         [".php", "?", ".js"])

    def test_extensionless_urls_land_under_question_mark(self):
        buckets = wm.analyze([
            {"original": "http://example.com/noext", "statuscode": "200"},
            {"original": "http://example.com/dir/", "statuscode": "200"},
        ])
        self.assertEqual(buckets["extensions"], {"?": 2})

    def test_rollup_follows_ext_filter(self):
        buckets = wm.analyze(self._entries(), include_exts=[".php"])
        self.assertEqual(buckets["extensions"], {".php": 3})

    def test_summary_shows_extensions_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Extensions", out)
        self.assertIn(".php", out)

    def test_json_includes_extensions(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["extensions"][".php"], 3)

class TestResponseSizeBands(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/tiny", "statuscode": "200",
             "length": "512"},
            {"original": "http://example.com/small", "statuscode": "200",
             "length": "50000"},
            {"original": "http://example.com/medium", "statuscode": "200",
             "length": "500000"},
            {"original": "http://example.com/huge", "statuscode": "200",
             "length": "5000000"},
            {"original": "http://example.com/unknown", "statuscode": "200",
             "length": "-"},
            {"original": "http://example.com/tiny", "statuscode": "200",
             "length": "9999999"},
        ]

    def test_bands_count_deduped_urls_in_band_order(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["size_bands"],
                         {"<10KB": 1, "10-100KB": 1, "100KB-1MB": 1,
                          ">1MB": 1, "?": 1})
        self.assertEqual(list(buckets["size_bands"]),
                         ["<10KB", "10-100KB", "100KB-1MB", ">1MB", "?"])

    def test_band_boundaries_are_lower_bound_inclusive(self):
        buckets = wm.analyze([
            {"original": "http://example.com/a", "length": "10239"},
            {"original": "http://example.com/b", "length": "10240"},
            {"original": "http://example.com/c", "length": "102399"},
            {"original": "http://example.com/d", "length": "102400"},
            {"original": "http://example.com/e", "length": "1048575"},
            {"original": "http://example.com/f", "length": "1048576"},
        ])
        self.assertEqual(buckets["size_bands"],
                         {"<10KB": 1, "10-100KB": 2, "100KB-1MB": 2,
                          ">1MB": 1})

    def test_duplicate_capture_keeps_first_length(self):
        # the dup row above carries a huge length, but the URL stays <10KB
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["size_bands"]["<10KB"], 1)
        self.assertEqual(buckets["size_bands"][">1MB"], 1)

    def test_empty_bands_are_omitted(self):
        buckets = wm.analyze([
            {"original": "http://example.com/a", "length": "100"},
        ])
        self.assertEqual(buckets["size_bands"], {"<10KB": 1})

    def test_summary_shows_response_sizes_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Response sizes", out)
        self.assertIn(">1MB", out)

    def test_json_includes_size_bands(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["size_bands"]["10-100KB"], 1)


class TestResponseSizePercentiles(unittest.TestCase):
    def _entries(self, lengths):
        entries = []
        for i, length in enumerate(lengths):
            entries.append({
                "original": f"http://example.com/{i}",
                "statuscode": "200",
                "length": str(length) if length is not None else "-",
            })
        return entries

    def test_median_and_p90_even_count(self):
        # 10 lengths 100..1000: median rank ceil(0.5*10)=5 -> 500,
        # p90 rank ceil(0.9*10)=9 -> 900 (nearest-rank, lower middle)
        buckets = wm.analyze(self._entries(
            [i * 100 for i in range(1, 11)]))
        self.assertEqual(buckets["size_percentiles"],
                         {"median": 500, "p90": 900, "count": 10})

    def test_odd_count(self):
        # 3 lengths: median rank ceil(1.5)=2 -> 200, p90 ceil(2.7)=3 -> 300
        buckets = wm.analyze(self._entries([100, 200, 300]))
        self.assertEqual(buckets["size_percentiles"],
                         {"median": 200, "p90": 300, "count": 3})

    def test_single_length(self):
        buckets = wm.analyze(self._entries([1234]))
        self.assertEqual(buckets["size_percentiles"],
                         {"median": 1234, "p90": 1234, "count": 1})

    def test_no_usable_lengths_is_empty(self):
        buckets = wm.analyze(self._entries([None, None]))
        self.assertEqual(buckets["size_percentiles"], {})

    def test_duplicate_capture_keeps_first_length(self):
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "length": "100"},
            {"original": "http://example.com/a", "statuscode": "200",
             "length": "9999"},  # dup row must not move the percentiles
        ]
        buckets = wm.analyze(entries)
        self.assertEqual(buckets["size_percentiles"],
                         {"median": 100, "p90": 100, "count": 1})

    def test_json_includes_size_percentiles(self):
        # 2 lengths: median rank ceil(1)=1 -> 100, p90 ceil(1.8)=2 -> 200
        buckets = wm.analyze(self._entries([100, 200]))
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["size_percentiles"],
                         {"median": 100, "p90": 200, "count": 2})

    def test_summary_shows_percentiles_line(self):
        buckets = wm.analyze(self._entries(
            [i * 100 for i in range(1, 11)]))
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertIn("median 500 bytes, p90 900 bytes "
                      "(n=10 with a recorded length)", buf.getvalue())

    def test_summary_hides_percentiles_line_without_lengths(self):
        buckets = wm.analyze(self._entries([None, None]))
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Response sizes", out)
        self.assertNotIn("median", out)

class TestFirstSegmentRollup(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/blog/post-1", "statuscode": "200"},
            {"original": "http://example.com/blog/post-2", "statuscode": "200"},
            {"original": "http://example.com/blog/", "statuscode": "200"},
            {"original": "http://example.com/admin/login", "statuscode": "200"},
            {"original": "http://example.com/shop/item?x=1", "statuscode": "200"},
            {"original": "http://example.com", "statuscode": "200"},
            {"original": "http://example.com/", "statuscode": "200"},
            {"original": "http://example.com/blog/post-1", "statuscode": "200"},
        ]

    def test_segments_count_deduped_urls(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["first_segments"],
                         {"blog": 3, "?": 2, "admin": 1, "shop": 1})

    def test_segments_sorted_by_count_desc_then_name(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(list(buckets["first_segments"]),
                         ["blog", "?", "admin", "shop"])

    def test_bare_host_and_root_land_under_question_mark(self):
        buckets = wm.analyze([
            {"original": "http://example.com", "statuscode": "200"},
            {"original": "http://example.com/", "statuscode": "200"},
        ])
        self.assertEqual(buckets["first_segments"], {"?": 2})

    def test_case_is_preserved(self):
        buckets = wm.analyze([
            {"original": "http://example.com/Blog/a", "statuscode": "200"},
            {"original": "http://example.com/blog/b", "statuscode": "200"},
        ])
        self.assertEqual(buckets["first_segments"],
                         {"Blog": 1, "blog": 1})

    def test_rollup_follows_ext_filter(self):
        buckets = wm.analyze(self._entries(), include_exts=[".php"])
        self.assertEqual(buckets["first_segments"], {})

    def test_summary_shows_first_segments_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] First path segments", out)
        self.assertIn("/blog", out)

    def test_json_includes_first_segments(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["first_segments"]["blog"], 3)


class TestMinCaptures(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240103000000"},  # dup: 2nd capture of /a
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240104000000"},  # dup: 3rd capture of /a
            {"original": "http://example.com/b", "statuscode": "200",
             "timestamp": "20240105000000"},  # dup: 2nd capture of /b
            {"original": "http://example.com/c", "statuscode": "200",
             "timestamp": "20240106000000"},
        ]

    def test_keeps_only_urls_captured_enough_times(self):
        buckets = wm.analyze(self._entries(), min_captures=2)
        self.assertEqual(buckets["all"], [
            "http://example.com/a",
            "http://example.com/b"])

    def test_threshold_three_keeps_only_most_captured(self):
        buckets = wm.analyze(self._entries(), min_captures=3)
        self.assertEqual(buckets["all"], ["http://example.com/a"])

    def test_threshold_one_keeps_everything(self):
        buckets = wm.analyze(self._entries(), min_captures=1)
        self.assertEqual(buckets["all"], [
            "http://example.com/a",
            "http://example.com/b",
            "http://example.com/c"])

    def test_threshold_above_max_count_keeps_nothing(self):
        buckets = wm.analyze(self._entries(), min_captures=4)
        self.assertEqual(buckets["all"], [])

    def test_rollups_and_most_captured_follow_the_filter(self):
        buckets = wm.analyze(self._entries(), min_captures=2)
        self.assertEqual(buckets["most_captured"],
                         [{"url": "http://example.com/a", "captures": 3},
                          {"url": "http://example.com/b", "captures": 2}])
        self.assertEqual(buckets["depths"], {1: 2})
        self.assertEqual(buckets["timeline"],
                         {"http://example.com/a":
                          {"first_seen": "20240101000000",
                           "last_seen": "20240104000000"},
                          "http://example.com/b":
                          {"first_seen": "20240102000000",
                           "last_seen": "20240105000000"}})

    def test_filtered_rows_do_not_count_toward_the_threshold(self):
        # /a has 3 rows, but one is under the excluded host, so only 2
        # count — a threshold of 3 must drop it
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "http://blog.example.com/a", "statuscode": "200",
             "timestamp": "20240103000000"},
        ]
        buckets = wm.analyze(entries, min_captures=3,
                             exclude_hosts=["blog.example.com"])
        self.assertEqual(buckets["all"], [])

    def test_parse_rejects_zero_negative_and_non_numeric(self):
        for bad in ("0", "-1", "abc", "1.5", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_min_captures(bad)

    def test_parse_accepts_positive_int(self):
        self.assertEqual(wm.parse_min_captures("3"), 3)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        # SAMPLE_CDX: app.js is the only URL with 2 rows
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--min-captures", "2",
                          "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(),
                         "http://example.com/app.js")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_zero(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--min-captures", "0"])
        self.assertEqual(cm.exception.code, 2)


class TestTimelineOnly(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/page", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://example.com/page", "statuscode": "200",
             "timestamp": "20240601000000"},  # dup: newest capture wins
            {"original": "http://example.com/nodate", "statuscode": "200"},
            {"original": "http://example.com/app.js", "statuscode": "200",
             "mimetype": "application/javascript",
             "timestamp": "20240202000000"},
        ]

    def test_mode_prints_url_first_last_rows_sorted_by_url(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets, timeline_only=True)
        self.assertEqual(buf.getvalue().splitlines(), [
            "http://example.com/app.js 20240202000000 20240202000000",
            "http://example.com/nodate",
            "http://example.com/page 20240101000000 20240601000000",
        ])

    def test_single_capture_shows_same_first_and_last(self):
        buckets = wm.analyze([{"original": "http://example.com/a",
                               "statuscode": "200",
                               "timestamp": "20240101000000"}])
        self.assertEqual(wm.render_timeline_rows(buckets),
                         ["http://example.com/a 20240101000000 20240101000000"])

    def test_dateless_url_is_just_the_url(self):
        buckets = wm.analyze([{"original": "http://example.com/a",
                               "statuscode": "200"}])
        self.assertEqual(wm.render_timeline_rows(buckets),
                         ["http://example.com/a"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_mode_conflicts_with_json(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--timeline-only", "--json"])
        self.assertEqual(cm.exception.code, 2)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--timeline-only"])
        self.assertEqual(rc, 0)
        # SAMPLE_CDX dedupes to 5 URLs; app.js was captured twice
        self.assertEqual(buf.getvalue().splitlines(), [
            "http://example.com/ 20240101000000 20240101000000",
            "http://example.com/app.js 20240102000000 20240105000000",
            "http://example.com/backup.sql 20240104000000 20240104000000",
            "http://example.com/old.bak 20240106000000 20240106000000",
            "http://example.com/search?q=test 20240103000000 20240103000000",
        ])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_output_writes_timeline_rows(self, _):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "timeline.txt")
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = wm.main(["example.com", "--timeline-only",
                              "-o", path])
            self.assertEqual(rc, 0)
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            self.assertEqual(len(lines), 5)
            self.assertIn(
                "http://example.com/app.js 20240102000000 20240105000000",
                lines)


class TestParamFreqRollup(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/search?q=test", "statuscode": "200"},
            {"original": "http://example.com/search?q=other&page=2",
             "statuscode": "200"},
            {"original": "http://example.com/list?page=1&lang=en",
             "statuscode": "200"},
            {"original": "http://example.com/about", "statuscode": "200"},
            {"original": "http://example.com/search?q=test", "statuscode": "200"},
        ]

    def test_counts_deduped_urls_per_param_name(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["param_freq"],
                         {"q": 2, "page": 2, "lang": 1})

    def test_sorted_by_count_desc_then_name(self):
        buckets = wm.analyze(self._entries())
        self.assertEqual(list(buckets["param_freq"]),
                         ["page", "q", "lang"])

    def test_repeated_param_in_one_url_counts_once(self):
        buckets = wm.analyze([
            {"original": "http://example.com/a?id=1&id=2", "statuscode": "200"},
        ])
        self.assertEqual(buckets["param_freq"], {"id": 1})

    def test_duplicate_capture_does_not_recount(self):
        # the /search?q=test row appears twice (a re-capture), but the
        # URL is deduped, so "q" counts 2 URLs, not 3 rows
        buckets = wm.analyze(self._entries())
        self.assertEqual(buckets["param_freq"]["q"], 2)

    def test_empty_when_no_params(self):
        buckets = wm.analyze([
            {"original": "http://example.com/about", "statuscode": "200"},
        ])
        self.assertEqual(buckets["param_freq"], {})

    def test_rollup_follows_ext_filter(self):
        buckets = wm.analyze(self._entries(), include_exts=[".php"])
        self.assertEqual(buckets["param_freq"], {})

    def test_summary_shows_param_freq_section(self):
        buckets = wm.analyze(self._entries())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        out = buf.getvalue()
        self.assertIn("[=] Parameter names", out)
        self.assertIn("q", out)

    def test_summary_hides_section_when_empty(self):
        buckets = wm.analyze([
            {"original": "http://example.com/about", "statuscode": "200"},
        ])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            wm.print_report(buckets)
        self.assertNotIn("[=] Parameter names", buf.getvalue())

    def test_json_includes_param_freq(self):
        buckets = wm.analyze(self._entries())
        parsed = json.loads(wm.render_json(buckets))
        self.assertEqual(parsed["param_freq"]["q"], 2)


class TestOnlyHost(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://blog.example.com/b", "statuscode": "200",
             "timestamp": "20240102000000"},
            {"original": "https://blog.example.com/c", "statuscode": "200",
             "timestamp": "20240103000000"},
            {"original": "http://example.com:8080/d", "statuscode": "200",
             "timestamp": "20240104000000"},
            {"original": "example.com/schemeless", "statuscode": "200",
             "timestamp": "20240105000000"},
        ]

    def test_keeps_only_named_host(self):
        buckets = wm.analyze(self._entries(), only_host="blog.example.com")
        self.assertEqual(buckets["all"], [
            "http://blog.example.com/b",
            "https://blog.example.com/c"])

    def test_match_is_case_insensitive(self):
        buckets = wm.analyze(self._entries(), only_host="BLOG.EXAMPLE.COM")
        self.assertEqual(buckets["all"], [
            "http://blog.example.com/b",
            "https://blog.example.com/c"])

    def test_port_is_ignored(self):
        buckets = wm.analyze(self._entries(), only_host="example.com")
        self.assertIn("http://example.com:8080/d", buckets["all"])

    def test_sibling_subdomains_are_dropped(self):
        buckets = wm.analyze(self._entries(), only_host="example.com")
        self.assertNotIn("http://blog.example.com/b", buckets["all"])

    def test_hostless_entries_are_dropped_when_filtered(self):
        # a hostless URL has no host to match, so it is dropped under
        # the filter — but kept with no filter
        self.assertIn("example.com/schemeless",
                      wm.analyze(self._entries())["all"])
        self.assertNotIn("example.com/schemeless",
                         wm.analyze(self._entries(),
                                    only_host="example.com")["all"])

    def test_rollups_follow_the_filter(self):
        buckets = wm.analyze(self._entries(), only_host="blog.example.com")
        self.assertEqual(buckets["subdomains"], {"blog.example.com": 2})
        self.assertEqual(buckets["schemes"], {"http": 1, "https": 1})
        self.assertEqual(buckets["depths"], {1: 2})

    def test_filtered_rows_do_not_count_toward_min_captures(self):
        # /a has 2 rows, but one is on blog.example.com, so with
        # --only-host example.com only 1 counts — a threshold of 2
        # must drop it
        entries = [
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240101000000"},
            {"original": "http://blog.example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},
        ]
        buckets = wm.analyze(entries, min_captures=2,
                             only_host="example.com")
        self.assertEqual(buckets["all"], [])

    def test_parse_normalizes_like_exclude_host(self):
        self.assertEqual(wm.parse_only_host("blog.example.com"),
                         "blog.example.com")
        self.assertEqual(wm.parse_only_host("BLOG.Example.COM."),
                         "blog.example.com")
        self.assertEqual(wm.parse_only_host("https://blog.example.com:8080/x"),
                         "blog.example.com")

    def test_parse_rejects_bad_hosts(self):
        for bad in ("", "not a host", "blog.example.com/path", "exa mple.com"):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_only_host(bad)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        # SAMPLE_CDX rows are all example.com, so --only-host
        # example.com keeps everything and other.com keeps nothing
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--only-host", "other.com",
                          "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "")
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--only-host", "example.com",
                          "--js-only"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(),
                         "http://example.com/app.js")

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_bad_hosts(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--only-host", "not a host"])
        self.assertEqual(cm.exception.code, 2)


class TestMinLength(unittest.TestCase):
    def _entries(self):
        return [
            {"original": "http://example.com/", "statuscode": "200",
             "timestamp": "20240101000000"},  # 19 chars
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240102000000"},  # 20 chars
            {"original": "http://example.com/search?q=test",
             "statuscode": "200",
             "timestamp": "20240103000000"},  # 32 chars
            {"original": "http://example.com/deep/nested/path?x=1&y=2",
             "statuscode": "200",
             "timestamp": "20240104000000"},  # 43 chars
        ]

    def test_keeps_only_urls_at_least_n_chars(self):
        buckets = wm.analyze(self._entries(), min_length=30)
        self.assertEqual(buckets["all"], [
            "http://example.com/deep/nested/path?x=1&y=2",
            "http://example.com/search?q=test"])

    def test_boundary_length_is_kept(self):
        # a URL exactly N chars long is kept, one char shorter is dropped
        buckets = wm.analyze(self._entries(), min_length=32)
        self.assertEqual(buckets["all"], [
            "http://example.com/deep/nested/path?x=1&y=2",
            "http://example.com/search?q=test"])
        buckets = wm.analyze(self._entries(), min_length=33)
        self.assertEqual(buckets["all"], [
            "http://example.com/deep/nested/path?x=1&y=2"])

    def test_length_is_measured_on_the_whole_url(self):
        # the query string counts toward the length: the same path
        # without its query is shorter than the threshold
        entries = [
            {"original": "http://example.com/search", "statuscode": "200",
             "timestamp": "20240101000000"},  # 26 chars
            {"original": "http://example.com/search?q=test",
             "statuscode": "200",
             "timestamp": "20240102000000"},  # 32 chars
        ]
        buckets = wm.analyze(entries, min_length=30)
        self.assertEqual(buckets["all"],
                         ["http://example.com/search?q=test"])

    def test_rollups_and_longest_follow_the_filter(self):
        buckets = wm.analyze(self._entries(), min_length=30)
        self.assertEqual(buckets["depths"], {1: 1, 3: 1})
        self.assertEqual(buckets["schemes"], {"http": 2})
        self.assertEqual(buckets["longest_urls"],
                         [{"url": "http://example.com/deep/nested/path?x=1&y=2",
                           "length": 43},
                          {"url": "http://example.com/search?q=test",
                           "length": 32}])

    def test_composes_with_min_captures(self):
        # the long URL has 2 rows, the short URL has 2 rows too — with
        # both filters only the long one survives the capture threshold
        entries = [
            {"original": "http://example.com/search?q=test",
             "statuscode": "200", "timestamp": "20240101000000"},
            {"original": "http://example.com/search?q=test",
             "statuscode": "200", "timestamp": "20240102000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240103000000"},
            {"original": "http://example.com/a", "statuscode": "200",
             "timestamp": "20240104000000"},
        ]
        buckets = wm.analyze(entries, min_captures=2, min_length=30)
        self.assertEqual(buckets["all"],
                         ["http://example.com/search?q=test"])

    def test_parse_rejects_zero_negative_and_non_numeric(self):
        for bad in ("0", "-1", "abc", "1.5", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                wm.parse_min_length(bad)

    def test_parse_accepts_positive_int(self):
        self.assertEqual(wm.parse_min_length("100"), 100)

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_flag_flows_through(self, _):
        # SAMPLE_CDX: only search?q=test (32) and backup.sql (29)
        # reach 29 chars; app.js (25) and the bare host (19) are dropped
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = wm.main(["example.com", "--min-length", "29", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["all"], [
            "http://example.com/backup.sql",
            "http://example.com/search?q=test"])

    @mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen)
    def test_cli_rejects_zero(self, _):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                wm.main(["example.com", "--min-length", "0"])
        self.assertEqual(cm.exception.code, 2)
