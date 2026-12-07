import json
import tempfile
import unittest
import xml.dom.minidom
from datetime import date
from pathlib import Path
from unittest import mock

from kev_tracker import fetch
from kev_tracker.build import build, matches, parse
from kev_tracker.render import render_atom, render_html, render_json, write_all

FIXTURES = Path(__file__).parent / "fixtures"
KEV = json.loads((FIXTURES / "kev_sample.json").read_text())
NVD = json.loads((FIXTURES / "nvd_sample.json").read_text())
CFG = {"recent_days": 30, "watchlist_days": 90, "watchlist": ["Microsoft", "apache"]}
TODAY = date(2026, 12, 7)


def report(scores=None):
    return build(KEV, CFG, TODAY, "2026-12-07T05:00:00Z", scores)


class ParseTest(unittest.TestCase):
    def test_drops_invalid_cve_ids(self):
        ids = [e.cve for e in parse(KEV)]
        self.assertEqual(ids, ["CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333", "CVE-2020-0001"])

    def test_advisory_skips_nvd_and_non_https(self):
        by_id = {e.cve: e for e in parse(KEV)}
        self.assertTrue(by_id["CVE-2026-1111"].advisory.startswith("https://msrc.microsoft.com/"))
        self.assertIsNone(by_id["CVE-2026-2222"].advisory)

    def test_ransomware_flag(self):
        by_id = {e.cve: e for e in parse(KEV)}
        self.assertTrue(by_id["CVE-2026-1111"].ransomware)
        self.assertFalse(by_id["CVE-2026-2222"].ransomware)

    def test_vendor_match_is_case_insensitive_substring(self):
        self.assertTrue(matches("Apache Software Foundation", ["apache"]))
        self.assertFalse(matches("Zyxel", ["apache", " "]))


class BuildTest(unittest.TestCase):
    def test_windows(self):
        r = report()
        self.assertEqual([e.cve for e in r.recent], ["CVE-2026-1111", "CVE-2026-2222"])
        self.assertEqual([e.cve for e in r.watch], ["CVE-2026-1111", "CVE-2026-3333"])

    def test_scores_attached(self):
        r = report({"CVE-2026-1111": {"score": 9.8, "severity": "CRITICAL", "version": "3.1"}})
        self.assertEqual(r.recent[0].cvss["score"], 9.8)
        self.assertIsNone(r.recent[1].cvss)


class CvssTest(unittest.TestCase):
    def test_prefers_primary_and_newest_version(self):
        metrics = NVD["vulnerabilities"][0]["cve"]["metrics"]
        self.assertEqual(fetch.pick_cvss(metrics), {"score": 9.8, "severity": "CRITICAL", "version": "3.1"})

    def test_v2_severity_outside_cvss_data(self):
        metrics = NVD["vulnerabilities"][1]["cve"]["metrics"]
        self.assertEqual(fetch.pick_cvss(metrics)["severity"], "MEDIUM")

    def test_no_metrics(self):
        self.assertIsNone(fetch.pick_cvss({}))

    def test_fetch_nvd_scores_single_request(self):
        with mock.patch.object(fetch, "_get_json", return_value=NVD) as get:
            scores = fetch.fetch_nvd_scores(date(2026, 9, 8), TODAY)
        self.assertEqual(get.call_count, 1)
        url = get.call_args.args[0]
        self.assertIn("kevStartDate=2026-09-08T00%3A00%3A00.000Z", url)
        self.assertIn("kevEndDate=2026-12-07T23%3A59%3A59.000Z", url)
        self.assertEqual(set(scores), {"CVE-2026-1111", "CVE-2026-2222"})

    def test_kev_falls_back_to_second_source(self):
        with mock.patch.object(fetch, "_get_json", side_effect=[OSError("blocked"), KEV]):
            self.assertEqual(fetch.fetch_kev(("https://a.example", "https://b.example")), KEV)

    def test_kev_all_sources_fail(self):
        with mock.patch.object(fetch, "_get_json", side_effect=OSError("down")):
            with self.assertRaises(RuntimeError):
                fetch.fetch_kev(("https://a.example",))


class RenderTest(unittest.TestCase):
    def test_html_escapes_feed_text(self):
        html = render_html(report())
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("javascript:", html)
        # The site's CSP forbids inline styles and scripts.
        self.assertNotIn("style=", html)
        self.assertNotIn("<script", html)

    def test_html_shows_missing_scores(self):
        self.assertIn("CVSS n/a", render_html(report()))

    def test_json_and_atom_are_valid(self):
        r = report()
        data = json.loads(render_json(r))
        self.assertEqual(data["schema"], 1)
        self.assertEqual(len(data["recent"]), 2)
        xml.dom.minidom.parseString(render_atom(r))

    def test_write_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = sorted(p.name for p in write_all(report(), Path(tmp) / "kev"))
        self.assertEqual(names, ["feed.xml", "index.html", "kev.json"])


if __name__ == "__main__":
    unittest.main()
