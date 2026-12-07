import json
import tempfile
import unittest
import xml.dom.minidom
from datetime import date
from pathlib import Path
from unittest import mock

from kev_tracker import fetch
from kev_tracker.build import age_bucket, build, is_zero_day, matches, parse
from kev_tracker.render import render_atom, render_html, render_json, write_all, write_snapshot

FIXTURES = Path(__file__).parent / "fixtures"
KEV = json.loads((FIXTURES / "kev_sample.json").read_text())
NVD = json.loads((FIXTURES / "nvd_sample.json").read_text())
CFG = {"window_days": 365, "recent_days": 30, "zero_day_days": 7, "watchlist": ["Microsoft", "apache"]}
TODAY = date(2026, 12, 7)


NVD_DETAILS = {
    "CVE-2026-1111": {"cvss": {"score": 9.8, "severity": "CRITICAL", "version": "3.1"}, "published": "2026-12-01", "exploit_ref": False},
    "CVE-2026-2222": {"cvss": {"score": 6.5, "severity": "MEDIUM", "version": "2.0"}, "published": "2026-01-10", "exploit_ref": True},
}
EPSS = {"CVE-2026-1111": {"epss": 0.94, "percentile": 0.999}}
EDB = {"CVE-2026-3333": {"ids": ["51234", "9"], "verified": True}}


def report(nvd=None, epss=None, edb=None):
    return build(KEV, CFG, TODAY, "2026-12-07T05:00:00Z", nvd, epss, edb)


def full():
    return report(NVD_DETAILS, EPSS, EDB)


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
    def test_window_and_recent(self):
        r = report()
        self.assertEqual([e.cve for e in r.entries], ["CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333"])
        self.assertEqual([e.cve for e in r.recent], ["CVE-2026-1111", "CVE-2026-2222"])

    def test_age_buckets(self):
        self.assertEqual(age_bucket("2026-12-07", TODAY), "0-30")
        self.assertEqual(age_bucket("2026-11-07", TODAY), "0-30")
        self.assertEqual(age_bucket("2026-11-06", TODAY), "30-60")
        self.assertEqual(age_bucket("2026-09-08", TODAY), "60-90")
        self.assertEqual(age_bucket("2026-09-07", TODAY), "90-365")
        self.assertEqual(age_bucket("2025-01-01", TODAY), "")

    def test_enrichment(self):
        by_id = {e.cve: e for e in full().entries}
        a, b, c = by_id["CVE-2026-1111"], by_id["CVE-2026-2222"], by_id["CVE-2026-3333"]
        self.assertEqual(a.severity, "critical")
        self.assertEqual(a.epss["epss"], 0.94)
        self.assertTrue(a.zero_day)  # published 3 days before KEV added it
        self.assertEqual(a.exploit, "none")
        self.assertFalse(b.zero_day)
        self.assertEqual(b.exploit, "public")  # NVD reference tagged Exploit
        self.assertEqual(c.exploit, "verified")  # Exploit-DB verified
        self.assertEqual(c.exploitdb_ids, ["9", "51234"])
        self.assertEqual(c.severity, "none")
        self.assertTrue(c.watchlist)

    def test_zero_day_needs_publish_date(self):
        self.assertFalse(is_zero_day(None, "2026-12-04", 7))
        self.assertTrue(is_zero_day("2026-12-04", "2026-12-04", 7))


class FetchTest(unittest.TestCase):
    def test_cvss_prefers_primary_and_newest_version(self):
        metrics = NVD["vulnerabilities"][0]["cve"]["metrics"]
        self.assertEqual(fetch.pick_cvss(metrics), {"score": 9.8, "severity": "CRITICAL", "version": "3.1"})

    def test_cvss_v2_severity_outside_cvss_data(self):
        metrics = NVD["vulnerabilities"][1]["cve"]["metrics"]
        self.assertEqual(fetch.pick_cvss(metrics)["severity"], "MEDIUM")

    def test_cvss_no_metrics(self):
        self.assertIsNone(fetch.pick_cvss({}))

    def test_fetch_nvd_one_request_per_120_days(self):
        with mock.patch.object(fetch, "_get_json", return_value=NVD) as get, mock.patch.object(fetch.time, "sleep"):
            details = fetch.fetch_nvd(date(2025, 12, 7), TODAY)
        self.assertEqual(get.call_count, 4)  # 366 days -> 120 + 120 + 120 + 6
        first, last = get.call_args_list[0].args[0], get.call_args_list[-1].args[0]
        self.assertIn("kevStartDate=2025-12-07T00%3A00%3A00.000Z", first)
        self.assertIn("kevEndDate=2026-04-05T23%3A59%3A59.000Z", first)
        self.assertIn("kevEndDate=2026-12-07T23%3A59%3A59.000Z", last)
        self.assertEqual(details["CVE-2026-1111"]["published"], "2026-12-01")
        self.assertTrue(details["CVE-2026-1111"]["exploit_ref"])
        self.assertFalse(details["CVE-2026-2222"]["exploit_ref"])

    def test_fetch_nvd_keeps_windows_that_worked(self):
        side = [OSError("timeout"), NVD, NVD, NVD]
        with mock.patch.object(fetch, "_get_json", side_effect=side), mock.patch.object(fetch.time, "sleep"):
            details = fetch.fetch_nvd(date(2025, 12, 7), TODAY)
        self.assertIn("CVE-2026-1111", details)

    def test_fetch_nvd_all_windows_fail(self):
        with mock.patch.object(fetch, "_get_json", side_effect=OSError("down")), mock.patch.object(fetch.time, "sleep"):
            with self.assertRaises(RuntimeError):
                fetch.fetch_nvd(date(2025, 12, 7), TODAY)

    def test_get_retries_then_succeeds(self):
        side = [TimeoutError("slow"), OSError("reset"), b"ok"]
        with mock.patch.object(fetch, "_get_once", side_effect=side) as once, mock.patch.object(fetch.time, "sleep") as sleep:
            self.assertEqual(fetch._get("https://a.example"), b"ok")
        self.assertEqual(once.call_count, 3)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [10, 30])

    def test_get_gives_up_after_three_attempts(self):
        with mock.patch.object(fetch, "_get_once", side_effect=TimeoutError("slow")) as once, mock.patch.object(fetch.time, "sleep"):
            with self.assertRaises(TimeoutError):
                fetch._get("https://a.example")
        self.assertEqual(once.call_count, 3)

    def test_windows_cover_range_without_gaps(self):
        w = list(fetch._windows(date(2026, 1, 1), date(2026, 1, 10), days=4))
        self.assertEqual(w, [(date(2026, 1, 1), date(2026, 1, 4)), (date(2026, 1, 5), date(2026, 1, 8)), (date(2026, 1, 9), date(2026, 1, 10))])

    def test_fetch_epss_batches(self):
        cves = [f"CVE-2026-{i:05d}" for i in range(250)]
        resp = {"data": [{"cve": "CVE-2026-00001", "epss": "0.5", "percentile": "0.9"}, {"cve": "x", "epss": "bad"}]}
        with mock.patch.object(fetch, "_get_json", return_value=resp) as get, mock.patch.object(fetch.time, "sleep"):
            out = fetch.fetch_epss(cves)
        self.assertEqual(get.call_count, 3)
        self.assertLessEqual(max(len(c.args[0]) for c in get.call_args_list), 2100)
        self.assertEqual(out, {"CVE-2026-00001": {"epss": 0.5, "percentile": 0.9}})

    def test_parse_exploitdb(self):
        out = fetch.parse_exploitdb((FIXTURES / "exploitdb_sample.csv").read_text())
        self.assertEqual(out["CVE-2026-3333"], {"ids": ["100", "101"], "verified": True})
        self.assertEqual(out["CVE-2026-4444"], {"ids": ["101"], "verified": True})
        self.assertEqual(out["CVE-2026-5555"], {"ids": ["102"], "verified": False})
        self.assertNotIn("CVE-2026-6666", out)  # row with a bad id is skipped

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
        # Only the one self-hosted script, no inline code.
        self.assertEqual(html.count("<script"), 1)
        self.assertNotIn("<script>", html)

    def test_html_shows_missing_scores(self):
        html = render_html(report())
        self.assertIn("CVSS n/a", html)
        self.assertIn("Not available on this run: NVD, EPSS, Exploit-DB", html)

    def test_html_filter_data(self):
        html = render_html(full())
        self.assertIn('data-sev="critical"', html)
        self.assertIn('data-exploit="verified"', html)
        self.assertIn('data-zeroday="1"', html)
        self.assertIn("EPSS 94.0%", html)
        self.assertIn('src="/assets/kev-filter.js"', html)
        self.assertIn('https://www.exploit-db.com/exploits/9"', html)
        self.assertNotIn("Not available on this run", html)

    def test_json_and_atom_are_valid(self):
        r = report()
        data = json.loads(render_json(r))
        self.assertEqual(data["schema"], 2)
        self.assertEqual(len(data["entries"]), 3)
        xml.dom.minidom.parseString(render_atom(r))

    def test_write_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = sorted(p.name for p in write_all(report(), Path(tmp) / "kev"))
        self.assertEqual(names, ["feed.xml", "index.html", "kev.json"])

    def test_snapshot_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_snapshot(full(), Path(tmp))
            self.assertEqual(path.name, "kev-2026-12-07.jsonl")
            rows = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual([r["cve"] for r in rows], ["CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333"])
        first = rows[0]
        self.assertEqual(first["snapshot_date"], "2026-12-07")
        self.assertEqual(first["cvss_score"], 9.8)
        self.assertEqual(first["epss"], 0.94)
        self.assertTrue(all(not isinstance(v, (dict, list)) for r in rows for v in r.values()))


if __name__ == "__main__":
    unittest.main()
