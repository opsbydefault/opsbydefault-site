"""Download the CISA KEV catalog and CVSS scores from the NVD.

Only the Python standard library is used, so the container has no
third-party dependencies to patch or audit.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.parse
import urllib.request
from datetime import date, datetime, time as dtime, timezone

log = logging.getLogger(__name__)

# The official feed first, then CISA's own mirror on GitHub as a fallback.
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "kev-tracker/1.0 (+https://opsbydefault.com/security/kev/)"
TIMEOUT = 60
MAX_BYTES = 50 * 1024 * 1024  # refuse anything unreasonably large


def _get_json(url: str, headers: dict[str, str] | None = None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (fixed https URLs)
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"response from {url} is larger than {MAX_BYTES} bytes")
    return json.loads(body)


def fetch_kev(urls: tuple[str, ...] = KEV_URLS) -> dict:
    """Return the KEV catalog, trying each source in turn."""
    errors = []
    for url in urls:
        try:
            data = _get_json(url)
            if not isinstance(data.get("vulnerabilities"), list):
                raise ValueError("no 'vulnerabilities' list in the catalog")
            log.info("KEV catalog %s from %s", data.get("catalogVersion"), url)
            return data
        except Exception as exc:  # try the next source
            log.warning("KEV source failed: %s: %s", url, exc)
            errors.append(f"{url}: {exc}")
    raise RuntimeError("all KEV sources failed: " + "; ".join(errors))


def _nvd_time(d: date, end: bool) -> str:
    t = dtime(23, 59, 59) if end else dtime(0, 0, 0)
    return datetime.combine(d, t, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch_nvd_scores(start: date, end: date, api_key: str | None = None) -> dict[str, dict]:
    """Return {cve_id: {"score", "severity", "version"}} for CVEs added to KEV in the window.

    One query covers the whole window (NVD allows up to 120 days), so a run
    normally makes a single request instead of one per CVE.
    """
    headers = {"apiKey": api_key} if api_key else {}
    # NVD asks for ~6 s between requests without a key and ~0.6 s with one.
    pause = 0.6 if api_key else 6.0
    scores: dict[str, dict] = {}
    index, total = 0, None
    while total is None or index < total:
        query = urllib.parse.urlencode(
            {
                "kevStartDate": _nvd_time(start, end=False),
                "kevEndDate": _nvd_time(end, end=True),
                "resultsPerPage": 2000,
                "startIndex": index,
            }
        )
        data = _get_json(f"{NVD_URL}?{query}", headers)
        total = int(data.get("totalResults", 0))
        items = data.get("vulnerabilities", [])
        for item in items:
            cve = item.get("cve", {})
            score = pick_cvss(cve.get("metrics", {}))
            if cve.get("id") and score:
                scores[cve["id"]] = score
        if not items:
            break
        index += len(items)
        if index < total:
            time.sleep(pause)
    log.info("NVD scores for %d of %d CVEs", len(scores), total or 0)
    return scores


def pick_cvss(metrics: dict) -> dict | None:
    """Pick the newest CVSS version present, preferring NVD's own (Primary) score."""
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        if isinstance(score, (int, float)):
            return {"score": float(score), "severity": str(severity or "").upper(), "version": version}
    return None
