"""Download the open data the tracker uses.

- CISA KEV catalog: which vulnerabilities are exploited in the wild.
- NVD: CVSS score, publish date and references tagged "Exploit".
- FIRST EPSS: probability of exploitation in the next 30 days.
- Exploit-DB: public exploit code, and whether Exploit-DB verified it.

Only the Python standard library is used, so the container has no
third-party dependencies to patch or audit.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
import time
import urllib.parse
import urllib.request
from datetime import date, datetime, time as dtime, timedelta, timezone

log = logging.getLogger(__name__)

# The official feed first, then CISA's own mirror on GitHub as a fallback.
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
USER_AGENT = "kev-tracker/1.0 (+https://opsbydefault.com/security/kev/)"
TIMEOUT = 60
MAX_BYTES = 50 * 1024 * 1024  # refuse anything unreasonably large
NVD_MAX_DAYS = 120  # NVD's limit for one kevStartDate/kevEndDate query
CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}")


RETRY_WAITS = (10, 30)  # seconds to wait before the 2nd and 3rd attempt


def _get_once(url: str, headers: dict[str, str] | None = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 (fixed https URLs)
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"response from {url} is larger than {MAX_BYTES} bytes")
    return body


def _get(url: str, headers: dict[str, str] | None = None) -> bytes:
    """GET with retries: public APIs such as the NVD are often slow or rate-limited."""
    for attempt, wait in enumerate((*RETRY_WAITS, None), start=1):
        try:
            return _get_once(url, headers)
        except (OSError, ValueError) as exc:  # URLError, HTTPError and timeouts are OSErrors
            if wait is None:
                raise
            log.warning("attempt %d failed for %s: %s; retrying in %ds", attempt, url.split("?")[0], exc, wait)
            time.sleep(wait)
    raise AssertionError("unreachable")


def _get_json(url: str, headers: dict[str, str] | None = None) -> dict:
    return json.loads(_get(url, headers))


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


# --- NVD -------------------------------------------------------------------


def _nvd_time(d: date, end: bool) -> str:
    t = dtime(23, 59, 59) if end else dtime(0, 0, 0)
    return datetime.combine(d, t, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _windows(start: date, end: date, days: int = NVD_MAX_DAYS):
    """Split [start, end] into consecutive windows of at most `days` days."""
    cur = start
    while cur <= end:
        stop = min(cur + timedelta(days=days - 1), end)
        yield cur, stop
        cur = stop + timedelta(days=1)


def fetch_nvd(start: date, end: date, api_key: str | None = None) -> dict[str, dict]:
    """Return {cve_id: {"cvss", "published", "exploit_ref"}} for CVEs added to KEV in [start, end].

    The kevStartDate/kevEndDate filter returns every CVE added to KEV in a
    window at once, so a year takes about four requests instead of hundreds.
    """
    headers = {"apiKey": api_key} if api_key else {}
    # NVD asks for ~6 s between requests without a key and ~0.6 s with one.
    pause = 0.6 if api_key else 6.0
    out: dict[str, dict] = {}
    first, failed, windows = True, 0, 0
    for w_start, w_end in _windows(start, end):
        windows += 1
        index, total = 0, None
        while total is None or index < total:
            if not first:
                time.sleep(pause)
            first = False
            query = urllib.parse.urlencode(
                {
                    "kevStartDate": _nvd_time(w_start, end=False),
                    "kevEndDate": _nvd_time(w_end, end=True),
                    "resultsPerPage": 2000,
                    "startIndex": index,
                }
            )
            try:
                data = _get_json(f"{NVD_URL}?{query}", headers)
            except Exception as exc:  # keep what the other windows return
                log.warning("NVD window %s to %s failed: %s", w_start, w_end, exc)
                failed += 1
                break
            total = int(data.get("totalResults", 0))
            items = data.get("vulnerabilities", [])
            for item in items:
                cve = item.get("cve", {})
                if cve.get("id"):
                    out[cve["id"]] = nvd_details(cve)
            if not items:
                break
            index += len(items)
    if failed == windows:
        raise RuntimeError("every NVD request failed")
    log.info("NVD details for %d CVEs (%d of %d windows failed)", len(out), failed, windows)
    return out


def nvd_details(cve: dict) -> dict:
    refs = cve.get("references") or []
    return {
        "cvss": pick_cvss(cve.get("metrics") or {}),
        "published": str(cve.get("published", ""))[:10],
        "exploit_ref": any("Exploit" in (r.get("tags") or []) for r in refs),
    }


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


# --- EPSS ------------------------------------------------------------------


def fetch_epss(cves: list[str], batch: int = 100) -> dict[str, dict]:
    """Return {cve_id: {"epss", "percentile"}} from the FIRST EPSS API.

    The API takes a comma-separated list of up to 2000 characters, so CVEs are
    sent in batches of 100.
    """
    out: dict[str, dict] = {}
    for i in range(0, len(cves), batch):
        chunk = cves[i : i + batch]
        query = urllib.parse.urlencode({"cve": ",".join(chunk), "limit": len(chunk)})
        data = _get_json(f"{EPSS_URL}?{query}")
        for row in data.get("data", []):
            try:
                out[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
            except (KeyError, TypeError, ValueError):
                continue
        if i + batch < len(cves):
            time.sleep(1)
    log.info("EPSS scores for %d of %d CVEs", len(out), len(cves))
    return out


# --- Exploit-DB ------------------------------------------------------------


def parse_exploitdb(text: str) -> dict[str, dict]:
    """Return {cve_id: {"ids": [...], "verified": bool}} from Exploit-DB's files_exploits.csv."""
    out: dict[str, dict] = {}
    for row in csv.DictReader(io.StringIO(text)):
        edb_id = (row.get("id") or "").strip()
        if not edb_id.isdigit():
            continue
        verified = (row.get("verified") or "").strip() == "1"
        for cve in set(CVE_IN_TEXT.findall(row.get("codes") or "")):
            item = out.setdefault(cve, {"ids": [], "verified": False})
            item["ids"].append(edb_id)
            item["verified"] = item["verified"] or verified
    return out


def fetch_exploitdb(url: str = EXPLOITDB_URL) -> dict[str, dict]:
    data = parse_exploitdb(_get(url).decode("utf-8", errors="replace"))
    log.info("Exploit-DB lists exploits for %d CVEs", len(data))
    return data
