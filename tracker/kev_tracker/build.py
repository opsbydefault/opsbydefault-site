"""Turn the raw KEV catalog and the enrichment data into what the site shows.

Everything from outside is treated as untrusted: dates and CVE ids are
validated, and links are kept only when they are plain https URLs.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from urllib.parse import urlsplit

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
URL_RE = re.compile(r"https://[^\s;,]+")
# Links in "notes" that point back to the sources we already link to.
SKIP_HOSTS = {"nvd.nist.gov", "www.cisa.gov", "cisa.gov"}

# Age buckets, by days since CISA added the CVE to KEV: (key, label, max days).
AGE_BUCKETS = (
    ("0-30", "0–30 days", 30),
    ("30-60", "30–60 days", 60),
    ("60-90", "60–90 days", 90),
    ("90-365", "90 days–1 year", 365),
)
SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Entry:
    cve: str
    vendor: str
    product: str
    name: str
    description: str
    action: str
    added: str
    due: str
    ransomware: bool
    cwes: list[str] = field(default_factory=list)
    advisory: str | None = None
    cvss: dict | None = None
    published: str | None = None
    epss: dict | None = None
    exploitdb_ids: list[str] = field(default_factory=list)
    exploit_ref: bool = False
    exploit: str = "none"  # "verified", "public" or "none"
    zero_day: bool = False
    age: str = ""
    watchlist: bool = False

    @property
    def nvd_url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.cve}"

    @property
    def severity(self) -> str:
        sev = (self.cvss or {}).get("severity", "").lower()
        return sev if sev in SEVERITIES else "none"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["nvd_url"] = self.nvd_url
        d["severity"] = self.severity
        return d


def _date(value: object) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _text(value: object, limit: int = 2000) -> str:
    return " ".join(str(value or "").split())[:limit]


def _advisory(notes: str) -> str | None:
    """First https link in the notes that is not CISA or NVD: usually the vendor advisory."""
    for url in URL_RE.findall(notes or ""):
        host = (urlsplit(url).hostname or "").lower()
        if host and host not in SKIP_HOSTS:
            return url
    return None


def parse(raw: dict) -> list[Entry]:
    entries = []
    for v in raw.get("vulnerabilities", []):
        cve = str(v.get("cveID", "")).strip()
        added = _date(v.get("dateAdded"))
        if not CVE_RE.match(cve) or added is None:
            continue
        due = _date(v.get("dueDate"))
        entries.append(
            Entry(
                cve=cve,
                vendor=_text(v.get("vendorProject"), 200),
                product=_text(v.get("product"), 200),
                name=_text(v.get("vulnerabilityName"), 300),
                description=_text(v.get("shortDescription")),
                action=_text(v.get("requiredAction")),
                added=added.isoformat(),
                due=due.isoformat() if due else "",
                ransomware=str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                cwes=[c for c in v.get("cwes", []) if isinstance(c, str) and c.startswith("CWE-")][:5],
                advisory=_advisory(str(v.get("notes", ""))),
            )
        )
    # Newest first; ties broken by CVE id so the output is stable between runs.
    entries.sort(key=lambda e: (e.added, e.cve), reverse=True)
    return entries


def matches(vendor: str, watchlist: list[str]) -> bool:
    v = vendor.casefold()
    return any(w.casefold() in v for w in watchlist if w.strip())


def age_bucket(added: str, today: date) -> str:
    days = (today - date.fromisoformat(added)).days
    for key, _label, limit in AGE_BUCKETS:
        if days <= limit:
            return key
    return ""


def is_zero_day(published: str | None, added: str, max_days: int) -> bool:
    """Approximation: CISA confirmed exploitation within `max_days` of the CVE being published.

    There is no official zero-day field anywhere. A CVE that is already being
    exploited when (or shortly after) it is published was most likely used as
    a zero-day. This is labelled as approximate on the page.
    """
    pub = _date(published) if published else None
    if pub is None:
        return False
    return (date.fromisoformat(added) - pub).days <= max_days


@dataclass
class Report:
    catalog_version: str
    catalog_released: str
    total: int
    generated: str
    today: str
    window_days: int
    recent_days: int
    zero_day_days: int
    watchlist_vendors: list[str]
    entries: list[Entry]
    recent: list[Entry]
    sources: dict[str, bool]


def build(
    raw: dict,
    cfg: dict,
    today: date,
    generated: str,
    nvd: dict[str, dict] | None = None,
    epss: dict[str, dict] | None = None,
    exploitdb: dict[str, dict] | None = None,
) -> Report:
    nvd, epss, exploitdb = nvd or {}, epss or {}, exploitdb or {}
    window = min(int(cfg.get("window_days", 365)), 365)
    recent_days = int(cfg.get("recent_days", 30))
    zero_day_days = int(cfg.get("zero_day_days", 7))
    vendors = [str(w) for w in cfg.get("watchlist", [])]

    all_entries = parse(raw)
    window_from = (today - timedelta(days=window)).isoformat()
    recent_from = (today - timedelta(days=recent_days)).isoformat()
    entries = [e for e in all_entries if e.added >= window_from]

    for e in entries:
        e.watchlist = matches(e.vendor, vendors)
        e.age = age_bucket(e.added, today)
        n = nvd.get(e.cve) or {}
        e.cvss = n.get("cvss")
        e.published = n.get("published") or None
        e.exploit_ref = bool(n.get("exploit_ref"))
        e.zero_day = is_zero_day(e.published, e.added, zero_day_days)
        e.epss = epss.get(e.cve)
        edb = exploitdb.get(e.cve) or {}
        e.exploitdb_ids = sorted(edb.get("ids", []), key=int)[:5]
        if edb.get("verified"):
            e.exploit = "verified"
        elif e.exploitdb_ids or e.exploit_ref:
            e.exploit = "public"

    return Report(
        catalog_version=_text(raw.get("catalogVersion"), 40),
        catalog_released=_text(raw.get("dateReleased"), 40),
        total=len(all_entries),
        generated=generated,
        today=today.isoformat(),
        window_days=window,
        recent_days=recent_days,
        zero_day_days=zero_day_days,
        watchlist_vendors=vendors,
        entries=entries,
        recent=[e for e in entries if e.added >= recent_from],
        sources={"nvd": bool(nvd), "epss": bool(epss), "exploitdb": bool(exploitdb)},
    )
