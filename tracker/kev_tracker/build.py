"""Turn the raw KEV catalog into the small, clean data set the site shows.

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
    watchlist: bool = False

    @property
    def nvd_url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.cve}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["nvd_url"] = self.nvd_url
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


@dataclass
class Report:
    catalog_version: str
    catalog_released: str
    total: int
    generated: str
    today: str
    recent_days: int
    watchlist_days: int
    watchlist_vendors: list[str]
    recent: list[Entry]
    watch: list[Entry]
    scores_available: bool


def build(raw: dict, cfg: dict, today: date, generated: str, scores: dict[str, dict] | None) -> Report:
    entries = parse(raw)
    recent_days = int(cfg.get("recent_days", 30))
    watch_days = min(int(cfg.get("watchlist_days", 90)), 120)
    vendors = [str(w) for w in cfg.get("watchlist", [])]

    recent_from = (today - timedelta(days=recent_days)).isoformat()
    watch_from = (today - timedelta(days=watch_days)).isoformat()

    for e in entries:
        e.watchlist = matches(e.vendor, vendors)
        if scores:
            e.cvss = scores.get(e.cve)

    return Report(
        catalog_version=_text(raw.get("catalogVersion"), 40),
        catalog_released=_text(raw.get("dateReleased"), 40),
        total=len(entries),
        generated=generated,
        today=today.isoformat(),
        recent_days=recent_days,
        watchlist_days=watch_days,
        watchlist_vendors=vendors,
        recent=[e for e in entries if e.added >= recent_from],
        watch=[e for e in entries if e.watchlist and e.added >= watch_from],
        scores_available=bool(scores),
    )
