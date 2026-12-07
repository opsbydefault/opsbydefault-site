"""Write the report as a static HTML page, a JSON file and an Atom feed.

The page works without JavaScript; a small self-hosted script
(/assets/kev-filter.js) adds the filters, so the site's strict
Content-Security-Policy stays as it is. Every value from the feeds is
HTML/XML-escaped.
"""

from __future__ import annotations

import json
from html import escape
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from .build import AGE_BUCKETS, SEVERITIES, Entry, Report

SITE = "https://opsbydefault.com"
PAGE_PATH = "/security/kev/"

NAV = (
    ("/", "home"),
    ("/privacy/", "privacy"),
    ("/security/", "security"),
    ("/ai/", "ai"),
    ("/dev/", "dev"),
    ("/infra/", "infra"),
    ("/services/", "services"),
)


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _severity(entry: Entry) -> str:
    if not entry.cvss:
        return '<span class="sev sev-none" title="No CVSS score from the NVD yet">CVSS n/a</span>'
    sev = entry.severity
    return (
        f'<span class="sev sev-{sev}" title="CVSS {_e(entry.cvss["version"])} base score from the NVD">'
        f'{entry.cvss["score"]:.1f} {_e(sev if sev != "none" else "")}</span>'
    )


def _epss(entry: Entry) -> str:
    if not entry.epss:
        return ""
    p, pct = entry.epss["epss"] * 100, entry.epss["percentile"] * 100
    return (
        f' <span class="sev sev-epss" title="EPSS: {p:.1f}% chance of exploitation in the next 30 days; '
        f'higher than {pct:.0f}% of all CVEs">EPSS {p:.1f}%</span>'
    )


def _flags(e: Entry) -> str:
    out = []
    if e.ransomware:
        out.append('<span class="flag">ransomware</span>')
    if e.zero_day:
        out.append('<span class="flag" title="Exploited at or soon after publication (approximation)">zero-day*</span>')
    if e.exploit == "verified":
        out.append('<span class="flag flag-exploit">exploit verified</span>')
    elif e.exploit == "public":
        out.append('<span class="flag flag-exploit">public exploit</span>')
    if e.watchlist:
        out.append('<span class="flag flag-watch">watchlist</span>')
    return (" " + " ".join(out)) if out else ""


def _entry_html(e: Entry) -> str:
    meta = [f"{_e(e.vendor)} &middot; {_e(e.product)}", f"added {_e(e.added)}"]
    if e.due:
        meta.append(f"fix by {_e(e.due)}")
    if e.advisory:
        meta.append(f'<a href="{_e(e.advisory)}" rel="noopener noreferrer nofollow">vendor advisory</a>')
    extra = []
    if e.cwes:
        extra.append(f"<p><strong>Weakness:</strong> {_e(', '.join(e.cwes))}</p>")
    if e.published:
        extra.append(f"<p><strong>Published:</strong> {_e(e.published)}</p>")
    if e.exploitdb_ids:
        links = ", ".join(
            f'<a href="https://www.exploit-db.com/exploits/{_e(i)}" rel="noopener noreferrer nofollow">EDB-{_e(i)}</a>'
            for i in e.exploitdb_ids
        )
        extra.append(f"<p><strong>Exploit-DB:</strong> {links}</p>")
    attrs = {
        "data-sev": e.severity,
        "data-age": e.age,
        "data-exploit": e.exploit,
        "data-ransomware": "1" if e.ransomware else "0",
        "data-zeroday": "1" if e.zero_day else "0",
        "data-watch": "1" if e.watchlist else "0",
        "data-added": e.added,
        "data-due": e.due or "9999-12-31",
        "data-cvss": f"{e.cvss['score']:.1f}" if e.cvss else "-1",
        "data-epss": f"{e.epss['epss']:.5f}" if e.epss else "-1",
        "data-text": " ".join((e.cve, e.vendor, e.product, e.name)).lower(),
    }
    attr_html = " ".join(f'{k}="{_e(v)}"' for k, v in attrs.items())
    extra_html = "\n            ".join(extra)
    return f"""        <li class="kev" {attr_html}>
          <div class="kev-head"><a class="kev-id" href="{_e(e.nvd_url)}" rel="noopener noreferrer">{_e(e.cve)}</a> {_severity(e)}{_epss(e)}{_flags(e)}</div>
          <p class="kev-name">{_e(e.name)}</p>
          <p class="kev-meta">{' &middot; '.join(meta)}</p>
          <details>
            <summary>Details</summary>
            <p>{_e(e.description)}</p>
            <p><strong>Required action (CISA):</strong> {_e(e.action)}</p>
            {extra_html}
          </details>
        </li>"""


def _checks(name: str, options: list[tuple[str, str, int]]) -> str:
    return "\n".join(
        f'            <label><input type="checkbox" name="{name}" value="{_e(v)}"> {_e(label)} '
        f'<span class="count">{n}</span></label>'
        for v, label, n in options
    )


def _filters_html(r: Report) -> str:
    es = r.entries
    sev = [(s, s.capitalize(), sum(e.severity == s for e in es)) for s in SEVERITIES]
    sev.append(("none", "No score yet", sum(e.severity == "none" for e in es)))
    age = [(k, label, sum(e.age == k for e in es)) for k, label, _ in AGE_BUCKETS]
    exploit = [
        ("public", "Public exploit available", sum(e.exploit != "none" for e in es)),
        ("verified", "Exploit verified", sum(e.exploit == "verified" for e in es)),
        ("none", "No known public exploit", sum(e.exploit == "none" for e in es)),
    ]
    intel = [
        ("ransomware", "Used in ransomware", sum(e.ransomware for e in es)),
        ("zeroday", "Zero-day (approx.)", sum(e.zero_day for e in es)),
        ("watch", "My watchlist vendors", sum(e.watchlist for e in es)),
    ]
    return f"""      <form class="kev-filters" id="kev-filters" hidden>
        <div class="kev-filter-grid">
          <fieldset>
            <legend>Severity (CVSS)</legend>
{_checks("sev", sev)}
          </fieldset>
          <fieldset>
            <legend>Age (added to KEV)</legend>
{_checks("age", age)}
          </fieldset>
          <fieldset>
            <legend>Exploitability</legend>
            <label><input type="checkbox" checked disabled> Exploited in the wild <span class="count">{len(es)}</span></label>
{_checks("exploit", exploit)}
          </fieldset>
          <fieldset>
            <legend>Threat intelligence</legend>
{_checks("intel", intel)}
          </fieldset>
        </div>
        <div class="kev-filter-bar">
          <label>Search <input type="search" name="q" placeholder="CVE, vendor or product"></label>
          <label>Sort by
            <select name="sort">
              <option value="added">Newest first</option>
              <option value="epss">EPSS (most likely exploited)</option>
              <option value="cvss">CVSS score</option>
              <option value="due">Fix-by date</option>
            </select>
          </label>
          <button type="reset">Clear filters</button>
          <output class="kev-count" id="kev-count" aria-live="polite"></output>
        </div>
      </form>"""


def render_html(r: Report) -> str:
    current = ' aria-current="page"'
    nav = "\n".join(
        f'        <li><a href="{href}"{current if label == "security" else ""}>{label}</a></li>'
        for href, label in NAV
    )
    vendors = ", ".join(r.watchlist_vendors)
    missing = [name for key, name in (("nvd", "NVD"), ("epss", "EPSS"), ("exploitdb", "Exploit-DB")) if not r.sources.get(key)]
    missing_note = (
        f'<p class="kev-note">Not available on this run: {_e(", ".join(missing))}. Those fields show as n/a until the next build.</p>'
        if missing
        else ""
    )
    items = "\n".join(_entry_html(e) for e in r.entries)
    listing = (
        f'      <ul class="kev-list" id="kev-list">\n{items}\n      </ul>'
        if r.entries
        else '      <p class="kev-empty">No entries in this period.</p>'
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Known Exploited Vulnerabilities tracker | OpsByDefault</title>
  <meta name="description" content="Daily digest of the CISA Known Exploited Vulnerabilities catalog with CVSS, EPSS, public exploit and ransomware filters.">
  <meta name="color-scheme" content="light dark">
  <link rel="canonical" href="{SITE}{PAGE_PATH}">
  <link rel="alternate" type="application/atom+xml" title="KEV additions" href="{PAGE_PATH}feed.xml">
  <link rel="stylesheet" href="/assets/style.css">
  <link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
  <script src="/assets/kev-filter.js" defer></script>
</head>
<body>
  <header class="site-header">
    <div class="wrap">
      <a class="brand" href="/">ops<span>by</span>default</a>
      <nav aria-label="Main">
        <ul class="nav">
{nav}
        </ul>
      </nav>
    </div>
  </header>

  <main class="wrap">
    <section class="page">
      <p class="eyebrow"><a href="/security/">security</a> &middot; tool</p>
      <h1>Known Exploited Vulnerabilities</h1>
      <p class="lead">Every vulnerability CISA confirmed as exploited in the wild in the last year, with CVSS, EPSS and public exploit data. Rebuilt every day.</p>

      <div class="pills kev-stats">
        <span>catalog {_e(r.catalog_version)}</span>
        <span>{len(r.entries)} added in the last year</span>
        <span>{len(r.recent)} in the last {r.recent_days} days</span>
        <span>{sum(e.ransomware for e in r.entries)} used in ransomware</span>
      </div>
      {missing_note}

{_filters_html(r)}

{listing}

      <h2 id="about">How this works</h2>
      <p>A small Python job in a container downloads open data once a day and writes this page as plain HTML. It uses only open data and open formats, so the same container can run anywhere. The filters run in your browser; nothing is sent anywhere.</p>
      <ul>
        <li><strong>Exploited in the wild:</strong> true for every entry. That is what being in the KEV catalog means.</li>
        <li><strong>Severity:</strong> CVSS base score from the NVD (newest CVSS version available).</li>
        <li><strong>EPSS:</strong> the chance the CVE is exploited in the next 30 days, from FIRST.</li>
        <li><strong>Public exploit:</strong> exploit code is listed in Exploit-DB, or the NVD tags a reference as an exploit. <strong>Verified</strong> means Exploit-DB tested it.</li>
        <li><strong>Ransomware:</strong> CISA marks the CVE as known to be used in ransomware campaigns.</li>
        <li><strong>Zero-day*:</strong> an approximation. CISA confirmed exploitation within {r.zero_day_days} days of the CVE being published. No public source labels zero-days officially.</li>
        <li><strong>Watchlist:</strong> {_e(vendors)}.</li>
      </ul>
      <ul>
        <li>Machine-readable: <a href="{PAGE_PATH}kev.json">kev.json</a></li>
        <li>Follow new additions in any feed reader: <a href="{PAGE_PATH}feed.xml">Atom feed</a> (last {r.recent_days} days)</li>
        <li>Sources: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener noreferrer">CISA KEV</a>, <a href="https://nvd.nist.gov/" rel="noopener noreferrer">NVD</a>, <a href="https://www.first.org/epss/" rel="noopener noreferrer">FIRST EPSS</a>, <a href="https://www.exploit-db.com/" rel="noopener noreferrer">Exploit-DB</a>.</li>
      </ul>
      <p class="kev-note">This product uses data from the NVD API but is not endorsed or certified by the NVD. Last built {_e(r.generated)}; catalog released {_e(r.catalog_released)}.</p>
    </section>
  </main>

  <footer class="site-footer">
    <div class="wrap">
      <p>&copy; 2026 Andi Isufati &middot; opsbydefault.com &middot; <a href="mailto:contact@opsbydefault.com">contact@opsbydefault.com</a></p>
      <p>No cookies, no trackers, no third-party requests. Privacy by default.</p>
    </div>
  </footer>
</body>
</html>
"""


def render_json(r: Report) -> str:
    data = {
        "schema": 2,
        "generated": r.generated,
        "source": {
            "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "cvss": "https://nvd.nist.gov/",
            "epss": "https://www.first.org/epss/",
            "exploits": "https://www.exploit-db.com/",
            "catalogVersion": r.catalog_version,
            "catalogReleased": r.catalog_released,
            "catalogCount": r.total,
        },
        "windowDays": r.window_days,
        "zeroDayDays": r.zero_day_days,
        "watchlistVendors": r.watchlist_vendors,
        "sourcesAvailable": r.sources,
        "entries": [e.to_dict() for e in r.entries],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_atom(r: Report) -> str:
    x = xml_escape
    entries = []
    for e in r.recent:
        score = f" (CVSS {e.cvss['score']:.1f})" if e.cvss else ""
        summary = f"{e.vendor} {e.product}: {e.description}"
        entries.append(
            f"""  <entry>
    <title>{x(e.cve)}: {x(e.name)}{x(score)}</title>
    <id>{x(e.nvd_url)}</id>
    <link href="{x(e.nvd_url)}"/>
    <updated>{x(e.added)}T00:00:00Z</updated>
    <summary>{x(summary)}</summary>
  </entry>"""
        )
    updated = r.recent[0].added + "T00:00:00Z" if r.recent else r.generated
    body = "\n".join(entries)
    return f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Known Exploited Vulnerabilities (OpsByDefault)</title>
  <subtitle>New entries in the CISA KEV catalog</subtitle>
  <id>{SITE}{PAGE_PATH}</id>
  <link rel="self" href="{SITE}{PAGE_PATH}feed.xml"/>
  <link href="{SITE}{PAGE_PATH}"/>
  <updated>{x(updated)}</updated>
  <author><name>opsbydefault.com</name></author>
{body}
</feed>
"""


def write_all(r: Report, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "index.html": render_html(r),
        "kev.json": render_json(r),
        "feed.xml": render_atom(r),
    }
    written = []
    for name, content in files.items():
        path = out_dir / name
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)  # never leave a half-written file behind
        written.append(path)
    return written


def snapshot_rows(r: Report) -> list[dict]:
    """One flat row per CVE: the fields that change over time, for the daily history.

    Flat keys (no nesting) so each line loads straight into a PostgreSQL table
    (see tracker/sql/schema.sql) or any other tool that reads JSON Lines.
    """
    rows = []
    for e in r.entries:
        rows.append(
            {
                "snapshot_date": r.today,
                "cve": e.cve,
                "vendor": e.vendor,
                "product": e.product,
                "date_added": e.added,
                "due_date": e.due or None,
                "published": e.published,
                "cvss_score": e.cvss["score"] if e.cvss else None,
                "cvss_severity": e.severity if e.cvss else None,
                "cvss_version": e.cvss["version"] if e.cvss else None,
                "epss": e.epss["epss"] if e.epss else None,
                "epss_percentile": e.epss["percentile"] if e.epss else None,
                "exploit": e.exploit,
                "ransomware": e.ransomware,
                "zero_day": e.zero_day,
            }
        )
    return rows


def write_snapshot(r: Report, out_dir: Path) -> Path:
    """Write history/kev-YYYY-MM-DD.jsonl: one JSON object per line, sorted by CVE."""
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = sorted(snapshot_rows(r), key=lambda row: row["cve"])
    path = out_dir / f"kev-{r.today}.jsonl"
    tmp = path.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    tmp.replace(path)
    return path
