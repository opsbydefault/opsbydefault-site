"""Write the report as a static HTML page, a JSON file and an Atom feed.

The page needs no JavaScript, so it works under the site's strict
Content-Security-Policy. Every value from the feeds is HTML/XML-escaped.
"""

from __future__ import annotations

import json
from html import escape
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from .build import Entry, Report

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
    sev = entry.cvss.get("severity", "").lower()
    cls = sev if sev in {"critical", "high", "medium", "low"} else "none"
    return (
        f'<span class="sev sev-{cls}" title="CVSS {_e(entry.cvss["version"])} base score from the NVD">'
        f'{entry.cvss["score"]:.1f} {_e(sev or "")}</span>'
    )


def _entry_html(e: Entry) -> str:
    flags = ""
    if e.ransomware:
        flags += ' <span class="flag">used in ransomware</span>'
    if e.watchlist:
        flags += ' <span class="flag flag-watch">watchlist</span>'
    meta = [f"{_e(e.vendor)} &middot; {_e(e.product)}", f"added {_e(e.added)}"]
    if e.due:
        meta.append(f"fix by {_e(e.due)}")
    if e.advisory:
        meta.append(f'<a href="{_e(e.advisory)}" rel="noopener noreferrer nofollow">vendor advisory</a>')
    cwes = f"<p><strong>Weakness:</strong> {_e(', '.join(e.cwes))}</p>" if e.cwes else ""
    return f"""        <li class="kev">
          <div class="kev-head"><a class="kev-id" href="{_e(e.nvd_url)}" rel="noopener noreferrer">{_e(e.cve)}</a> {_severity(e)}{flags}</div>
          <p class="kev-name">{_e(e.name)}</p>
          <p class="kev-meta">{' &middot; '.join(meta)}</p>
          <details>
            <summary>Details</summary>
            <p>{_e(e.description)}</p>
            <p><strong>Required action (CISA):</strong> {_e(e.action)}</p>
            {cwes}
          </details>
        </li>"""


def _list_html(entries: list[Entry], empty: str) -> str:
    if not entries:
        return f'      <p class="kev-empty">{_e(empty)}</p>'
    items = "\n".join(_entry_html(e) for e in entries)
    return f'      <ul class="kev-list">\n{items}\n      </ul>'


def render_html(r: Report) -> str:
    current = ' aria-current="page"'
    nav = "\n".join(
        f'        <li><a href="{href}"{current if label == "security" else ""}>{label}</a></li>'
        for href, label in NAV
    )
    vendors = ", ".join(r.watchlist_vendors)
    ransomware = sum(1 for e in r.recent if e.ransomware)
    score_note = (
        "CVSS scores come from the NVD."
        if r.scores_available
        else "CVSS scores from the NVD were not available on this run, so they show as n/a."
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Known Exploited Vulnerabilities tracker | OpsByDefault</title>
  <meta name="description" content="Daily digest of the CISA Known Exploited Vulnerabilities catalog with CVSS scores from the NVD and a vendor watchlist.">
  <meta name="color-scheme" content="light dark">
  <link rel="canonical" href="{SITE}{PAGE_PATH}">
  <link rel="alternate" type="application/atom+xml" title="KEV additions" href="{PAGE_PATH}feed.xml">
  <link rel="stylesheet" href="/assets/style.css">
  <link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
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
      <p class="lead">Vulnerabilities that attackers are exploiting right now, from the CISA KEV catalog, with CVSS scores from the NVD. Rebuilt every day.</p>

      <div class="pills kev-stats">
        <span>catalog {_e(r.catalog_version)}</span>
        <span>{r.total} entries</span>
        <span>{len(r.recent)} added in {r.recent_days} days</span>
        <span>{ransomware} used in ransomware</span>
      </div>

      <h2 id="watchlist">Watchlist</h2>
      <p class="kev-note">Additions in the last {r.watchlist_days} days for: {_e(vendors)}.</p>
{_list_html(r.watch, "Nothing from the watchlist vendors in this period.")}

      <h2 id="latest">Latest additions</h2>
      <p class="kev-note">Everything CISA added in the last {r.recent_days} days, newest first.</p>
{_list_html(r.recent, "No additions in this period.")}

      <h2 id="about">How this works</h2>
      <p>A small Python job in a container downloads the catalog and the scores once a day and writes this page as plain HTML. It uses only open data and open formats, so the same container can run anywhere.</p>
      <ul>
        <li>Machine-readable: <a href="{PAGE_PATH}kev.json">kev.json</a></li>
        <li>Follow new additions in any feed reader: <a href="{PAGE_PATH}feed.xml">Atom feed</a></li>
        <li>Sources: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener noreferrer">CISA KEV catalog</a> and the <a href="https://nvd.nist.gov/" rel="noopener noreferrer">National Vulnerability Database</a>. {score_note}</li>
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
        "schema": 1,
        "generated": r.generated,
        "source": {
            "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "cvss": "https://nvd.nist.gov/",
            "catalogVersion": r.catalog_version,
            "catalogReleased": r.catalog_released,
            "catalogCount": r.total,
        },
        "recentDays": r.recent_days,
        "watchlistDays": r.watchlist_days,
        "watchlistVendors": r.watchlist_vendors,
        "recent": [e.to_dict() for e in r.recent],
        "watchlist": [e.to_dict() for e in r.watch],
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
