"""Command line entry point: python -m kev_tracker --out DIR.

Settings come from a TOML file and environment variables, so the same
container runs in GitHub Actions, on a laptop or on any container host.

Environment variables (all optional):
  NVD_API_KEY      raises the NVD rate limit; the job works without it
  KEV_CONFIG       path to the TOML settings (default: config.toml next to the package)
  KEV_SOURCE_FILE  read the KEV catalog from a local JSON file instead of downloading it
  KEV_SKIP_ENRICH  set to 1 to skip NVD, EPSS and Exploit-DB (useful offline)
  KEV_SNAPSHOT_DIR also write the daily history file kev-YYYY-MM-DD.jsonl there
  KEV_TODAY        override today's date (YYYY-MM-DD), for tests
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tomllib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .build import CVE_RE, build
from .fetch import fetch_epss, fetch_exploitdb, fetch_kev, fetch_nvd
from .render import write_all, write_snapshot

log = logging.getLogger("kev_tracker")
DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config.toml"


def _try(name, fn) -> dict:
    try:
        return fn()
    except Exception as exc:
        log.warning("%s lookup failed, continuing without it: %s", name, exc)
        return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kev_tracker", description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("out"), help="output directory")
    parser.add_argument("--config", type=Path, default=Path(os.environ.get("KEV_CONFIG", DEFAULT_CONFIG)))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    cfg = tomllib.loads(args.config.read_text(encoding="utf-8"))
    today = date.fromisoformat(os.environ["KEV_TODAY"]) if os.environ.get("KEV_TODAY") else date.today()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    source = os.environ.get("KEV_SOURCE_FILE")
    raw = json.loads(Path(source).read_text(encoding="utf-8")) if source else fetch_kev()

    skip = os.environ.get("KEV_SKIP_ENRICH") == "1"
    key = os.environ.get("NVD_API_KEY") or None
    window = min(int(cfg.get("window_days", 365)), 365)
    since = today - timedelta(days=window)
    cves = [str(v.get("cveID", "")) for v in raw.get("vulnerabilities", []) if str(v.get("dateAdded", "")) >= since.isoformat()]

    # Each source is optional: if one is down, the page is built without it.
    nvd = {} if skip else _try("NVD", lambda: fetch_nvd(since, today, key))
    epss = {} if skip else _try("EPSS", lambda: fetch_epss(sorted(c for c in cves if CVE_RE.match(c))))
    exploitdb = {} if skip else _try("Exploit-DB", fetch_exploitdb)

    report = build(raw, cfg, today, generated, nvd, epss, exploitdb)
    for path in write_all(report, args.out):
        log.info("wrote %s", path)
    snapshot_dir = os.environ.get("KEV_SNAPSHOT_DIR")
    if snapshot_dir:
        log.info("wrote %s", write_snapshot(report, Path(snapshot_dir)))
    log.info("%d entries in %d days, %d in the last %d days", len(report.entries), window, len(report.recent), report.recent_days)
    return 0


if __name__ == "__main__":
    sys.exit(main())
