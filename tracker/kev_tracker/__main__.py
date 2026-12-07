"""Command line entry point: python -m kev_tracker --out DIR.

Settings come from a TOML file and environment variables, so the same
container runs in GitHub Actions, on a laptop or on any container host.

Environment variables (all optional):
  NVD_API_KEY      raises the NVD rate limit; the job works without it
  KEV_CONFIG       path to the TOML settings (default: config.toml next to the package)
  KEV_SOURCE_FILE  read the KEV catalog from a local JSON file instead of downloading it
  KEV_SKIP_NVD     set to 1 to skip CVSS scores (useful offline)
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

from .build import build
from .fetch import fetch_kev, fetch_nvd_scores
from .render import write_all

log = logging.getLogger("kev_tracker")
DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config.toml"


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

    scores: dict[str, dict] = {}
    if os.environ.get("KEV_SKIP_NVD") != "1":
        days = min(max(int(cfg.get("recent_days", 30)), int(cfg.get("watchlist_days", 90))), 120)
        try:
            scores = fetch_nvd_scores(today - timedelta(days=days), today, os.environ.get("NVD_API_KEY") or None)
        except Exception as exc:  # scores are a bonus; the page is still useful without them
            log.warning("NVD lookup failed, continuing without CVSS scores: %s", exc)

    report = build(raw, cfg, today, generated, scores)
    for path in write_all(report, args.out):
        log.info("wrote %s", path)
    log.info("%d recent, %d on the watchlist", len(report.recent), len(report.watch))
    return 0


if __name__ == "__main__":
    sys.exit(main())
