# KEV tracker

Builds `/security/kev/`: every CVE added to the
[CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
in the last year, with filters for severity, age, exploitability and threat intelligence.

| Data | Source (all free and open) |
| --- | --- |
| Exploited in the wild, ransomware use, dates | CISA KEV |
| CVSS severity, publish date, exploit references | [NVD](https://nvd.nist.gov/) |
| Probability of exploitation in the next 30 days | [FIRST EPSS](https://www.first.org/epss/) |
| Public exploit code, verified flag | [Exploit-DB](https://www.exploit-db.com/) |
| Zero-day (approximation) | KEV added within `zero_day_days` of the NVD publish date |

Output, all static files:

| File | What |
| --- | --- |
| `index.html` | The page. Plain HTML that works without JavaScript; `/assets/kev-filter.js` (self-hosted) adds the filters, so the strict CSP stays. |
| `kev.json` | The same data, machine-readable. |
| `feed.xml` | Atom feed of new additions, for any feed reader (alerts without email). |

## Design

- **Portable.** A Python job in a container that writes files. It runs the same in
  GitHub Actions, on a laptop, in a cron job or on any container platform, and the
  output can be served by any static host.
- **No third-party packages.** Only the Python standard library, so there is nothing
  to patch except the base image (pinned by digest, updated by Dependabot).
- **Few requests.** The NVD `kevStartDate`/`kevEndDate` filter returns every CVE
  added to KEV in a 120-day window at once (about 4 requests for a year), EPSS takes
  100 CVEs per request, and Exploit-DB is one CSV download.
- **Fails softly.** If CISA is unreachable, CISA's GitHub mirror is tried. If the
  NVD, EPSS or Exploit-DB is down, the page is built without that source and says so. If everything fails, the deploy
  keeps the committed placeholder page and the rest of the site still deploys.
- **Untrusted input.** CVE ids and dates are validated, all text is escaped and
  only `https` links are kept.

## Run it

```sh
docker build -t kev-tracker tracker
mkdir -p out
docker run --rm --read-only --user "$(id -u):$(id -g)" -v "$PWD/out:/out" kev-tracker
```

Or without Docker (Python 3.11+): `cd tracker && python3 -m kev_tracker --out ../out`.

Settings are in `config.toml` (time windows and watchlist vendors). Optional
environment variables are listed in `kev_tracker/__main__.py`; the main one is
`NVD_API_KEY` (free, [request one here](https://nvd.nist.gov/developers/request-an-api-key)),
which raises the NVD rate limit. Without it the job still works.

## Tests

```sh
cd tracker && python3 -m unittest -v
```

## Schedule

The site deploy workflow runs every day at 05:17 UTC and can be started by hand
(Actions > Azure Static Web Apps CI/CD > Run workflow). GitHub pauses scheduled
workflows after 60 days without activity in the repository.

## History

Every daily run on `main` also writes `kev-YYYY-MM-DD.jsonl` (one CVE per line:
CVSS, EPSS, exploit status, ransomware, zero-day) and commits it to the `data`
branch under `history/`. Files older than 12 months are deleted on the same run, so
the branch holds about a year. Git keeps the record of every change, no database is
needed, and `sql/schema.sql` shows how to load the files into PostgreSQL later.

Run it yourself with `-e KEV_SNAPSHOT_DIR=/history -v "$PWD/history:/history"`.
