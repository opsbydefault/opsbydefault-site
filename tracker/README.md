# KEV tracker

Builds `/security/kev/`: a daily digest of the
[CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
with CVSS scores from the [NVD](https://nvd.nist.gov/) and a vendor watchlist.

Output, all static files:

| File | What |
| --- | --- |
| `index.html` | The page. Plain HTML, no JavaScript, works under the site's strict CSP. |
| `kev.json` | The same data, machine-readable. |
| `feed.xml` | Atom feed of new additions, for any feed reader (alerts without email). |

## Design

- **Portable.** A Python job in a container that writes files. It runs the same in
  GitHub Actions, on a laptop, in a cron job or on any container platform, and the
  output can be served by any static host.
- **No third-party packages.** Only the Python standard library, so there is nothing
  to patch except the base image (pinned by digest, updated by Dependabot).
- **One NVD request per run.** The NVD `kevStartDate`/`kevEndDate` filter returns
  scores for every CVE added to KEV in the window at once.
- **Fails softly.** If CISA is unreachable, CISA's GitHub mirror is tried. If the
  NVD is down, the page is built without scores. If everything fails, the deploy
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
