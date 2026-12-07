# KEV tracker history

One file per day: history/kev-YYYY-MM-DD.jsonl, one CVE per line.
Written by the site deploy workflow on main; files older than 12 months are deleted.
Load into PostgreSQL with tracker/sql/schema.sql on the main branch.
