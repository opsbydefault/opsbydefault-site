-- PostgreSQL table for the KEV tracker's daily history (branch "data", folder history/).
-- Not used by the site today: the history lives as JSON Lines files in Git.
-- This shows how to load it into PostgreSQL when a database is useful.

CREATE TABLE IF NOT EXISTS kev_snapshot (
    snapshot_date   date         NOT NULL,
    cve             text         NOT NULL CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    vendor          text         NOT NULL,
    product         text         NOT NULL,
    date_added      date         NOT NULL,
    due_date        date,
    published       date,
    cvss_score      numeric(3,1),
    cvss_severity   text,
    cvss_version    text,
    epss            numeric(6,5),
    epss_percentile numeric(6,5),
    exploit         text         NOT NULL CHECK (exploit IN ('verified', 'public', 'none')),
    ransomware      boolean      NOT NULL,
    zero_day        boolean      NOT NULL,
    PRIMARY KEY (snapshot_date, cve)
);

-- Load every file (run in psql from a checkout of the data branch):
--
--   CREATE TEMP TABLE kev_raw (doc jsonb);
--   \copy kev_raw (doc) FROM PROGRAM 'cat history/*.jsonl' WITH (FORMAT csv, QUOTE E'\x01', DELIMITER E'\x02')
--   INSERT INTO kev_snapshot
--   SELECT r.* FROM kev_raw, jsonb_populate_record(NULL::kev_snapshot, doc) AS r
--   ON CONFLICT (snapshot_date, cve) DO NOTHING;
--
-- The CSV options with characters that never appear make psql read each line
-- as-is, so backslashes and quotes inside the JSON are not treated as escapes.

-- Example: how did the EPSS score of one CVE change over time?
--   SELECT snapshot_date, epss FROM kev_snapshot WHERE cve = 'CVE-2026-1111' ORDER BY 1;
