# Tested combinations

<!-- Written by: go test ./rules -run Page -update -->

These upgrades were run for real, with every listed extension in the same database. Each run:

1. installs the oldest packages that PostgreSQL's apt archive still has for Ubuntu 24.04, and fills two databases: up to 2.5 million rows a table, with views, materialized views and indexes that depend on the extensions
2. asks pghop for a plan, then replaces the packages with the newest ones
3. follows the plan, including the major upgrade
4. checks that queries give the same answers as before and that each extension still works: indexes are used, cron jobs run, partition maintenance runs, statements are audited

The [workflow](../.github/workflows/combinations.yml) repeats them every week with whatever is newest then, so it also notices when a new release breaks a combination.

## PostgreSQL 14 to 18

8 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.0 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.0.1 | 5.5.1 |
| pg_repack | 1.5.0 | 1.5.3 |
| pgaudit | 1.6.2 | 18.1 |
| pgrouting | 3.6.1 | 4.0.3 |
| postgis | 3.4.2 | 3.7.0 |
| vector | 0.6.0 | 0.8.7 |

## PostgreSQL 15 to 18

8 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.0 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.0.1 | 5.5.1 |
| pg_repack | 1.5.0 | 1.5.3 |
| pgaudit | 1.7 | 18.1 |
| pgrouting | 3.6.1 | 4.0.3 |
| postgis | 3.4.2 | 3.7.0 |
| vector | 0.6.0 | 0.8.7 |

## PostgreSQL 16 to 17

9 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.0 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.0.1 | 5.5.1 |
| pg_repack | 1.5.0 | 1.5.3 |
| pgaudit | 16.0 | 17.2 |
| pgrouting | 3.6.1 | 4.0.3 |
| postgis | 3.4.2 | 3.7.0 |
| timescaledb | 2.15.2 | 2.32.0 |
| vector | 0.6.0 | 0.8.7 |

## PostgreSQL 16 to 18

9 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

With TimescaleDB's own packages: compressed chunks, a continuous aggregate, and scheduled jobs.

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.0 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.0.1 | 5.5.1 |
| pg_repack | 1.5.0 | 1.5.3 |
| pgaudit | 16.0 | 18.1 |
| pgrouting | 3.6.1 | 4.0.3 |
| postgis | 3.4.2 | 3.7.0 |
| timescaledb | 2.15.0 | 2.32.3 |
| vector | 0.6.0 | 0.8.7 |

## PostgreSQL 16 to 19

6 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.0 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.0.1 | 5.5.1 |
| pgaudit | 16.0 | 19.0 |
| postgis | 3.4.2 | 3.7.0 |
| vector | 0.6.0 | 0.8.7 |

## PostgreSQL 17 to 18

9 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

With TimescaleDB's own packages: compressed chunks, a continuous aggregate, and scheduled jobs.

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.1 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.1.0 | 5.5.1 |
| pg_repack | 1.5.1 | 1.5.3 |
| pgaudit | 17.0 | 18.1 |
| pgrouting | 3.6.2 | 4.0.3 |
| postgis | 3.4.3 | 3.7.0 |
| timescaledb | 2.17.0 | 2.32.3 |
| vector | 0.7.0 | 0.8.7 |

## PostgreSQL 18 to 19

6 extensions together, on 2026-12-24. [Log](https://github.com/amgraber/pghop/actions/runs/51580383461)

| Extension | Before | After |
|---|---|---|
| hypopg | 1.4.2 | 1.4.6 |
| pg_cron | 1.6 | 1.6 (no change) |
| pg_partman | 5.3.0 | 5.5.1 |
| pgaudit | 18.0 | 19.0 |
| postgis | 3.5.3 | 3.7.0 |
| vector | 0.8.1 | 0.8.7 |

## What this does not show

- Packages can be older than the newest release. pgRouting, PostGIS and TimescaleDB lagged behind when this was written, so the newest package stood in for the version in the plan.
- pg_cron shows 1.6 before and after, because its SQL version hides the package version.
- PostgreSQL 16 to 17 uses the Apache edition of TimescaleDB, which has no compression.
- Citus and Spock need their own cluster setups and are [tested separately](../.github/workflows/distributed.yml).
- This is made-up data on one server without traffic. Rehearse with a copy of your own.
