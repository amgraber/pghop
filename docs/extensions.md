# Supported extensions

<!-- Written by: go test ./rules -run Page -update -->

pghop knows the releases, supported PostgreSQL versions and upgrade steps of these 11 extensions.

| Extension | Name in PostgreSQL | Newest release | PostgreSQL versions | CVEs known | Bugs known |
|---|---|---|---|---|---|
| [citus](#citus) | `citus` | 15.0.0 | 14 to 19 | 0 | 2 |
| [hypopg](#hypopg) | `hypopg` | 1.4.6 | 12 to 19 | 0 | 2 |
| [pg_cron](#pg_cron) | `pg_cron` | 1.6.8 | 12 to 19 | 0 | 6 |
| [pg_partman](#pg_partman) | `pg_partman` | 5.5.1 | 12 to 19 | 7 | 3 |
| [pg_repack](#pg_repack) | `pg_repack` | 1.5.3 | 12 to 18 | 0 | 2 |
| [pgaudit](#pgaudit) | `pgaudit` | 19.0 | 12 to 19 | 0 | 1 |
| [pgrouting](#pgrouting) | `pgrouting` | 4.1.0 | 13 to 18 | 1 | 5 |
| [pgvector](#pgvector) | `vector` | 1.0.0 | 12 to 19 | 3 | 2 |
| [postgis](#postgis) | `postgis` | 3.7.1 | 12 to 19 | 5 | 5 |
| [spock](#spock) | `spock` | 5.0.15 | 15 to 18 | 0 | 2 |
| [timescaledb](#timescaledb) | `timescaledb` | 2.32.3 | 13 to 18 | 7 | 8 |

The PostgreSQL versions are for all listed releases together; the details show each one. 0 CVEs means none are recorded in the rules, not that the extension is free of them. What was searched is listed below.

## Extensions that ship with PostgreSQL

These are covered by the PostgreSQL rules, including their CVEs:

`adminpack`, `amcheck`, `autoinc`, `bloom`, `btree_gin`, `btree_gist`, `citext`, `cube`, `dblink`, `dict_int`, `dict_xsyn`, `earthdistance`, `file_fdw`, `fuzzystrmatch`, `hstore`, `insert_username`, `intagg`, `intarray`, `isn`, `lo`, `ltree`, `moddatetime`, `old_snapshot`, `pageinspect`, `pg_buffercache`, `pg_freespacemap`, `pg_logicalinspect`, `pg_prewarm`, `pg_stat_statements`, `pg_surgery`, `pg_trgm`, `pg_visibility`, `pg_walinspect`, `pgcrypto`, `pgrowlocks`, `pgstattuple`, `plperl`, `plperlu`, `plpgsql`, `plpython3u`, `pltcl`, `pltclu`, `postgres_fdw`, `refint`, `seg`, `sslinfo`, `tablefunc`, `tcn`, `tsm_system_rows`, `tsm_system_time`, `unaccent`, `uuid-ossp`, `xml2`

## Any other extension

pghop still lists it and plans everything else. It marks the extension as unknown and asks you to confirm that it supports the new PostgreSQL version. It never reports it as fine.

You can [write rules for it](rules-format.md), or [ask for it](https://github.com/amgraber/pghop/issues).

## Details

### citus

| Release | PostgreSQL |
|---|---|
| 15.0.0 | 17 to 19 |
| 14.4.1 | 16 to 18 |
| 13.6.0 | 15 to 17 |
| 12.1.18 | 14 to 16 |

Coverage: Current release of each major line. The SQL version of 12.1 does not show the patch release. No CVE record was found. Rules from 2026-12-23. [Source](https://github.com/citusdata/citus/blob/v15.0.0/CHANGELOG.md)

### hypopg

| Release | PostgreSQL |
|---|---|
| 1.4.6 | 12 to 19 |

Coverage: Releases, PostgreSQL support and the bugs in its changelog from 1.4.5 on that matter most. No CVE record was found. Rules from 2026-12-23. [Source](https://github.com/HypoPG/hypopg/releases)

### pg_cron

| Release | PostgreSQL |
|---|---|
| 1.6.8 | 12 to 19 |

Coverage: Releases, PostgreSQL support, and the bugs in its changelog from 1.6.0 on that matter most. The SQL version is 1.6 for every 1.6.x package. pghop recognizes 1.6.8 and later by a setting, and lists what applies to older ones. No CVE record was found. Rules from 2026-12-23. [Source](https://github.com/citusdata/pg_cron/blob/main/CHANGELOG.md)

### pg_partman

| Release | PostgreSQL |
|---|---|
| 5.5.1 | 14 to 19 |
| 4.7.4 | 12 to 16 |

Coverage: The current 5.x and 4.x releases, the CVE records of September 2026, and the November 2026 background worker failure. Whether 4.7 works on PostgreSQL 17 or later is not documented. Rules from 2026-12-23. [Source](https://github.com/pgpartman/pg_partman/blob/v5.5.1/CHANGELOG.md)

### pg_repack

| Release | PostgreSQL |
|---|---|
| 1.5.3 | 12 to 18 |

Coverage: Releases, PostgreSQL support, and two bugs from the release notes. No CVE record was found for pg_repack itself. Rules from 2026-12-23. [Source](https://github.com/reorg/pg_repack/blob/ver_1.5.3/doc/pg_repack.rst)

### pgaudit

| Release | PostgreSQL |
|---|---|
| 19.0 | 19 |
| 18.1 | 18 |
| 17.2 | 17 |
| 16.2 | 16 |
| 1.7.2 | 15 |
| 1.6.4 | 14 |
| 1.5.3 | 13 |
| 1.4.3 | 12 |

Coverage: One release line per PostgreSQL major. No CVE names pgaudit itself; distributions list it because they ship it with PostgreSQL. Rules from 2026-12-23. [Source](https://github.com/pgaudit/pgaudit/tags)

### pgrouting

| Release | PostgreSQL |
|---|---|
| 4.1.0 | 14 to 18 |
| 3.8.0 | 13 to 18 |

Coverage: The current 4.x and 3.x releases, the CVE records of December 2026, and the bugs in its release notes from 3.7.1 on. Support for PostgreSQL 19 is not documented. Rules from 2026-12-23. [Source](https://github.com/pgRouting/pgrouting/blob/v4.1.0/NEWS.md)

### pgvector

| Release | PostgreSQL |
|---|---|
| 1.0.0 | 15 to 19 |
| 0.8.7 | 13 to 19 |
| 0.7.4 | 12 to 17 |

Coverage: CVEs named in the pgvector changelog's linked issues. Rules from 2026-12-23. [Source](https://github.com/pgvector/pgvector/blob/master/CHANGELOG.md)

### postgis

Includes `postgis_raster`, `postgis_topology`, `postgis_sfcgal`, `postgis_tiger_geocoder`, `address_standardizer`, `address_standardizer_data_us`.

| Release | PostgreSQL |
|---|---|
| 3.7.1 | 14 to 19 |
| 3.6.5 | 12 to 18 |
| 3.5.8 | 12 to 18 |
| 3.4.7 | 12 to 17 |

Coverage: Five CVEs found by hand, so expect gaps. Fixed versions on the 3.4 to 3.6 branches were matched from PostGIS release notes, not from the CVE records. Rules from 2026-12-23. [Source](https://github.com/postgis/postgis/blob/master/NEWS)

### spock

| Release | PostgreSQL |
|---|---|
| 5.0.15 | 15 to 18 |

Coverage: The current 5.0 release. It needs PostgreSQL built with Spock's patches, so it does not run on standard packages. No search for CVEs was made. Rules from 2026-12-24. [Source](https://github.com/pgEdge/spock/blob/main/docs/spock_release_notes.md)

### timescaledb

| Release | PostgreSQL |
|---|---|
| 2.32.3 | 16 to 18 |
| 2.31.2 | 16 to 18 |
| 2.30.3 | 16 to 18 |
| 2.29.3 | 16 to 18 |
| 2.28.5 | 15 to 18 |
| 2.27.3 | 15 to 18 |
| 2.26.4 | 15 to 18 |
| 2.25.2 | 15 to 18 |
| 2.24.0 | 15 to 18 |
| 2.23.1 | 15 to 18 |
| 2.22.1 | 15 to 17 |
| 2.21.4 | 15 to 17 |
| 2.20.3 | 15 to 17 |
| 2.19.3 | 14 to 17 |
| 2.18.2 | 14 to 17 |
| 2.17.2 | 14 to 17 |
| 2.16.1 | 14 to 16 |
| 2.15.3 | 13 to 16 |
| 2.14.2 | 13 to 16 |
| 2.13.1 | 13 to 16 |

Coverage: Lines for PostgreSQL 13 to 18, all published security advisories and CVE records found, and the November 2026 scheduler failure. Rules from 2026-12-23. [Source](https://www.tigerdata.com/docs/deploy/self-hosted/upgrades/upgrade-pg)
