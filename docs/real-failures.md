# Failures people reported, and what pghop does about them

Each case comes from a public report. "Real run" means it was reproduced or replayed on real servers built from source, on x86-64 Linux. "Unit test" means only the decision was tested, with a made-up snapshot. "Rule only" means the advice follows the project's documentation, and nobody has tried it with pghop.

| What went wrong | Source | What pghop does | Tested |
|---|---|---|---|
| TimescaleDB jobs all fail after the November 2026 minor releases | [TimescaleDB](https://github.com/timescale/timescaledb/pull/11015) | Puts the TimescaleDB update before the PostgreSQL one | Real run: 2.27.2 on 16.16 failed 4 of 4 jobs; after the plan all succeeded, also on 18.7 |
| After a package update every session fails with `could not access file "$libdir/timescaledb-…"` | pghop's own [combination tests](tested-combinations.md) | Updates TimescaleDB before every other extension, and explains the error | Real run: 2.15.2 to 2.32.0 |
| pgRouting returns every step twice and adds up both costs | [pgRouting](https://github.com/pgRouting/pgrouting/issues/3180) | Names the bug and the release that fixes it | Real run: 11 steps instead of 6 on 3.6.1 and 3.6.2, right on 4.0.3 |
| `pg_upgrade` refuses a table in TimescaleDB's own catalog | pghop's own [combination tests](tested-combinations.md) | Says to update TimescaleDB, and not to touch its tables | Real run: 2.15.0 on 16 to 2.32 on 18 |
| `CREATE EXTENSION postgis` stops because pgaudit logs | pghop's own [combination tests](tested-combinations.md) | Names it when both are installed | Real run: PostGIS 3.4.2 |
| The pg_partman worker dies on every run after the same releases | [pg_partman](https://github.com/pgpartman/pg_partman/issues/891) | Same, but only if the worker is preloaded | Real run: reproduced with 5.5.0, gone with 5.5.1 |
| C extensions break because that release changed their interface | [pganalyze](https://pganalyze.com/blog/5mins-postgres-18-7-security-release-cve-2026-6460) | Lists your outside extensions and says to install rebuilt ones in the same step | Unit test |
| `pg_upgrade --check` passes, then the upgrade dies on a monitoring view | [Aurora 15 to 16](https://medium.com/@dhiraj_db) | Names views and functions that use removed system columns | Real run: 16 to 18, 14 to 19 and others |
| `postgis_topology` from 3.5 or older makes `pg_upgrade` fail | [PostGIS](https://trac.osgeo.org/postgis/ticket/6142) | Goes straight to 3.7.1 | Real run: 3.4.2 on 16.16 to 3.7.1 on 18.7, topology data intact |
| No TimescaleDB release runs on both the old and new major | [TimescaleDB matrix](https://www.tigerdata.com/docs/deploy/self-hosted/upgrades/upgrade-pg) | Plans two upgrades with a stop in between | Real run: 14 to 17 to 18, compressed data intact |
| `ALTER EXTENSION pgaudit` has no update path after a major upgrade | [PostgreSQL list](https://postgrespro.com/list/thread-id/2710284) | Drops and creates it again | Real run: 16.2 to 18.1 |
| pgaudit leaves DDL out of the audit log | [pgaudit](https://github.com/pgaudit/pgaudit/commit/c4c9c5a) | Reports it as a high finding | Unit test |
| Citus forgets its shards after `pg_upgrade` | [StackGres](https://gitlab.com/ongresinc/stackgres/-/issues/3242) | Adds the prepare and finish calls on every node | Real run: coordinator and two workers, 16.16 to 18.7, every shard and row kept. Without the prepare call the upgrade breaks |
| Patroni refuses the new cluster | [Patroni](https://patroni.github.io/latest/existing_data.html) | Detects Patroni and gives its steps | Real run: three nodes and etcd, 16.16 to 18.7, then a switchover. Without `patronictl remove` it reports a system ID mismatch |
| After a Patroni upgrade the cluster runs with 100 connections | found in our own run | Says to restart once more when Patroni shows Pending restart | Real run |
| Spock loses its replication positions in `pg_upgrade` | [Spock](https://github.com/pgEdge/spock/blob/main/docs/modify/pg_upgrade_rolling_tutorial.md) | Saves and restores them, one node at a time | Real run: three active-active nodes, 17.12 to 18.7, under constant writes; all nodes identical afterwards. Without it replication does not start |
| wal2json, decoderbufs and other plugins are refused after the August 2026 minor releases | [wal2json](https://github.com/eulerto/wal2json) | Says what to set, and when, before the update; reports slots that are refused now | Real run: 16.4 to 16.16 with wal2json |
| WAL archiving stops after the upgrade | [pgBackRest](https://pgstef.github.io/2019/03/01/postgresql_major_version_upgrade_impact_on_pgbackrest.html) | Detects pgBackRest and adds `stanza-upgrade` and a new full backup | Detection only |
| Slots, subscriptions and origins lose their position | [pg_upgrade](https://www.postgresql.org/docs/current/pgupgrade.html) | Different steps before and from PostgreSQL 17 | Detection: real run with a standby, a slot and a subscription |
| `role "postgres" does not exist` | pg_upgrade | Says to create the new cluster with the same first superuser | Real run |
| glibc changed and unique indexes went wrong | [PostgreSQL wiki](https://wiki.postgresql.org/wiki/Locale_data_changes) | Compares recorded and current sort versions | Unit test only: no real glibc change |

pghop's blockers were also compared with `pg_upgrade --check` itself, one planted object at a time: old array aggregates, postfix operators, encoding conversions, `aclitem`, prepared transactions, NOT NULL mismatches, an interrupted `DROP DATABASE`, a different superuser and `inet` GiST indexes. Both named the same problem every time.

## Bad conditions

| Condition | Result |
|---|---|
| Role without any privileges, PostgreSQL 13 to 19 | Scan completes and says what it could not see |
| Scan of a standby | Works, and says to scan the primary too |
| Through PgBouncer in transaction mode | Works, and leaves no settings behind in the pool |
| A view locked by a migration | Waits 3 seconds, skips that check and names it |
| Server killed during the scan | Marks the database as not read. A gate (`--fail-on`) exits 2, never 0 |
| 5,000 tables and 15,000 indexes in one of 32 databases | 1.3 s locally, 2.1 s with 25 ms of network delay |
| 100,000 tables, 500,000 relations in one database | 8 s |
| 5,000 views | 0.4 s |
| Random snapshots and rules files (fuzzing) | One crash found, in the YAML library, and fixed |

## Not tested

Any cloud provider, CloudNativePG, pglogical and BDR, Windows servers, a real glibc change, and Citus or Spock nodes that also have Patroni standbys.
