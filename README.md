# pghop

[![Extension combinations](https://github.com/amgraber/pghop/actions/workflows/combinations.yml/badge.svg)](docs/tested-combinations.md) [![Tests](https://github.com/amgraber/pghop/actions/workflows/test.yml/badge.svg)](https://github.com/amgraber/pghop/actions/workflows/test.yml) [![Patroni, Citus and Spock upgrades](https://github.com/amgraber/pghop/actions/workflows/distributed.yml/badge.svg)](https://github.com/amgraber/pghop/actions/workflows/distributed.yml) [![Tutorial and docs](https://github.com/amgraber/pghop/actions/workflows/docs.yml/badge.svg)](https://github.com/amgraber/pghop/actions/workflows/docs.yml)

**Which versions of your PostgreSQL extensions work together, and how do you get there?**

One extension is easy. With TimescaleDB, PostGIS, pgvector and pgaudit in one database, each version has to fit the others and PostgreSQL itself. pghop works it out:

```text
YOUR EXTENSIONS TOGETHER
  They all have a release for PostgreSQL 18. The release to be on, for each version:

                 installed  PG 16 (now)  PG 17   PG 18   PG 19
    timescaledb  2.17.2     2.32.3       2.32.3  2.32.3  none
    pgaudit      16.0       16.2         17.2 *  18.1 *  19.0 *
    postgis      3.4.2      3.7.1        3.7.1   3.7.1   3.7.1
    vector       0.7.0      0.8.7        0.8.7   0.8.7   0.8.7

  * No release runs on both your PostgreSQL and that one, so it changes during the upgrade.

  What holds you back:
    PostgreSQL 19: timescaledb, no known release supports it yet

  Tested: pghop's CI upgraded these together from PostgreSQL 16 to 18 on 2026-12-24.
```

Then it lists what is wrong with the versions you have, and plans the way out in the right order, with the commands.

Try it without a database:

```sh
pghop together --pg 16 timescaledb@2.17.2 pgaudit@16.0 postgis@3.4.2 pgvector@0.7.0
```

## What it knows that a version list does not

- **Trouble between extensions.** COPY into a TimescaleDB table can crash the server when pgaudit is active. PostGIS 3.4 refuses to install while pgaudit logs.
- **Load order.** Citus must come first in `shared_preload_libraries`, and TimescaleDB before pgaudit.
- **Update order.** Once a TimescaleDB package is replaced, no session in that database works until its `ALTER EXTENSION` has run, so that goes first.
- **Stops on the way.** Some extensions need the same release on both sides of a major upgrade. When none exists, pghop finds the PostgreSQL version to stop at.
- **What a jump costs.** pg_partman 5 no longer supports trigger-based partitioning, and its update drops the privileges you granted on it. pghop says so when your update crosses that version, and only then.
- **Bugs and CVEs** in the extension versions you run, with the indexes to rebuild.

The plan is not theory. CI takes clusters with up to nine extensions from packages up to two years old to current ones, follows pghop's plan, and compares query results before and after: [tested combinations](docs/tested-combinations.md).

## Which extensions

pgvector, PostGIS, TimescaleDB, Citus, Spock, pg_cron, pg_partman, pg_repack, pgaudit, hypopg, pgRouting, and all that ship with PostgreSQL. See [versions and what is known about each](docs/extensions.md).

Any other extension is listed as not covered, never as fine. [Ask for it](https://github.com/amgraber/pghop/issues) or [write rules for it](docs/rules-format.md).

## And PostgreSQL itself

Extensions mostly break when PostgreSQL moves, so the plan includes that step, for PostgreSQL 14 to 19: the minor release to be on, what `pg_upgrade` will refuse, and views that use removed system columns. pghop is not a health check for the server. It sums up the server's own CVEs in one line, and `--all` lists them.

New here? Start with the [tutorial](docs/tutorial.md). The [documentation](docs/README.md) also has [flow diagrams](docs/how-it-decides.md), the [system design](docs/design.md), a [command reference](docs/commands.md) and [troubleshooting](docs/troubleshooting.md).

[Failures people reported](docs/real-failures.md) shows which real incidents it was tested against, and which it was not.

## Install

Download a binary from the [releases page](https://github.com/amgraber/pghop/releases), or:

```sh
go install github.com/amgraber/pghop/cmd/pghop@latest
```

## Use

```sh
export DATABASE_URL="postgres://user@host/db"   # keeps the DSN out of your shell history and process list
pghop check
pghop check --target 19
pghop check --all                               # every CVE, also those of PostgreSQL itself
pghop check --format json --fail-on high        # for CI: exit code 1 on high or critical findings
```

### Many clusters

```yaml
# fleet.yaml
clusters:
  - {name: billing, dsn: "postgres://pghop:${BILLING_PW}@db1/postgres"}
  - {name: search, dsn: "service=search", target: 18}
  - {name: offline, snapshot: offline.json}
```

```sh
pghop check --fleet fleet.yaml                        # one line per cluster
pghop check --fleet fleet.yaml --format prometheus    # metrics for the node exporter
pghop check --fleet fleet.yaml --format markdown      # dated report for an audit
```

A cluster that cannot be reached is shown as not checked and does not stop the others. `--policy` adds patch deadlines and accepted risks; see [audits](docs/compliance.md).

### Connection

Without `DATABASE_URL` or `--dsn`, pghop uses the usual `PG*` variables and `~/.pgpass`. Add `sslmode=disable` for a local server without TLS.

pghop checks every database in the cluster. The role needs to connect to each one, and membership in `pg_monitor` lets it see all settings and standbys. It does not need superuser. Without `pg_monitor` the scan still works and says what it could not see. Scan the primary: a standby does not know its siblings.

If you cannot reach the server from where you work, split the job:

```sh
pghop snapshot > prod.snapshot.json             # where the server is
pghop check --snapshot prod.snapshot.json       # anywhere
```

## Safety

- Every scan runs in one read-only transaction per database, with a 30 second statement timeout and a 3 second lock timeout.
- It fixes `search_path`, so functions planted in a database cannot run with the scanning role's rights.
- pghop prints commands. It never runs them.
- It sends nothing anywhere. It only goes online if you point `--rules` at a URL.
- A snapshot holds versions and the names of databases, extensions, indexes, columns, views, functions, settings, preloaded libraries, replication slots, standbys and prepared transactions. It holds no table data and no other setting values.
- Rules cannot carry SQL for pghop to run. They can only name checks that are compiled in.

Always rehearse an upgrade on a copy. A plan is a checklist, not a guarantee.

## Rules

What pghop knows is in [`rules/data`](rules/data), one file per product, and every entry links to its source. The files are built into the binary. `--rules` or `PGHOP_RULES` picks another place:

| Place | Value |
|---|---|
| Built in (default) | `builtin:` |
| Latest published rules, signed (not published yet) | `feed:` |
| Signed rules on your own server | `https://example.com/rules.json` with `PGHOP_RULES_KEY` |
| Folder of YAML files | `file:./rules` |
| PostgreSQL database | `postgres://user@host/db` |

`pghop rules copy --from builtin: --to postgres://...` copies between them. The [rules format](docs/rules-format.md) is versioned, so you can write your own.

## Limits

- **Rules have a date.** pghop knows what its rules know, prints how old they are, and warns after 30 days.
- **Backports.** Distributions and cloud providers fix CVEs without changing the upstream version, so some CVEs shown may already be fixed for you.
- **Cloud catalogs.** pghop does not know which versions your provider offers.
- **Loaded library.** It reads an extension's SQL version, which can differ from the library on disk. For Citus it also reads the package release, and for pg_cron it recognizes 1.6.8 and later. Otherwise it asks you to check.
- **Past repairs.** If you already updated past a bug that needed a REINDEX, pghop cannot tell whether you ran it.
- **Text sorting.** PostgreSQL 14 and older do not record a version for the database default, so pghop says it cannot tell. Indexes that sort text only inside a `WHERE` clause are not listed.
- **Your own objects.** Views and functions are checked for removed system columns, by name, so a view can be listed that only looks alike. They are not checked against an extension's new version.
- **Distributed setups.** Patroni, Citus and Spock upgrades are run for real in CI. The steps for pglogical and CloudNativePG follow their documentation only. pghop looks at one node, so run it on each.
- **PostGIS CVEs.** Coverage is partial.
- **Your data.** The tests use made-up data on one server without traffic.
- **Combinations.** pghop says when your set of extensions was not upgraded together in CI. That means nobody tried here, not that it fails.

## Help

[Report a wrong or missing rule](https://github.com/amgraber/pghop/issues). For security problems, see [SECURITY.md](SECURITY.md). To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).

Apache License 2.0. PostgreSQL is a trademark of the PostgreSQL Community Association of Canada. pghop is not affiliated with the PostgreSQL project.
