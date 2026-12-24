# pghop

[![Tests](https://github.com/amgraber/pghop/actions/workflows/test.yml/badge.svg)](https://github.com/amgraber/pghop/actions/workflows/test.yml) [![Patroni, Citus and Spock upgrades](https://github.com/amgraber/pghop/actions/workflows/distributed.yml/badge.svg)](https://github.com/amgraber/pghop/actions/workflows/distributed.yml) [![Tutorial and docs](https://github.com/amgraber/pghop/actions/workflows/docs.yml/badge.svg)](https://github.com/amgraber/pghop/actions/workflows/docs.yml)

pghop looks at your PostgreSQL cluster and tells you how to upgrade it safely, extensions included.

`pg_upgrade --check` needs the new version installed next to the old one, and it misses things: it passes clusters whose upgrade then fails halfway on a monitoring view. pghop runs from your laptop weeks earlier, over a normal read-only connection, and gives you the whole path in order:

```text
PostgreSQL 16.4

CVES: 86
   8.8  CVE-2026-120151   PostgreSQL: plpgsql record-field type confusion allows code execution (fixed in 16.16)
   ...

PLAN: 16.4 -> 18.7

  RESOLVE FIRST
  ! pg_upgrade refuses tables that store reg* types
      * app: public.jobs.handler

  NOW
  1. Update PostgreSQL 16.4 to 16.16
  2. Then: GIN index corruption can make queries miss rows or return unrelated ones
      * app: public.docs_search_idx

  BEFORE THE MAJOR UPGRADE
  3. Update vector 0.7.0 to 0.8.7
      ALTER EXTENSION "vector" UPDATE TO '0.8.7';
  ...
```

It covers:

- **Versions:** newer PostgreSQL and extension releases, and end-of-life dates
- **CVEs:** the ones that affect the versions you run
- **Known bugs:** the ones that need action, with the exact indexes to rebuild
- **Extensions:** which release to be on before and after, in dependency order
- **Blockers:** prepared transactions, unsupported column types, removed extensions and more
- **Order:** extensions that must be updated before PostgreSQL, even for a minor release
- **Your own objects:** views and functions that use system columns the new version removed
- **Replication:** slots, subscriptions, standbys, and steps for Patroni, Citus, Spock, pglogical and CloudNativePG
- **Side effects:** backups, removed settings, planner statistics
- **Text sorting:** indexes that a glibc or ICU change may have broken

It has rules for PostgreSQL 14 to 19, all extensions that ship with it, and these:

pgvector, PostGIS, TimescaleDB, Citus, Spock, pg_cron, pg_partman, pg_repack, pgaudit, hypopg, pgRouting

[Supported extensions](docs/extensions.md) lists the versions of each. Any other extension is reported as unknown, never as fine. pghop also plans the way out of PostgreSQL 12 and 13, but does not list their CVEs.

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
pghop check --all                               # every CVE, not only the worst five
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
- **Loaded library.** It reads an extension's SQL version, which can differ from the library on disk.
- **Past repairs.** If you already updated past a bug that needed a REINDEX, pghop cannot tell whether you ran it.
- **Text sorting.** PostgreSQL 14 and older do not record a version for the database default, so pghop says it cannot tell. Indexes that sort text only inside a `WHERE` clause are not listed.
- **Your own objects.** Views and functions are checked for removed system columns, by name, so a view can be listed that only looks alike. They are not checked against an extension's new version.
- **Distributed setups.** Patroni, Citus and Spock upgrades are run for real in CI. The steps for pglogical and CloudNativePG follow their documentation only. pghop looks at one node, so run it on each.
- **PostGIS CVEs.** Coverage is partial.

## Help

[Report a wrong or missing rule](https://github.com/amgraber/pghop/issues). For security problems, see [SECURITY.md](SECURITY.md). To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).

Apache License 2.0. PostgreSQL is a trademark of the PostgreSQL Community Association of Canada. pghop is not affiliated with the PostgreSQL project.
