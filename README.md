# pghop

pghop checks a PostgreSQL cluster and works out how to upgrade it, extensions included. It reports:

- newer PostgreSQL and extension releases
- CVEs that affect the versions you run
- known bugs that need action, with the exact indexes to rebuild
- extension dependencies: update order, what else needs an extension, and whether GEOS is new enough for PostGIS
- text indexes that a glibc or ICU change may have broken
- an ordered upgrade plan, with anything that would block `pg_upgrade` listed first

**Status: early.** It has rules for PostgreSQL 15 to 19, pgvector and PostGIS. Rehearse every plan on a copy.

## Use

```sh
go install github.com/amgraber/pghop/cmd/pghop@latest

pghop check --dsn "postgres://user@host/db"
pghop check --dsn "..." --target 19         # plan for a specific major
pghop check --dsn "..." --format json --fail-on high
```

Without `--dsn`, pghop uses `DATABASE_URL`, then the usual `PG*` variables. Add `sslmode=disable` for a local server without TLS.

No connection from your machine to the server? Split the job in two:

```sh
pghop snapshot --dsn "..." > prod.snapshot.json    # where the server is
pghop check --snapshot prod.snapshot.json          # anywhere
```

A snapshot holds versions, extensions, database names and index names. It holds no table data.

## Safety

- Every session is opened read-only with a 30 second statement timeout.
- Superuser is not needed.
- Rules cannot contain SQL. They can only name checks compiled into pghop, so a tampered rules store cannot run queries on your server.
- pghop prints commands. It never runs them.

## Rules

The knowledge lives in [`internal/rules/data`](internal/rules/data), one YAML file per product. Every CVE, bug and upgrade note links to a source. The files are built into the binary, and `--rules` or `PGHOP_RULES` points to another store:

| Store | URL |
|---|---|
| Built in (default) | `builtin:` |
| Folder of YAML files | `file:./rules` |
| PostgreSQL | `postgres://user@host/db` |

```sh
pghop rules copy --to "postgres://user@host/rules"
pghop check --rules "postgres://user@host/rules" --dsn "..."
```

To add a database, implement `Store` in [`store.go`](internal/rules/store.go) and register its URL scheme. For another SQL database, that is a driver and three dialect values.

## Known limits

- **Rules are not live.** pghop knows what its rules files know, and warns when they are over 30 days old.
- **Backports.** Distributions and cloud providers patch without changing the upstream version, so some CVEs shown may already be fixed.
- **Loaded library versions.** pghop reads an extension's SQL version, which can differ from the loaded library.
- **Past reindexes.** If you already updated past a bug that needed a REINDEX, pghop cannot tell whether you did it.
- **CVE coverage.** Only CVEs with 2025 or 2026 IDs, and none for end-of-life majors. PostGIS coverage is partial.
- **System libraries.** Only GEOS and the text sorting versions of glibc and ICU are checked. PROJ, the kernel and the rest of the operating system are not.
- **Text sorting.** PostgreSQL 14 and older do not record a version for the database default, so pghop can only warn that it cannot tell. Indexes that sort text only inside an expression or a WHERE clause are not listed. If someone already ran `REFRESH VERSION` without rebuilding, the problem is invisible.
- **Your own objects.** Views, functions and columns that depend on an extension are not checked against its new version.
- **Other extensions.** Anything without rules is reported as unknown, never as fine.

## Develop

```sh
go test ./...
PGHOP_TEST_DSN="postgres://postgres@localhost/scratch?sslmode=disable" go test ./...   # includes the PostgreSQL store
```
