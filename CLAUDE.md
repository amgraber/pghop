# pghop

A read-only CLI, one Go binary, that says which releases of a cluster's PostgreSQL extensions work together and plans the upgrade in the right order. Extensions are the focus. It is not a general PostgreSQL health check, so do not grow it into one.

Read before changing behavior: [docs/design.md](docs/design.md). Before changing rules: [docs/rules-format.md](docs/rules-format.md).

## Commands

```sh
go test ./...                               # unit tests, no server needed
golangci-lint run
go run ./cmd/pghop together --pg 16 timescaledb@2.17.2 pgaudit@16.0   # try it without a database
go test ./rules -run Page -update           # after changing rules/data
test/docs.py                                # after changing docs or links
PGHOP_TEST_DSN="postgres://..." go test ./...   # integration tests; scratch server and superuser only
```

Real upgrades (`test/upgrade.sh`, `combo.sh`, `patroni.sh`, `citus.sh`, `spock.sh`) run in CI. Never point a test at a server that matters.

## Where things go

- `internal/inspect` runs SQL and knows no rule.
- `internal/advise` compares a snapshot with rules. No network, files or clock.
- `internal/report` formats and decides nothing.
- `rules/data` holds what pghop knows, one YAML file per product.

## Must stay true

- pghop never writes to a scanned server and never runs the commands it prints.
- Rules contain no SQL. They name probes that are compiled in.
- Nothing goes online unless the user asks for it.
- What pghop does not know is reported as unknown, never as fine. An incomplete scan never passes `--fail-on`.
- Passwords and connection strings never reach output, errors or snapshots.

## When you change something

- **A rule:** link the upstream release note or CVE record. Never fill in a version, CVE or date from memory. Move `as_of` only after checking that the whole file is current.
- **A bug fix in the advice:** add the incident as a unit test with a snapshot in `internal/advise`.
- **A probe:** query in `internal/inspect`, name in `rules.Probes`, case in the integration test.
- **Behavior users see:** update `docs/` and `CHANGELOG.md`. A new page in `docs/` also goes into the list in `test/docs.py`.
- **Tested claims:** `docs/extensions.md` and `docs/tested-combinations.md` are generated. Do not edit them by hand, and do not call something tested unless it ran.
- **A dependency:** avoid it if the standard library will do. This tool gets pointed at production.
