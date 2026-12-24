# Contributing

## Rules

Fix or add an entry in `rules/data`, and link the upstream release note or CVE record as its source. `go test ./rules` checks the content and the layout. `go test ./rules -run ExtensionsPage -update` rewrites the list of supported extensions. See the [rules format](docs/rules-format.md).

## Code

```sh
go test ./...
golangci-lint run
PGHOP_TEST_DSN="postgres://postgres@localhost/postgres?sslmode=disable" go test ./...   # needs a scratch server and a superuser
go build -o pghop ./cmd/pghop && test/upgrade.sh OLD_BINDIR NEW_BINDIR                  # real pg_upgrade run
```

A new probe needs a query in `internal/inspect`, its name in `rules.Probes`, and a case in the integration test.

## Releasing

1. Bring `rules/data` up to date and update `CHANGELOG.md`.
2. Tag it: `git tag -a v0.1.0 -m v0.1.0 && git push origin v0.1.0`. The release workflow builds, signs and publishes the files.
