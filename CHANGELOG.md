# Changelog

## Unreleased

First release.

- `check` shows which releases of all your extensions work together and what holds you back, reports their CVEs and bugs, and plans the upgrade
- `together` answers the same for a list of extensions, without a database
- Rules for trouble between extensions: load order, update order and bugs that need two of them
- 38 known extension bugs, each with a source
- Seven upgrades of up to nine extensions at once run every week, and the results are published
- `snapshot` saves a cluster's details for analysis elsewhere
- `rules copy` moves rules between the binary, files, PostgreSQL and signed feeds
- `check --fleet` covers many clusters; `--policy` adds deadlines and accepted risks
- Output as text, JSON, Markdown for audits, or Prometheus metrics
- Rules for PostgreSQL 14 to 19 and eleven extensions
- Upgrades of real Patroni, Citus and Spock clusters run as tests
- Tutorial, flow diagrams, system design and a list of supported extensions
