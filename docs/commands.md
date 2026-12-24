# Commands

## pghop check

Checks one cluster and prints a plan.

| Option | Meaning |
|---|---|
| `--dsn URL` | the server; default `DATABASE_URL`, then the `PG*` variables |
| `--snapshot FILE` | use a saved snapshot instead of a server |
| `--fleet FILE` | check many clusters, one line each |
| `--parallel N` | clusters to check at once, default 8 |
| `--target N` | plan for this major version |
| `--all` | list every CVE: all of the extensions, and those of PostgreSQL itself |
| `--format` | `text`, `json`, `markdown` (audit report) or `prometheus` |
| `--policy FILE` | patch deadlines and accepted risks, see [audits](compliance.md) |
| `--fail-on SEVERITY` | exit 1 at `low`, `medium`, `high` or `critical` and above |
| `--fail-overdue` | exit 1 when a finding is past its deadline |
| `--rules URL` | where the rules come from; default `PGHOP_RULES`, then built in |

`--fleet` cannot be combined with `--snapshot`, `--target` or `--all`. Set `target` per cluster in the file instead.

### Fleet file

Ready to copy: [fleet.yaml](../examples/fleet.yaml) and [policy.yaml](../examples/policy.yaml).

```yaml
clusters:
  - {name: billing, dsn: "postgres://pghop:${BILLING_PW}@db1/postgres"}
  - {name: search, dsn: "service=search", target: 18}
  - {name: offline, snapshot: offline.json}
```

`${NAME}` comes from the environment. A snapshot path is relative to this file.

## pghop together

Answers which releases work together for a list of extensions, without a database.

```sh
pghop together --pg 16 postgis@3.4.2 timescaledb@2.17.2 pgaudit pgvector
```

| Option | Meaning |
|---|---|
| `--pg N` | the PostgreSQL major you run; required |
| `--format` | `text` or `json` |
| `--rules URL` | where the rules come from |

Name an extension as PostgreSQL does, or `pgvector`. With `@version` pghop also lists known problems of that version. It prints an order for `shared_preload_libraries` that suits them all. It cannot see your data or settings, so use `check` for a plan.

## pghop snapshot

Prints what `check` needs as JSON, so you can analyze it elsewhere. Takes `--dsn`. What it could not read goes to standard error.

## pghop rules copy

Copies rules from `--from` (default `builtin:`) to `--to`. It refuses rules that are not valid.

| URL | Store |
|---|---|
| `builtin:` | the rules inside the binary, read only |
| `file:./rules` | a folder of YAML files |
| `postgres://...` | a table named `pghop_rules` |
| `https://.../rules.json` | a signed feed, read only; needs `PGHOP_RULES_KEY` |
| `feed:` | the published feed, read only; not available yet |

## pghop version

Prints the version.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done, and nothing over the limit you set |
| 1 | a finding is at or above `--fail-on`, or late with `--fail-overdue` |
| 2 | an error, or a gate that could not check everything |

Without `--fail-on` or `--fail-overdue`, findings do not change the exit code. [The diagram](how-it-decides.md#exit-code) shows the details.

## Environment

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | default server |
| `PGHOST`, `PGUSER`, `PGPASSWORD`, ... | the usual PostgreSQL variables |
| `PGHOP_RULES` | default for `--rules` |
| `PGHOP_RULES_KEY` | public key for a signed feed |

## Recipes

A gate in CI:

```shell
pghop check --fail-on high
```

Metrics every hour for the node exporter's textfile collector. Writing to a temporary file first keeps the exporter from reading half of it:

```shell
pghop check --fleet fleet.yaml --format prometheus > /var/lib/node_exporter/pghop.tmp
mv /var/lib/node_exporter/pghop.tmp /var/lib/node_exporter/pghop.prom
```

A role with only the rights it needs:

```sql
CREATE ROLE pghop LOGIN;
GRANT pg_monitor TO pghop;
```
