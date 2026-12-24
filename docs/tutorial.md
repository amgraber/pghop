# Tutorial: upgrade a database with pghop

In about 20 minutes you take an outdated PostgreSQL 16 with pgvector to PostgreSQL 18, on your own machine. The database is built to fail in ways real ones do, and pghop tells you before it happens.

You need Docker and about 1 GB of disk space. Everything runs in throwaway containers. These commands are run by [CI](../.github/workflows/docs.yml), so they are known to work together. Versions and counts change as new releases come out.

## 1. Install pghop

With [Go](https://go.dev/dl/) installed:

```shell
go install github.com/amgraber/pghop/cmd/pghop@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

## 2. Start an old database

This image holds PostgreSQL 16 with pgvector 0.7.0, both from 2024. It accepts anyone without a password, so it listens only on your own machine.

```sh
docker volume create pghop-lab
docker run -d --name pghop-lab -p 127.0.0.1:5433:5432 -v pghop-lab:/var/lib/postgresql/data \
  -e POSTGRES_HOST_AUTH_METHOD=trust pgvector/pgvector:0.7.0-pg16
until docker exec pghop-lab pg_isready -q -h localhost; do sleep 1; done
```

Add a small application: documents with a text search and a vector index, a job table, and a view for monitoring.

```sh
docker exec -i pghop-lab psql -U postgres -q <<'SQL'
CREATE EXTENSION vector;
CREATE TABLE docs (id int PRIMARY KEY, body text, embedding vector(3));
INSERT INTO docs SELECT i, 'note number ' || i, ARRAY[i, i % 7, 1]::vector FROM generate_series(1, 1000) i;
CREATE INDEX docs_search_idx ON docs USING gin (to_tsvector('english', body));
CREATE INDEX docs_nearest_idx ON docs USING hnsw (embedding vector_l2_ops);
CREATE TABLE jobs (id int PRIMARY KEY, handler regproc);
INSERT INTO jobs VALUES (1, 'now');
CREATE VIEW checkpoints AS SELECT checkpoints_timed, checkpoints_req FROM pg_stat_bgwriter;
SQL
```

## 3. Check it

```sh
export DATABASE_URL="postgres://postgres@127.0.0.1:5433/postgres?sslmode=disable"
pghop check
```

Read the report from the top:

```text
PostgreSQL 16.2

YOUR EXTENSIONS TOGETHER
  It has a release for PostgreSQL 19. The release to be on, for each version:

            installed  PG 16 (now)  PG 17  PG 18  PG 19
    vector  0.7.0      0.8.7        0.8.7  0.8.7  0.8.7

PROBLEMS IN YOUR EXTENSIONS
  [high 8.8] vector: CVE-2026-103484, Buffer overflow in IVFFlat index build (fixed in 0.8.7)
  ...

POSTGRESQL ITSELF
  84 known CVEs, all fixed in 16.16. The worst is CVE-2026-120151 (8.8). --all lists them.
  ...
```

- **YOUR EXTENSIONS TOGETHER** shows the release to be on for each PostgreSQL version. This lab has one extension. The table gets interesting with several, see the [tested combinations](tested-combinations.md).
- **PROBLEMS IN YOUR EXTENSIONS** lists CVEs, bugs and wrong load orders, worst first.
- **POSTGRESQL ITSELF** sums up the server.
- **PLAN** is the way to the newest version that all your extensions support. Do the steps in order.

The part to look at first is **RESOLVE FIRST**:

```text
  RESOLVE FIRST
  ! pg_upgrade refuses tables that store reg* types
      * postgres: public.jobs.handler
  ! These views use system columns or functions that PostgreSQL 17 removed
      * postgres: public.checkpoints uses pg_stat_bgwriter.checkpoints_req, pg_stat_bgwriter.checkpoints_timed
```

`pg_upgrade --check` finds the first one too. It does not find the second: it reports "Clusters are compatible", and the upgrade then stops halfway.

## 4. Remove the blockers

Store the function name as text, and drop the view. You will create a corrected one at the end.

```sh
docker exec -i pghop-lab psql -U postgres -q <<'SQL'
ALTER TABLE jobs ALTER COLUMN handler TYPE text;
DROP VIEW checkpoints;
SQL
pghop check | grep "RESOLVE FIRST" || echo "nothing left to resolve"
```

## 5. Do the steps under NOW

The plan starts with the newest release of PostgreSQL 16, because the old one has known vulnerabilities and an index bug. Build an image that holds the current 16 and 18 with pgvector for both:

```sh
docker build -q -t pghop-lab - <<'EOF'
FROM postgres:18-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
    postgresql-16 postgresql-16-pgvector postgresql-18-pgvector
ENV OLD=/usr/lib/postgresql/16/bin NEW=/usr/lib/postgresql/18/bin
EOF
```

Swap the container and keep the data. A minor release needs nothing more than new files and a restart.

```sh
docker stop pghop-lab && docker rm pghop-lab
docker run -d --name pghop-lab --user postgres -w /tmp -p 127.0.0.1:5433:5432 -v pghop-lab:/lab/16 \
  --entrypoint sleep pghop-lab infinity
docker exec pghop-lab sh -c '$OLD/pg_ctl -D /lab/16 -l /tmp/16.log -w start'
```

The plan also names an index to rebuild, because a bug in older releases can corrupt indexes of this type:

```sh
docker exec pghop-lab psql -U postgres -c "REINDEX INDEX CONCURRENTLY docs_search_idx"
pghop check
```

The server's CVEs are gone. What is left concerns pgvector. The plan is shorter too.

## 6. Update the extension

pgvector 0.7 does not support PostgreSQL 18, so it has to move first. The plan prints the command. It also names a bug that can corrupt vector indexes, so rebuild that one:

```sh
docker exec pghop-lab psql -U postgres -c "ALTER EXTENSION vector UPDATE" -c "REINDEX INDEX CONCURRENTLY docs_nearest_idx"
```

Without a version, `UPDATE` goes to the newest one installed. That can be a bigger jump than pghop suggests: the plan stays on the 0.8 line and offers 1.0 separately, because 1.0 changes defaults. In a lab that is fine. In production, use the exact command from the plan.

## 7. Upgrade to PostgreSQL 18

The plan warns that new clusters have data checksums switched on and yours has them off, so `initdb` needs a flag. It also says to copy your settings.

```sh
docker exec pghop-lab sh -c '
  $NEW/initdb -D /tmp/18 -U postgres --no-data-checksums > /dev/null
  cp /lab/16/pg_hba.conf /tmp/18/
  echo "listen_addresses = '"'*'"'" >> /tmp/18/postgresql.conf
  $OLD/pg_ctl -D /lab/16 -m fast -w stop
  $NEW/pg_upgrade -b $OLD -B $NEW -d /lab/16 -D /tmp/18 -U postgres --check &&
  $NEW/pg_upgrade -b $OLD -B $NEW -d /lab/16 -D /tmp/18 -U postgres &&
  $NEW/pg_ctl -D /tmp/18 -l /tmp/18.log -w start'
```

This lab keeps the new cluster inside the container, so it disappears with it. A real one belongs on its own volume, and you take a backup first.

## 8. Finish

Rebuild the planner statistics, and create the view again. Its columns moved to `pg_stat_checkpointer` in PostgreSQL 17.

```sh
docker exec pghop-lab vacuumdb -U postgres --all --analyze-only
docker exec -i pghop-lab psql -U postgres -q <<'SQL'
CREATE VIEW checkpoints AS SELECT num_timed, num_requested FROM pg_stat_checkpointer;
SELECT count(*) AS docs FROM docs;
SELECT id FROM docs ORDER BY embedding <-> '[500, 3, 1]' LIMIT 3;
SQL
pghop check --fail-on high && echo "ready"
```

`--fail-on high` makes pghop exit with 1 when something serious is open, and with 2 when it could not check everything. That one line is a useful job in your CI.

## 9. Clean up

```sh
docker rm -f pghop-lab && docker volume rm pghop-lab && docker rmi pghop-lab
```

## Next

- Run `pghop check` on a real cluster. It only reads. A role with `pg_monitor` is enough.
- Check many clusters and set patch deadlines: [audits](compliance.md).
- Understand why the plan has this order: [how it decides](how-it-decides.md).
- Something looks wrong: [troubleshooting](troubleshooting.md).
