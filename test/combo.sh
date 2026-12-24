#!/usr/bin/env bash
# Upgrades one cluster that uses many extensions at once, by following pghop's plan, and
# checks that every extension still gives the same answers.
#   test/combo.sh setup   OLD_BINDIR NEW_BINDIR EXTENSION...   build the old cluster, make the plan
#   (install newer packages here, as a real update would)
#   test/combo.sh upgrade OLD_BINDIR NEW_BINDIR EXTENSION...   follow the plan
# Not as root. DIR keeps the clusters between the two calls. RESULT gets the tested versions.
set -euo pipefail
what=$1 old=$2 new=$3; shift 3
pghop=${PGHOP:-./pghop} dir=${DIR:?} port=${PORT:-55440}
export PGHOST=$dir PGPORT=$port PGUSER=postgres PGDATABASE=app LC_ALL=C.UTF-8
major() { "$1/postgres" --version | sed -E 's/.* ([0-9]+)[.a-z].*/\1/'; }
from=$(major "$old") to=$(major "$new")
on() { [[ " $exts " == *" $1 "* ]]; }
exts="$*"
fail() { echo "FAIL: $*" >&2; tail -40 "$dir/log" >&2; exit 1; }
start() { "$1/pg_ctl" -D "$2" -o "-k $dir -p $port -c listen_addresses=" -l "$dir/log" -w start >/dev/null || fail "the server does not start"; }
stop() { "$1/pg_ctl" -D "$2" -m fast -w stop >/dev/null; }
sql() { "$new/psql" -X -q -v ON_ERROR_STOP=1 -At "$@"; }
dsn="host=$dir port=$port user=postgres dbname=app sslmode=disable"
conf() { # what every cluster of this test needs; $1 is the list of preloaded libraries
  echo "shared_preload_libraries = '$1'"
  on pg_cron && printf "cron.database_name = 'app'\ncron.host = '%s'\n" "$dir"
  on pgaudit && echo "pgaudit.log = 'ddl'"
  on timescaledb && echo "timescaledb.telemetry_level = off"
  echo "autovacuum = off"
}

# One line per extension that must not change through the upgrade.
answers() {
  if on timescaledb; then sql -c "select 'timescaledb', count(*), sum(v), (select count(*) > 3 from show_chunks('metrics')) from metrics"; fi
  if on postgis; then sql -c "set enable_seqscan = off" -c "select 'postgis', count(*), round(sum(ST_Distance(g, 'POINT(13.4 52.5)'::geography))) from places where ST_DWithin(g, 'POINT(13.4 52.5)'::geography, 20000)"; fi
  if on vector; then sql -c "set enable_seqscan = off" -c "select 'vector', string_agg(id::text, ',' order by id) from (select id from docs order by e <-> '[7.1,7.3,1]' limit 3) x"; fi
  if on pgrouting; then sql -c "select 'pgrouting', count(*), sum(cost) from pgr_dijkstra('select id, source, target, cost from roads', 1, 50, directed => false)"; fi
  if on pg_partman; then sql -c "select 'pg_partman', count(*), sum(v) from events"; fi
  if on pg_cron; then sql -c "select 'pg_cron', jobname, schedule from cron.job"; fi
}

# Things that have to work, whatever they print.
use() { # $1 is the bin directory of the running server
  if on pg_partman; then sql -c "select partman.run_maintenance()" >/dev/null; fi
  if on hypopg; then sql -c "select hypopg_create_index('create index on plain (v)')" -c "explain select * from plain where v = 5" > "$dir/explain"; grep -q "Scan on.*btree_plain_v" "$dir/explain" || fail "hypopg's index is not used"; fi
  if on pg_repack; then "$1/pg_repack" -d app -t plain >/dev/null 2>&1 || "$1/pg_repack" -d app -t plain || fail "pg_repack does not run"; fi
  if on pgaudit; then sql -c "create table audited_$2 (id int)"; grep -q "AUDIT:.*audited_$2" "$dir/log" || fail "pgaudit does not log"; fi
  if on timescaledb; then sql -c "insert into metrics values (now(), 1, 0)"; sql -c "select time_bucket('1 day', t), avg(v) from metrics group by 1" >/dev/null; fi
  if on vector; then sql -c "insert into docs values (1000 + $2, '[900,900,900]')"; fi
  if on pg_cron; then # a job has to run by itself
    sql -c "create table if not exists ticks (at timestamptz)" -c "select cron.schedule('tick', '1 seconds', 'insert into ticks select now()')" >/dev/null
    for _ in $(seq 30); do sleep 1; if [ "$(sql -c 'select count(*) > 0 from ticks')" = t ]; then break; fi; done
    [ "$(sql -c 'select count(*) > 0 from ticks')" = t ] || fail "pg_cron does not run jobs"
    sql -c "select cron.unschedule('tick')" -c "drop table ticks" >/dev/null
  fi
}

versions() { sql -c "select extname, extversion from pg_extension where extname = any(string_to_array('$exts', ' ')) order by 1"; }

if [ "$what" = setup ]; then
  "$old/initdb" -D "$dir/old" -U postgres -A trust --data-checksums >/dev/null
  # pgaudit first is a mistake people make. pghop has to notice it.
  pre=; for x in pgaudit pg_cron timescaledb; do if on $x; then pre=$pre${pre:+, }$x; fi; done
  conf "$pre" >> "$dir/old/postgresql.conf"
  start "$old" "$dir/old"
  PGDATABASE=postgres sql -c "create database app"
  if on pg_partman; then sql -c "create schema partman"; fi
  # PostGIS 3.4 refuses to be installed while pgaudit logs DDL.
  for x in $exts; do
    export PGOPTIONS="-c pgaudit.log=none"
    case $x in pg_partman) sql -c "create extension pg_partman schema partman" ;; *) sql -c "create extension $x" ;; esac
  done
  unset PGOPTIONS
  sql -c "create table plain (id int primary key, v int)" -c "insert into plain select g, g % 1000 from generate_series(1, 50000) g" -c "analyze plain"
  if on timescaledb; then sql -c "create table metrics (t timestamptz not null, d int, v int)" -c "select create_hypertable('metrics', 't')" \
    -c "insert into metrics select '2025-01-01'::timestamptz + g * interval '1 hour', g % 5, g from generate_series(1, 2000) g" >/dev/null; fi
  if on postgis; then sql -c "create table places (id int, g geography(point))" -c "insert into places select i, ST_MakePoint(13 + (i % 100) / 100.0, 52 + (i / 100) / 100.0) from generate_series(1, 9999) i" \
    -c "create index on places using gist (g)"; fi
  if on vector; then sql -c "create table docs (id int, e vector(3))" -c "insert into docs select i, array[i % 40, i / 40, 1]::vector from generate_series(1, 900) i" -c "create index on docs using hnsw (e vector_l2_ops)"; fi
  if on pgrouting; then sql -c "create table roads (id int, source int, target int, cost float)" -c "insert into roads select i, i, i + 1, i % 7 + 1 from generate_series(1, 99) i"; fi
  if on pg_partman; then sql -c "create table events (day date not null, v int) partition by range (day)" \
    -c "select partman.create_parent('public.events', 'day', '1 month', p_start_partition => (now() - interval '3 months')::date::text)" \
    -c "insert into events select now()::date - g, g from generate_series(0, 60) g" >/dev/null; fi
  if on pg_cron; then sql -c "select cron.schedule('nightly', '0 3 * * *', 'select 1')" >/dev/null; fi
  answers > "$dir/before"
  versions > "$dir/old_versions"
  "$pghop" check --dsn "$dsn" --target "$to" | tee "$dir/plan"
  "$pghop" check --dsn "$dsn" --target "$to" --format json > "$dir/plan.json"
  stop "$old" "$dir/old"
  echo "ok: built PostgreSQL $from with: $(tr '\n' ' ' < "$dir/old_versions")"
  exit
fi

: > "$dir/log"
start "$old" "$dir/old"
if on timescaledb && ! sql -c "select 1" > /dev/null 2>&1; then # its old library went with the old package
  "$pghop" check --dsn "$dsn" 2> "$dir/err" && fail "pghop reads a database that nobody can use"
  grep -q "ALTER EXTENSION timescaledb UPDATE" "$dir/err" || { cat "$dir/err"; fail "pghop does not say how to repair the database"; }
  echo "ok: pghop explains why the database does not work until TimescaleDB is updated"
fi
jq -e '.plan.blockers | length == 0' "$dir/plan.json" >/dev/null || fail "the plan has blockers"
jq -e '.plan.then == null' "$dir/plan.json" >/dev/null || fail "the plan needs two upgrades"
preload=$(sql -d postgres -c "show shared_preload_libraries")
if on timescaledb && on pgaudit; then
  jq -e '.findings | any(.kind == "order")' "$dir/plan.json" >/dev/null || fail "pghop does not notice the load order"
  preload=$(jq -r '.together.preload | join(", ")' "$dir/plan.json")
  sed -i "s/^shared_preload_libraries = .*/shared_preload_libraries = '$preload'/" "$dir/old/postgresql.conf"
  stop "$old" "$dir/old"; start "$old" "$dir/old"
fi

# Runs the plan's SQL for some phases. Packages can lag behind the project's own releases;
# then the newest packaged version has to do.
follow() {
  jq -r --arg p "$1" '.plan.steps[] | select(.phase as $x | $p | split(" ") | index($x)) | .commands[]? | select(test("^(ALTER|DROP|CREATE) EXTENSION|^SELECT postgis"))' "$dir/plan.json" > "$dir/todo"
  while read -r c <&3; do
    if [[ $c =~ EXTENSION\ \"([a-z_]+)\"\ UPDATE\ TO\ \'([^\']+)\' ]]; then
      n=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
      at=$(sed -n "s/^$n|//p" "$dir/old_versions")
      if [ "$(sql -d postgres -c "select count(*) from pg_extension_update_paths('$n') where source = '$at' and target = '$v' and path is not null")" = 0 ]; then
        echo "note: no package of $n $v yet, using the newest there is"
        c="ALTER EXTENSION \"$n\" UPDATE"
      fi
    fi
    echo "run: $c"
    sql -c "$c" >/dev/null || fail "$c"
  done 3< "$dir/todo"
}
follow "now before"
answers > "$dir/mid"
diff "$dir/before" "$dir/mid" || fail "answers changed after updating the extensions"
use "$old" 1
if on vector; then sql -c "delete from docs where id > 1000"; fi
if on timescaledb; then sql -c "delete from metrics where v = 0"; fi
stop "$old" "$dir/old"

sums=; [ "$to" -ge 18 ] || sums=--data-checksums
# shellcheck disable=SC2086
"$new/initdb" -D "$dir/new" -U postgres -A trust $sums >/dev/null
conf "$preload" >> "$dir/new/postgresql.conf"
upgrade() { (cd "$dir" && env -u PGDATABASE "$new/pg_upgrade" -b "$old" -B "$new" -d "$dir/old" -D "$dir/new" -U postgres "$@"); }
upgrade --check > "$dir/check" 2>&1 || { cat "$dir/check"; fail "pg_upgrade refuses the cluster"; }
upgrade > "$dir/up" 2>&1 || { cat "$dir/up"; find "$dir/new" -name "*.log" -path "*pg_upgrade_output*" -exec tail -5 {} +; fail "pg_upgrade failed"; }
start "$new" "$dir/new"
follow "after"
"$new/vacuumdb" --all --analyze-only >/dev/null 2>&1
answers > "$dir/after"
diff "$dir/before" "$dir/after" || fail "answers changed after the upgrade"
use "$new" 2
"$pghop" check --dsn "$dsn" --target "$to" --format json > "$dir/end.json"
jq -e '(.plan.blockers | length == 0) and (.findings | any(.kind == "order") | not)' "$dir/end.json" >/dev/null || { jq .findings "$dir/end.json"; fail "pghop still sees a blocker or a wrong load order"; }
versions > "$dir/new_versions"
{
  echo "- from: $from"; echo "  to: $to"; echo "  date: \"$(date -u +%F)\""; echo "  run: \"${RUN_URL:-local}\""; echo "  extensions:"
  join -t'|' "$dir/old_versions" "$dir/new_versions" | while IFS='|' read -r n a b; do echo "    - {name: \"$n\", old: \"$a\", new: \"$b\"}"; done
} | tee "${RESULT:-/dev/null}"
stop "$new" "$dir/new"
echo "ok: upgraded PostgreSQL $from -> $to together with: $exts"
