#!/usr/bin/env bash
# Takes a real Citus cluster (coordinator and two workers) through a major upgrade by
# following pghop's plan. Usage: test/citus.sh OLD_BINDIR NEW_BINDIR   (not as root; both need Citus)
set -euo pipefail
old=$1 new=$2 pghop=${PGHOP:-./pghop}
d=$(mktemp -d); export PGHOST=$d PGUSER=postgres; ports="5711 5712 5713"
to=$("$new/postgres" --version | sed -E 's/.* ([0-9]+)[.a-z].*/\1/')
trap 'for p in $ports; do "$new/pg_ctl" -D "$d/new$p" -m immediate stop; "$old/pg_ctl" -D "$d/old$p" -m immediate stop; done >/dev/null 2>&1 || true; rm -rf "$d"' EXIT
fail() { echo "FAIL: $*" >&2; tail -n 12 "$d"/*.log >&2 || true; exit 1; }
conf() { printf "shared_preload_libraries='citus'\nport=%s\nunix_socket_directories='%s'\nlisten_addresses='127.0.0.1'\nwal_level=logical\ncitus.node_conninfo='sslmode=disable'\n" "$2" "$d" >> "$1/postgresql.conf"; }
sql() { "$new/psql" -XqAt -v ON_ERROR_STOP=1 -p "$1" -d postgres -c "$2"; }
each() { for p in $ports; do sql "$p" "$1" >/dev/null; done; }
for p in $ports; do "$old/initdb" -D "$d/old$p" -U postgres -A trust >/dev/null; conf "$d/old$p" "$p"; "$old/pg_ctl" -D "$d/old$p" -l "$d/$p.log" -w start >/dev/null; sql "$p" "create extension citus" ; done
sql 5711 "select citus_set_coordinator_host('127.0.0.1', 5711)" >/dev/null
for p in 5712 5713; do sql 5711 "select citus_add_node('127.0.0.1', $p)" >/dev/null; done
sql 5711 "create table events (id bigint, tenant int, body text, primary key (tenant, id)); select create_distributed_table('events', 'tenant');
  create table plans (id int primary key, name text); select create_reference_table('plans');
  insert into events select g, g % 50, 'e' || g from generate_series(1, 5000) g; insert into plans values (1, 'free'), (2, 'paid')" >/dev/null
sum="select count(*), sum(hashtext(body)) from events"; before=$(sql 5711 "$sum"); shards=$(sql 5711 "select count(*) from citus_shards")

for p in $ports; do
  "$pghop" check --dsn "host=$d port=$p user=postgres dbname=postgres sslmode=disable" --target "$to" > "$d/plan"
  grep -q "RESOLVE FIRST" "$d/plan" && { cat "$d/plan"; fail "unexpected blockers on $p"; }
  grep -q "citus_prepare_pg_upgrade" "$d/plan" && grep -q "citus_finish_pg_upgrade" "$d/plan" || { cat "$d/plan"; fail "the plan leaves out the Citus steps"; }
done
echo "ok: pghop plans the Citus steps on every node"
[ -n "${SKIP_PREPARE:-}" ] || each "select citus_prepare_pg_upgrade()"
for p in $ports; do "$old/pg_ctl" -D "$d/old$p" -m fast -w stop >/dev/null; done
sums=; [ "$to" -ge 18 ] && sums=--no-data-checksums
for p in $ports; do
  "$new/initdb" -D "$d/new$p" -U postgres -A trust $sums >/dev/null; conf "$d/new$p" "$p"
  (cd "$d" && "$new/pg_upgrade" -b "$old" -B "$new" -d "$d/old$p" -D "$d/new$p" -U postgres > "$p.log" 2>&1) || fail "pg_upgrade failed on $p"
  "$new/pg_ctl" -D "$d/new$p" -l "$d/$p.log" -w start >/dev/null
done
each "select citus_finish_pg_upgrade()"
[ "$(sql 5711 "$sum")" = "$before" ] || fail "distributed rows differ: $(sql 5711 "$sum") was $before"
[ "$(sql 5711 "select count(*) from citus_shards")" = "$shards" ] || fail "shards are missing"
sql 5711 "insert into events values (9999, 7, 'new'); update events set body = 'x' where tenant = 7 and id = 9999" # writes reach a worker
[ "$(sql 5712 "select count(*) from events e join plans p on p.id = 1")" = 5001 ] || fail "queries through a worker fail"
[ "$(sql 5711 "select bool_and(result) from citus_check_cluster_node_health()")" = t ] || fail "nodes cannot reach each other"
echo "ok: upgraded all three nodes to $to with every shard and row"
