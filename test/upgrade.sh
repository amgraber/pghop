#!/usr/bin/env bash
# Builds an awkward old cluster, checks that pghop predicts what pg_upgrade refuses,
# follows the plan, upgrades for real, and checks the result.
# Usage: test/upgrade.sh OLD_BINDIR NEW_BINDIR   (not as root; both need contrib and pgvector)
set -euo pipefail
old=$1 new=$2 pghop=${PGHOP:-./pghop}
dir=$(mktemp -d) port=${PORT:-55432}
export PGHOST=$dir PGPORT=$port PGUSER=postgres PGOPTIONS= LC_ALL=C.UTF-8
major() { "$1/postgres" --version | sed -E 's/.* ([0-9]+)[.a-z].*/\1/'; }
from=$(major "$old") to=$(major "$new")
stop() { "$old/pg_ctl" -D "$dir/old" -m fast -w stop >/dev/null 2>&1 || true; "$new/pg_ctl" -D "$dir/new" -m fast -w stop >/dev/null 2>&1 || true; }
trap 'stop; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
start() { "$1/pg_ctl" -D "$2" -o "-k $dir -p $port -c listen_addresses=" -l "$dir/log" -w start >/dev/null || { cat "$dir/log"; exit 1; }; }
sql() { "$new/psql" -X -q -v ON_ERROR_STOP=1 -At "$@"; }
dsn="host=$dir port=$port user=postgres dbname=app sslmode=disable"

"$old/initdb" -D "$dir/old" -U postgres -A trust >/dev/null
cat >> "$dir/old/postgresql.conf" <<CONF
wal_level = logical
max_prepared_transactions = 5
max_locks_per_transaction = 80
CONF
[ "$from" -lt 15 ] && echo "stats_temp_directory = 'pg_stat_tmp'" >> "$dir/old/postgresql.conf"
start "$old" "$dir/old"
sql -d postgres -c 'create database app' -c 'create database closed' -c 'alter database closed allow_connections false'
sql -d app <<'SQL'
create extension vector; create extension btree_gist; create extension pg_trgm;
create table docs (id int primary key, body text, ip inet, e vector(3));
insert into docs select g, 'word ' || g, '10.0.0.1'::inet + g, '[1,2,3]' from generate_series(1, 500) g;
create index ip_gist on docs using gist (ip gist_inet_ops);
create index body_trgm on docs using gin (body gin_trgm_ops);
create index e_hnsw on docs using hnsw (e vector_l2_ops);
create table regs (r regproc);
create table acl (a aclitem[]);
create table parent (v int not null); create table child (v int not null); alter table child inherit parent;
SQL
[ "$from" -lt 18 ] && sql -d app -c 'alter table child alter v drop not null'
[ "$from" -lt 17 ] && sql -d app -c 'create extension adminpack'
# pg_upgrade --check does not notice these views; the real run then fails halfway.
view=
[ "$from" -lt 18 ] && [ "$to" -ge 18 ] && view="select wal_write from pg_stat_wal"
[ "$from" -eq 18 ] && [ "$to" -ge 19 ] && view="select sync_error_count from pg_stat_subscription_stats"
[ -n "$view" ] && sql -d app -c "create view mon as $view"
sql -d app -c "select pg_create_logical_replication_slot('cdc', 'pgoutput')" >/dev/null
sql -d app -c "begin; insert into regs values ('now'); prepare transaction 'stuck'"

"$pghop" check --dsn "$dsn" --target "$to" > "$dir/plan"
expect() { grep -q "$1" "$dir/plan" || { cat "$dir/plan"; fail "the plan does not mention: $1"; }; }
expect "prepared transactions"; expect "app: public.regs.r"; expect "do not allow connections"; expect "replication slots"
[ "$from" -lt 15 ] && expect "removed in PostgreSQL 15"
[ "$from" -lt 16 ] && [ "$to" -ge 16 ] && expect "app: public.acl.a"
[ "$from" -lt 17 ] && [ "$to" -ge 17 ] && expect "adminpack"
[ "$from" -lt 18 ] && [ "$to" -ge 18 ] && expect "app: public.child.v"
[ "$to" -ge 19 ] && expect "app: public.ip_gist"
[ -n "$view" ] && expect "app: public.mon uses"
echo "ok: pghop $from -> $to lists every planted problem"

sums=(); [ "$to" -ge 18 ] && [ "$(sql -d app -c 'show data_checksums')" = off ] && { expect "no-data-checksums"; sums=(--no-data-checksums); }
"$new/initdb" -D "$dir/new" -U postgres -A trust "${sums[@]}" >/dev/null
upgrade() { (cd "$dir" && "$new/pg_upgrade" -b "$old" -B "$new" -d "$dir/old" -D "$dir/new" -U postgres "$@"); }
"$old/pg_ctl" -D "$dir/old" -m fast -w stop >/dev/null
upgrade --check > "$dir/check" 2>&1 && fail "pg_upgrade accepted the awkward cluster"
echo "ok: pg_upgrade refuses it: $(grep -m1 -A2 -iE 'fatal' "$dir/check" | tr '\n' ' ')"

# Do what the plan says.
start "$old" "$dir/old"
sql -d app -c "rollback prepared 'stuck'" -c 'alter table regs alter r type text' -c 'alter table acl alter a type text[] using a::text[]' \
  -c 'alter table child alter v set not null' -c 'drop index ip_gist' -c "select pg_drop_replication_slot('cdc')" -c 'drop extension if exists adminpack' -c 'drop view if exists mon' >/dev/null 2>&1
sql -d postgres -c 'alter database closed allow_connections true'
"$pghop" check --dsn "$dsn" --target "$to" > "$dir/plan"
grep -q "RESOLVE FIRST" "$dir/plan" && { cat "$dir/plan"; fail "blockers are left after following the plan"; }
"$old/pg_ctl" -D "$dir/old" -m fast -w stop >/dev/null
upgrade --check > "$dir/check" 2>&1 || { cat "$dir/check"; fail "pg_upgrade still refuses after following the plan"; }
upgrade > "$dir/up" 2>&1 || { cat "$dir/up"; fail "pg_upgrade failed"; }
start "$new" "$dir/new"
"$new/vacuumdb" --all --analyze-only >/dev/null 2>&1
[ "$(sql -d app -c 'select count(*) from docs')" = 500 ] || fail "rows are missing"
sql -d app -c "set enable_seqscan = off" -c "select count(*) from docs where body like '%word 4%'" >/dev/null
"$pghop" check --dsn "$dsn" --target "$to" > "$dir/plan"
grep -q "RESOLVE FIRST" "$dir/plan" && fail "the upgraded cluster has blockers"
echo "ok: upgraded $from -> $to by following the plan"
