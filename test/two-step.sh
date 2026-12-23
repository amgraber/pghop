#!/usr/bin/env bash
# Follows a plan with a stop on the way: no TimescaleDB release runs on both ends.
# Usage: test/two-step.sh BINDIR14 BINDIR17 BINDIR18   (not as root; 14 with TimescaleDB 2.17.2,
# 17 with 2.17.2 and 2.32.3, 18 with 2.32.3)
set -euo pipefail
a=$1 b=$2 c=$3 pghop=${PGHOP:-./pghop} d=$(mktemp -d); export PGHOST=$d PGPORT=5741 PGUSER=postgres
trap '"$c/pg_ctl" -D "$d/18" -m immediate stop >/dev/null 2>&1; "$b/pg_ctl" -D "$d/17" -m immediate stop >/dev/null 2>&1; "$a/pg_ctl" -D "$d/14" -m immediate stop >/dev/null 2>&1; rm -rf "$d"' EXIT
fail() { echo "FAIL: $*" >&2; tail -n 15 "$d/log" >&2; exit 1; }
sql() { "$c/psql" -XqAt -v ON_ERROR_STOP=1 -d postgres "$@"; }
new() { "$1/initdb" -D "$d/$2" -U postgres -A trust ${3:-} >/dev/null; printf "shared_preload_libraries='timescaledb'\ntimescaledb.telemetry_level=off\nmax_worker_processes=30\nport=5741\nlisten_addresses=''\nunix_socket_directories='%s'\n" "$d" >> "$d/$2/postgresql.conf"; }
start() { "$1/pg_ctl" -D "$d/$2" -l "$d/log" -w start >/dev/null || fail "$2 does not start"; }
stop() { "$1/pg_ctl" -D "$d/$2" -m fast -w stop >/dev/null; }
upgrade() { (cd "$d" && "$3/pg_upgrade" -b "$1" -B "$3" -d "$d/$2" -D "$d/$4" -U postgres > up.log 2>&1) || { tail -20 "$d/up.log"; fail "pg_upgrade $2 to $4 failed"; }; }
plan() { "$pghop" check --dsn "host=$d port=5741 user=postgres dbname=postgres sslmode=disable" --target 18 > "$d/plan"; }
expect() { grep -q "$1" "$d/plan" || { cat "$d/plan"; fail "the plan does not say: $1"; }; }
new "$a" 14; start "$a" 14; sql -c "create extension timescaledb"
sql -c "create table m (t timestamptz not null, v int, d text)"; sql -c "select create_hypertable('m', 't')" >/dev/null
sql -c "insert into m select now() - i * interval '1 hour', i, 'x' || i % 5 from generate_series(1, 2000) i"
sql -c "alter table m set (timescaledb.compress, timescaledb.compress_segmentby = 'd')"
sql -c "select compress_chunk(c) from (select c from show_chunks('m') c limit 5) x" >/dev/null 2>&1
want=$(sql -c "select count(*), sum(v) from m")
plan; expect "Two upgrades are needed"; expect "PLAN 1 OF 2: .* -> 17"; expect "PLAN 2 OF 2: 17.* -> 18"; expect "Then update timescaledb to 2.32.3 right away"
echo "ok: pghop plans 14 to 17 to 18"
stop "$a" 14; new "$b" 17; upgrade "$a" 14 "$b" 17; start "$b" 17; sql -X -c "ALTER EXTENSION timescaledb UPDATE TO '2.32.3'"
[ "$(sql -c "select count(*), sum(v) from m")" = "$want" ] || fail "rows differ on 17"
plan; expect "PLAN: 17.* -> 18"; grep -q "RESOLVE FIRST" "$d/plan" && fail "blockers on 17"
stop "$b" 17; new "$c" 18 --no-data-checksums; upgrade "$b" 17 "$c" 18; start "$c" 18
[ "$(sql -c "select count(*), sum(v) from m")" = "$want" ] || fail "rows differ on 18"
sql -c "insert into m values (now(), 1, 'x1')"; sql -c "select decompress_chunk(c) from (select c from show_chunks('m') c limit 1) x" >/dev/null
echo "ok: upgraded 14 to 17 to 18 with compressed data intact"
