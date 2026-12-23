#!/usr/bin/env bash
# Upgrades a real three-node active-active Spock cluster one node at a time, by following
# pghop's plan, while the other nodes keep taking writes.
# Usage: test/spock.sh OLD_BINDIR NEW_BINDIR   (not as root; both need Spock and its PostgreSQL patches)
set -euo pipefail
old=$1 new=$2 pghop=${PGHOP:-./pghop}
d=$(mktemp -d); export PGHOST=$d PGUSER=postgres; nodes="1 2 3"
to=$("$new/postgres" --version | sed -E 's/.* ([0-9]+)[.a-z].*/\1/'); declare -A bin
writer=
trap 'kill $writer 2>/dev/null || true; for n in $nodes; do for x in old new; do "$new/pg_ctl" -D "$d/$x$n" -m immediate stop; done; done >/dev/null 2>&1 || true; rm -rf "$d"' EXIT
fail() { echo "FAIL: $*" >&2; for f in "$d"/n?.log; do tail -n 6 "$f" >&2; done; exit 1; }
dsn() { echo "host=$d port=573$1 user=postgres dbname=postgres"; }
sql() { "$new/psql" -XqAt -v ON_ERROR_STOP=1 -p "573$1" -d postgres -c "$2"; }
wait_for() { for _ in $(seq 120); do [ "$(eval "$1" 2>/dev/null)" = "$2" ] && return; sleep 1; done; fail "waited too long for $1 to be $2"; }
conf() { printf "wal_level=logical\nmax_worker_processes=20\nmax_replication_slots=15\nmax_wal_senders=15\nshared_preload_libraries='spock'\ntrack_commit_timestamp=on\noutput_plugin_libraries='pgoutput, test_decoding, spock_output'\nport=573%s\nlisten_addresses=''\nunix_socket_directories='%s'\n" "$2" "$d" >> "$1/postgresql.conf"; }
start() { "${bin[$1]}/pg_ctl" -D "$2" -l "$d/n$1.log" -w start >/dev/null || fail "node $1 does not start"; }
subs() { sql "$1" "select count(*) filter (where status = 'replicating') from spock.sub_show_status()"; }
sub() { sql "$1" "select spock.sub_create('sub_n$2_n$1', '$(dsn "$2")', synchronize_structure := false, synchronize_data := false)" >/dev/null; } # node, provider
sync_from() { # every other node has applied all that this one committed
  local lsn; lsn=$(sql "$1" "select spock.sync_event()")
  for m in $nodes; do [ "$m" = "$1" ] || sql "$m" "call spock.wait_for_sync_event(null, 'n$1'::name, '$lsn'::pg_lsn, 60)" | grep -q t || fail "n$m did not catch up with n$1"; done
}
for n in $nodes; do
  bin[$n]=$old; "$old/initdb" -D "$d/old$n" -U postgres -A trust >/dev/null; conf "$d/old$n" "$n"; start "$n" "$d/old$n"
  sql "$n" "create extension spock; select spock.node_create('n$n', '$(dsn "$n")'); create table t (id bigint primary key, v int); select spock.repset_add_table('default', 't')" >/dev/null 2>&1 || fail "cannot set up n$n"
done
for n in $nodes; do for m in $nodes; do [ "$n" = "$m" ] || sub "$n" "$m"; done; done
for n in $nodes; do wait_for "subs $n" 2; done
echo "ok: three nodes replicate to each other on $("$old/postgres" --version | grep -oE '[0-9]+\.[0-9]+' | head -1)"

for n in $nodes; do
  "$pghop" check --dsn "$(dsn "$n") sslmode=disable" --target "$to" > "$d/plan"
  grep -q "RESOLVE FIRST" "$d/plan" && { cat "$d/plan"; fail "unexpected blockers"; }
  grep -q "Spock: upgrade one node at a time" "$d/plan" && grep -q "Spock: restore the positions" "$d/plan" && grep -q "Allow the replication plugins" "$d/plan" || { cat "$d/plan"; fail "the plan leaves out Spock steps"; }
  ( i=0; while :; do i=$((i + 1)); for m in $nodes; do [ "$m" = "$n" ] || sql "$m" "insert into t values ($n * 1000000 + $m * 100000 + $i, $m); update t set v = v + 1 where id = $n * 1000000 + $m * 100000 + $i"; done; done ) >/dev/null 2>&1 & writer=$!
  sleep 2
  # Before: others catch up, stop applying here, save positions, drop the others' subscriptions.
  sync_from "$n"
  for m in $nodes; do [ "$m" = "$n" ] || sql "$n" "select spock.sub_disable('sub_n${m}_n$n', true)" >/dev/null; done
  wait_for "sql $n \"select count(*) from spock.sub_show_status() where status = 'disabled'\"" 2
  positions=$(sql "$n" "select s.sub_slot_name, o.remote_lsn from spock.subscription s join pg_replication_origin_status o on o.external_id = s.sub_slot_name")
  [ "$(echo "$positions" | wc -l)" = 2 ] || fail "positions are missing: $positions"
  for m in $nodes; do [ "$m" = "$n" ] || sql "$m" "select spock.sub_drop('sub_n${n}_n$m')" >/dev/null; done
  "${bin[$n]}/pg_ctl" -D "$d/old$n" -m fast -w stop >/dev/null
  sums=; [ "$to" -ge 18 ] && sums=--no-data-checksums
  "$new/initdb" -D "$d/new$n" -U postgres -A trust $sums >/dev/null; conf "$d/new$n" "$n"; [ "$to" -ge 18 ] && echo "max_active_replication_origins=15" >> "$d/new$n/postgresql.conf"
  (cd "$d" && "$new/pg_upgrade" -b "$old" -B "$new" -d "$d/old$n" -D "$d/new$n" -U postgres > up.log 2>&1) || { tail -20 "$d/up.log"; fail "pg_upgrade failed on n$n"; }
  bin[$n]=$new; start "$n" "$d/new$n"
  # After: restore positions, let the others subscribe again without copying, start applying.
  if [ -z "${SKIP_POSITIONS:-}" ]; then while IFS='|' read -r name lsn; do
    sql "$n" "select pg_replication_origin_create('$name') where not exists (select from pg_replication_origin where roname = '$name'); select pg_replication_origin_advance('$name', '$lsn')" >/dev/null
  done <<< "$positions"; fi
  for m in $nodes; do [ "$m" = "$n" ] || sub "$m" "$n"; done
  for m in $nodes; do [ "$m" = "$n" ] || sql "$n" "select spock.sub_enable('sub_n${m}_n$n', true)" >/dev/null; done
  for m in $nodes; do wait_for "subs $m" 2; done
  sleep 1; kill "$writer"; wait "$writer" 2>/dev/null || true; writer=
  sql "$n" "insert into t values ($n, 0)"
  for m in $nodes; do sync_from "$m"; done
  sum="select count(*) || ' ' || sum(hashint8(id) # v) from t"; a=$(sql 1 "$sum")
  for m in 2 3; do [ "$(sql "$m" "$sum")" = "$a" ] || fail "n$m differs from n1 after upgrading n$n: $(sql "$m" "$sum") and $a"; done
  echo "ok: n$n runs $to, and all three nodes hold the same $(echo "$a" | cut -d' ' -f1) rows"
done
bad=$(for n in $nodes; do sql "$n" "select count(*) from spock.exception_log"; done | paste -sd+ | bc); [ "$bad" = 0 ] || fail "$bad replication exceptions were logged"
echo "ok: the whole cluster was upgraded without losing or repeating a change"
