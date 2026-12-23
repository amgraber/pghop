#!/usr/bin/env bash
# Takes a real three-node Patroni cluster through a major upgrade by following pghop's plan.
# Usage: test/patroni.sh OLD_BINDIR NEW_BINDIR   (not as root; needs patroni, and etcd on port 2379)
set -euo pipefail
old=$1 new=$2 pghop=${PGHOP:-./pghop} name=pghop$$
d=$(mktemp -d); export PGUSER=postgres PGPASSWORD=pw PGHOST=127.0.0.1
to=$("$new/postgres" --version | sed -E 's/.* ([0-9]+)[.a-z].*/\1/')
declare -A pid
trap 'kill ${pid[*]} 2>/dev/null; sleep 3; rm -rf "$d"' EXIT
fail() { echo "FAIL: $*" >&2; for f in "$d"/n*.log; do tail -n 8 "$f" >&2; done; exit 1; }
config() { # node, bin directory, data directory
cat > "$d/n$1.yml" <<Y
scope: $name
name: n$1
restapi: {listen: "127.0.0.1:80$1", connect_address: "127.0.0.1:80$1"}
etcd3: {host: "127.0.0.1:2379"}
bootstrap:
  dcs:
    ttl: 20
    loop_wait: 2
    retry_timeout: 5
    postgresql: {use_slots: true, parameters: {max_connections: 57, wal_level: logical}}
  initdb: [{encoding: UTF8}, data-checksums]
postgresql:
  listen: 127.0.0.1:56$1
  connect_address: 127.0.0.1:56$1
  data_dir: $3
  bin_dir: $2
  authentication: {superuser: {username: postgres, password: pw}, replication: {username: repl, password: pw}}
  parameters: {unix_socket_directories: $d}
  pg_hba: ["local all all trust", "host all all 127.0.0.1/32 md5", "host replication all 127.0.0.1/32 md5"]
Y
}
run() { patroni "$d/n$1.yml" >> "$d/n$1.log" 2>&1 & pid[$1]=$!; }
ctl() { patronictl -c "$d/n70.yml" "$@"; }
sql() { "$new/psql" -XqAt -v ON_ERROR_STOP=1 -p "56$1" -d postgres -c "$2"; }
leader() { for n in 70 71 72; do [ "$(sql $n 'select pg_is_in_recovery()' 2>/dev/null)" = f ] && { echo $n; return; }; done; return 1; }
wait_for() { for _ in $(seq 90); do eval "$1" >/dev/null 2>&1 && return; sleep 1; done; ctl list; fail "waited too long for: $1"; }

for n in 70 71 72; do config $n "$old" "$d/old$n"; done
run 70; wait_for leader; run 71; run 72
L=$(leader); streaming="[ \"\$(sql \$(leader) 'select count(*) from pg_stat_replication where state = \$\$streaming\$\$')\" = 2 ]"
wait_for "$streaming"
sql "$L" "create table t (id int primary key); insert into t select generate_series(1, 1000)"
ctl edit-config --force -s postgresql.parameters.work_mem=7MB >/dev/null; wait_for "[ \"\$(sql $L 'show work_mem')\" = 7MB ]"
"$pghop" check --dsn "host=127.0.0.1 port=56$L user=postgres password=pw dbname=postgres sslmode=disable" --target "$to" > "$d/plan"
grep -q "Patroni:" "$d/plan" || { cat "$d/plan"; fail "pghop did not notice Patroni"; }
echo "ok: pghop finds Patroni on the primary"

# The plan: stop Patroni everywhere, pg_upgrade the primary, clear the old state, start it, rebuild the others.
for n in 70 71 72; do [ $n = "$L" ] || { kill "${pid[$n]}"; wait "${pid[$n]}" || true; }; done
kill "${pid[$L]}"; wait "${pid[$L]}" || true
"$new/initdb" -D "$d/new$L" -U postgres --encoding=UTF8 --data-checksums --auth-local=trust --auth-host=md5 --pwfile=<(echo pw) >/dev/null
(cd "$d" && "$new/pg_upgrade" -b "$old" -B "$new" -d "$d/old$L" -D "$d/new$L" -U postgres > up.log 2>&1) || { tail -30 "$d/up.log"; fail "pg_upgrade failed"; }
if [ -z "${SKIP_REMOVE:-}" ]; then printf '%s\nYes I am aware\n' "$name" | ctl remove "$name" >/dev/null; fi
[ -z "${SKIP_DYNAMIC:-}" ] && cp "$d/old$L/patroni.dynamic.json" "$d/new$L/"
for n in 70 71 72; do config $n "$new" "$d/new$n"; done
run "$L"; wait_for "[ \"\$(leader)\" = $L ]"
for n in 70 71 72; do [ $n = "$L" ] || run $n; done
wait_for "$streaming"
[ "$(sql "$L" 'select count(*) from t')" = 1000 ] || fail "rows are missing"
# Patroni runs with the new cluster's own defaults for some settings until one more restart.
ctl list | grep -q "Pending restart" && ctl restart "$name" --pending --force >/dev/null
wait_for "$streaming"
[ "$(sql "$L" 'show max_connections')" = 57 ] || fail "settings kept in Patroni were lost"
[ "$(sql "$L" 'show work_mem')" = 7MB ] || fail "a setting changed with patronictl was lost"
echo "ok: upgraded to $to with both replicas streaming and Patroni's settings kept"
for n in 70 71 72; do [ $n = "$L" ] || { ctl switchover --leader "n$L" --candidate "n$n" --force >/dev/null; N=$n; break; }; done
wait_for "[ \"\$(leader)\" = $N ]"; wait_for "$streaming"
sql "$N" "insert into t values (1001)"
"$pghop" check --dsn "host=127.0.0.1 port=56$N user=postgres password=pw dbname=postgres sslmode=disable" > "$d/plan"
grep -q "RESOLVE FIRST" "$d/plan" && fail "blockers after the upgrade"
echo "ok: switchover works on the new version"
