#!/usr/bin/env bash
# Runs the ```sh blocks of docs/tutorial.md one after the other, as a reader would.
# Needs Docker, and pghop in PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
trap 'docker rm -f pghop-lab >/dev/null 2>&1 || true; docker volume rm pghop-lab >/dev/null 2>&1 || true' EXIT
awk '/^```sh$/ {on = 1; next} /^```$/ {on = 0} on' docs/tutorial.md > /tmp/tutorial.sh
bash -euxo pipefail /tmp/tutorial.sh 2>&1 | tee /tmp/tutorial.log
for want in "pg_upgrade refuses tables that store reg" "PostgreSQL 17 removed" "nothing left to resolve" "Upgrade Complete" "^ready"; do
  grep -q "$want" /tmp/tutorial.log || { echo "FAIL: the tutorial did not print: $want"; exit 1; }
done
