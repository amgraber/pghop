#!/usr/bin/env bash
# Installs extension packages for a PostgreSQL major on Ubuntu, from PostgreSQL's own apt
# repository or, for the oldest build that still exists, from its archive.
# Usage: test/combo-install.sh oldest|newest MAJOR EXTENSION...
set -euo pipefail
which=$1 major=$2; shift 2
declare -A pkg=([vector]=pgvector [postgis]=postgis-3 [timescaledb]=timescaledb [pg_partman]=partman [pg_cron]=cron
  [pg_repack]=repack [pgaudit]=pgaudit [hypopg]=hypopg [pgrouting]=pgrouting)
codename=$(lsb_release -cs)
if [ ! -f /etc/apt/sources.list.d/pgdg-archive.list ]; then
  sudo apt-get update -q && sudo apt-get install -yq postgresql-common jq
  sudo sed -i 's/^#\?create_main_cluster.*/create_main_cluster = false/' /etc/postgresql-common/createcluster.conf
  sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
  echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg] https://apt-archive.postgresql.org/pub/repos/apt $codename-pgdg-archive main" |
    sudo tee /etc/apt/sources.list.d/pgdg-archive.list
  sudo apt-get update -q
fi
sudo apt-get install -yq "postgresql-$major"
want=()
for e in $*; do # also takes them as one argument
  p=postgresql-$major-${pkg[$e]}
  versions=$(apt-cache madison "$p" | awk '{print $3}' | sort -uV)
  echo "$p: $(tr '\n' ' ' <<< "$versions")"
  if [ "$which" = oldest ]; then v=$(head -1 <<< "$versions"); else v=$(tail -1 <<< "$versions"); fi
  want+=("$p=$v")
  if [ "$e" = postgis ] || [ "$e" = pgrouting ]; then want+=("$p-scripts=$v"); fi
done
sudo apt-get install -yq --allow-downgrades "${want[@]}"
