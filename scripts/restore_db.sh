#!/usr/bin/env bash
# Restore a dump made by scripts/backup_db.sh into the production compose stack.
#
#   scripts/restore_db.sh backups/bfg-YYYYmmdd-HHMMSS.dump
#
# This REPLACES the current data (pg_restore --clean --if-exists). It asks for
# confirmation; set CONFIRM=yes to skip the prompt in automation.
# Stop the backend first so nothing writes during the restore:
#   docker compose -f docker-compose.prod.yml stop backend
# ...and start it again afterwards:
#   docker compose -f docker-compose.prod.yml start backend
set -euo pipefail

DUMP="${1:?usage: scripts/restore_db.sh <dump file>}"
COMPOSE=(docker compose -f docker-compose.prod.yml)

[ -s "$DUMP" ] || { echo "dump not found or empty: $DUMP" >&2; exit 1; }

if [ "${CONFIRM:-}" != "yes" ]; then
  read -r -p "This overwrites the current database with $DUMP. Type 'restore' to continue: " answer
  [ "$answer" = "restore" ] || { echo "aborted"; exit 1; }
fi

"${COMPOSE[@]}" exec -T postgres pg_restore -U bfg_user -d bruteforceguard \
  --clean --if-exists --no-owner < "$DUMP"
echo "restore finished from $DUMP"
