#!/usr/bin/env bash
# Dump the BruteForceGuard PostgreSQL database from the production compose stack.
#
#   scripts/backup_db.sh [backup_dir] [keep_days]
#
# Writes <backup_dir>/bfg-YYYYmmdd-HHMMSS.dump (pg_dump custom format, compressed)
# and deletes dumps older than keep_days (default 14). Defaults: ./backups, 14.
# The dump is written to a temp file first, so a failed run never leaves a
# truncated file that looks like a good backup.
#
# Schedule daily at 02:30 with cron (crontab -e):
#   30 2 * * * cd /path/to/BruteForceGuard-main && scripts/backup_db.sh >> backups/backup.log 2>&1
#
# Restore: scripts/restore_db.sh <dump file>
set -euo pipefail

BACKUP_DIR="${1:-backups}"
KEEP_DAYS="${2:-14}"
COMPOSE=(docker compose -f docker-compose.prod.yml)

case "$KEEP_DAYS" in ''|*[!0-9]*) echo "keep_days must be a number" >&2; exit 2;; esac

mkdir -p "$BACKUP_DIR"
stamp="$(date +%Y%m%d-%H%M%S)"
final="$BACKUP_DIR/bfg-$stamp.dump"
tmp="$final.partial"
trap 'rm -f "$tmp"' EXIT

# -T: no TTY, so binary output is not mangled. Credentials come from the container env.
"${COMPOSE[@]}" exec -T postgres pg_dump -U bfg_user -d bruteforceguard --format=custom > "$tmp"

if [ ! -s "$tmp" ]; then
  echo "backup is empty, aborting" >&2
  exit 1
fi
mv "$tmp" "$final"
chmod 600 "$final"
echo "$(date -Is) wrote $final ($(du -h "$final" | cut -f1))"

find "$BACKUP_DIR" -maxdepth 1 -name 'bfg-*.dump' -mtime +"$KEEP_DAYS" -print -delete
