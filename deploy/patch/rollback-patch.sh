#!/usr/bin/env bash
# Run on the AIR-GAPPED server. Undoes the last apply-patch.sh: puts back the files of the newest patch-backup-*
# folder in the bundle, restarts web and worker, and renames that folder to rolled-back-*, so running this again goes
# one more patch back. The database is not touched.
# apply-patch.sh copies this script into the bundle; the GitLab CI/CD rollback job (deploy/ci/rollback.sh) runs the
# same script.
#
# Usage: bash rollback-patch.sh /path/to/installed/bundle
set -euo pipefail
dest="${1:?Usage: bash rollback-patch.sh /path/to/installed/bundle (the folder with docker-compose.yml and .env)}"
cd "$dest"
[[ -f docker-compose.yml && -f .env ]] || { echo "$dest has no docker-compose.yml or .env; point at the installed bundle."; exit 1; }
backup="$(ls -1d patch-backup-* 2>/dev/null | sort | tail -n 1 || true)"
[[ -n "$backup" ]] || { echo "No patch-backup-* folder in $dest: nothing to roll back to."; exit 1; }

echo "==> Restoring the files saved in $dest/$backup"
for d in app vendor docs; do
  if [[ -e "$backup/$d" ]]; then rm -rf "$d" && cp -a "$backup/$d" "$d"; fi
done
for f in run.sh docker-compose.yml docker-compose.override.yml nginx.conf install.sh README.md requirements.txt; do
  if [[ -e "$backup/$f" ]]; then cp -a "$backup/$f" "$f"; fi
done
# A backup from before patch mode has no override; left in place it would mount the patch's code over the image.
[[ -e "$backup/docker-compose.override.yml" ]] || rm -f docker-compose.override.yml
if [[ -e "$backup/.securefix-patch" ]]; then
  cp -a "$backup/.securefix-patch" .securefix-patch
else
  printf 'version=unknown (rolled back to %s)\nat=%s\n' "$backup" "$(date -Is)" > .securefix-patch
fi
chmod -R a+rX app vendor 2>/dev/null || true
docker compose config -q

echo "==> Restarting"
docker compose up -d
docker compose restart web worker
echo "==> Waiting for the web container to be healthy"
state=unknown
for _ in $(seq 1 30); do
  state=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q web)" 2>/dev/null || echo unknown)
  [[ "$state" == "healthy" ]] && break
  sleep 4
done
docker compose ps
kept="rolled-back-${backup#patch-backup-}"
mv "$backup" "$kept"
if [[ "$state" != "healthy" ]]; then
  echo "Rolled back, but the web container isn't healthy (state: $state). Check: docker compose logs web"
  exit 1
fi
echo
echo "Rolled back. Installed now: $(grep '^version=' .securefix-patch | cut -d= -f2-)."
echo "The files of the undone patch's backup are kept in $dest/$kept; delete it when no longer needed."
