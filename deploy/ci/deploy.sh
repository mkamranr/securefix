#!/usr/bin/env bash
# GitLab CI job deploy-production: copies the patch built by build-patch to the server over SSH and applies it to the
# installed bundle with apply-patch.sh. Fails when apply-patch.sh does (e.g. the web container isn't healthy).
set -euo pipefail
cd "$(dirname "$0")/../.."
source deploy/ci/ssh-env.sh

version="$(tr -d '[:space:]' < PATCH_VERSION)"
tarball="dist/vulntriage-patch-${version}.tar.gz"
[[ -f "$tarball" && -f "$tarball.sha256" ]] || { echo "$tarball is missing; did the build-patch job run?"; exit 1; }
remote_dir="${DEPLOY_UPLOAD_DIR:-securefix-patches}/${version}-${CI_COMMIT_SHORT_SHA:-manual}"

echo "==> Uploading $tarball to $TARGET:$remote_dir"
"${SSH_CMD[@]}" "$TARGET" "mkdir -p $(printf '%q' "$remote_dir")"
"${SCP_CMD[@]}" "$tarball" "$tarball.sha256" "$TARGET:$remote_dir/"

echo "==> Applying it to $DEPLOY_BUNDLE_PATH"
"${SSH_CMD[@]}" "$TARGET" "bash -s -- $(printf '%q ' "$remote_dir" "$version" "$DEPLOY_BUNDLE_PATH" \
  "${CI_COMMIT_SHORT_SHA:-manual}" "${GITLAB_USER_LOGIN:-ci}")" < deploy/ci/remote-deploy.sh
