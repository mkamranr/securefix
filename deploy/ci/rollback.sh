#!/usr/bin/env bash
# GitLab CI job rollback-production (manual): runs deploy/patch/rollback-patch.sh on the server, the same script as a
# manual rollback. It puts back the files saved by the last apply-patch.sh; running it again goes one more patch back.
set -euo pipefail
cd "$(dirname "$0")/../.."
source deploy/ci/ssh-env.sh
echo "==> Rolling back $DEPLOY_BUNDLE_PATH on $TARGET"
"${SSH_CMD[@]}" "$TARGET" "bash -s -- $(printf '%q' "$DEPLOY_BUNDLE_PATH")" < deploy/patch/rollback-patch.sh
