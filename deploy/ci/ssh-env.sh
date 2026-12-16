# Sourced by the GitLab CI deploy and rollback jobs. Checks the CI/CD variables and sets up SSH to the server:
#   SSH_CMD / SCP_CMD   arrays to run ssh / scp with the deploy key and the pinned host key
#   TARGET              user@host
# The key is copied to a private temp file (ssh refuses keys others can read) and removed when the job's shell exits.
missing=()
for v in SSH_PRIVATE_KEY SSH_KNOWN_HOSTS DEPLOY_HOST DEPLOY_USER DEPLOY_BUNDLE_PATH; do
  [[ -n "${!v:-}" ]] || missing+=("$v")
done
if (( ${#missing[@]} )); then
  echo "Missing CI/CD variables: ${missing[*]}"
  echo "Set them under Settings > CI/CD > Variables (Protected), see docs/deployment.md."
  exit 1
fi
for v in SSH_PRIVATE_KEY SSH_KNOWN_HOSTS; do
  [[ -f "${!v}" ]] || { echo "$v must be a CI/CD variable of type File."; exit 1; }
done
command -v ssh >/dev/null && command -v scp >/dev/null || { echo "The runner needs ssh and scp (openssh-client)."; exit 1; }

SSH_KEY_TMP="$(mktemp -d)"
trap 'rm -rf "$SSH_KEY_TMP"' EXIT
install -m 600 "$SSH_PRIVATE_KEY" "$SSH_KEY_TMP/id"
opts=(-i "$SSH_KEY_TMP/id" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes
      -o UserKnownHostsFile="$SSH_KNOWN_HOSTS" -o ConnectTimeout=20 -o ServerAliveInterval=30)
SSH_CMD=(ssh "${opts[@]}" -p "${DEPLOY_PORT:-22}")
SCP_CMD=(scp "${opts[@]}" -P "${DEPLOY_PORT:-22}")
TARGET="${DEPLOY_USER}@${DEPLOY_HOST}"
