# Runs ON THE SERVER, fed to `bash -s` by deploy.sh. Does exactly the manual install steps: verify the checksum,
# unpack, and run the patch's apply-patch.sh on the bundle (which records the version in <bundle>/.securefix-patch).
# Args: upload_dir version bundle_path commit who
set -euo pipefail
dir="$1" version="$2" bundle="$3"
export VT_PATCH_COMMIT="$4" VT_PATCH_BY="$5"
cd "$dir"
if [[ -f "$bundle/.securefix-patch" ]] && grep -qx "version=${version}" "$bundle/.securefix-patch"; then
  echo "    Note: ${version} is already installed; applying it again (bump PATCH_VERSION for a new release)."
fi
sha256sum -c "vulntriage-patch-${version}.tar.gz.sha256"
rm -rf "vulntriage-patch-${version}"
tar -xzf "vulntriage-patch-${version}.tar.gz"
bash "vulntriage-patch-${version}/apply-patch.sh" "$bundle"
