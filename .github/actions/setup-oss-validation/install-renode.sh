#!/usr/bin/env bash
# Run after restoring the portable Renode cache and any job-specific pip cache.
set -euxo pipefail

cache_dir="$HOME/.cache/tardigrade-ci/renode-${RENODE_SHA256}"
if [ ! -x "${cache_dir}/renode-test" ]; then
  tarball="${RUNNER_TEMP}/renode.tar.gz"
  python3 scripts/action_helpers.py download-renode \
    --url "${RENODE_URL}" --sha256 "${RENODE_SHA256}" --output "${tarball}"
  rm -rf "${cache_dir}"
  mkdir -p "${cache_dir}"
  tar -xzf "${tarball}" -C "${cache_dir}" --strip-components=1
fi
ln -sfn "${cache_dir}" "${RUNNER_TEMP}/renode"

# The installed CLI supplies its own dependencies in a virtual environment.
if [[ "${1:-}" != "--archive-only" ]]; then
  python3 -m pip install --user \
    -c requirements-renode-constraints.txt \
    -r "${RUNNER_TEMP}/renode/tests/requirements.txt"
fi
