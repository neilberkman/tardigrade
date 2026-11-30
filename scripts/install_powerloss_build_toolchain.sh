#!/usr/bin/env bash
# Install host build tools and the pinned public ARM toolchain.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TOOLCHAIN_VERSION="13.2.1-1.1"
TOOLCHAIN_URL="https://github.com/xpack-dev-tools/arm-none-eabi-gcc-xpack/releases/download/v${TOOLCHAIN_VERSION}/xpack-arm-none-eabi-gcc-${TOOLCHAIN_VERSION}-linux-x64.tar.gz"
TOOLCHAIN_SHA256="1252a8cafe9237de27a765376697230368eec21db44dc3f1edeb8d838dabd530"
INSTALL_ROOT="${REPO_ROOT}/third_party"
TOOLCHAIN_ROOT="${INSTALL_ROOT}/xpack-arm-none-eabi-gcc-${TOOLCHAIN_VERSION}"

sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    curl \
    device-tree-compiler \
    git \
    kconfig-frontends \
    make \
    ninja-build \
    python3 \
    python3-pip \
    python3-venv \
    xz-utils

if [[ -x "${TOOLCHAIN_ROOT}/bin/arm-none-eabi-gcc" && \
      -x "${TOOLCHAIN_ROOT}/bin/arm-none-eabi-gdb" ]]; then
    exit 0
fi

mkdir -p "${INSTALL_ROOT}"
TEMP_ROOT="$(mktemp -d "${INSTALL_ROOT}/pb-toolchain.XXXXXXXX")"
cleanup() {
    rm -rf "${TEMP_ROOT}"
}
trap cleanup EXIT

ARCHIVE="${TEMP_ROOT}/toolchain.tar.gz"
curl --fail --location --proto '=https' --tlsv1.2 \
    "${TOOLCHAIN_URL}" -o "${ARCHIVE}"
echo "${TOOLCHAIN_SHA256}  ${ARCHIVE}" | sha256sum -c -
tar -xzf "${ARCHIVE}" -C "${INSTALL_ROOT}"

test -x "${TOOLCHAIN_ROOT}/bin/arm-none-eabi-gcc"
test -x "${TOOLCHAIN_ROOT}/bin/arm-none-eabi-gdb"
