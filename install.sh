#!/usr/bin/env bash
set -euo pipefail

REPO="${FLEET_REPO:-YangEhz/fleet}"
INSTALL_DIR="${FLEET_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${FLEET_VERSION:-}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found: $1" >&2
    exit 1
  fi
}

need_cmd uname
need_cmd curl
need_cmd tar
need_cmd awk

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Darwin-arm64|Darwin-aarch64)
    TARGET="aarch64-apple-darwin"
    ;;
  Darwin-x86_64)
    TARGET="x86_64-apple-darwin"
    ;;
  Linux-x86_64|Linux-amd64)
    TARGET="x86_64-unknown-linux-gnu"
    ;;
  *)
    echo "error: unsupported platform: ${OS} ${ARCH}" >&2
    echo "supported targets: aarch64-apple-darwin, x86_64-apple-darwin, x86_64-unknown-linux-gnu" >&2
    exit 1
    ;;
esac

ARCHIVE="fleet-${TARGET}.tar.gz"
CHECKSUM="${ARCHIVE}.sha256"

if [ -n "$VERSION" ]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
else
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fleet-install.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "Downloading ${ARCHIVE} from ${REPO}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/${CHECKSUM}" -o "${TMP_DIR}/${CHECKSUM}"

expected_sha="$(awk '{print $1}' "${TMP_DIR}/${CHECKSUM}")"
if [ -z "$expected_sha" ]; then
  echo "error: invalid checksum file: ${CHECKSUM}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual_sha="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  actual_sha="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "error: neither sha256sum nor shasum found" >&2
  exit 1
fi

if [ "$expected_sha" != "$actual_sha" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${expected_sha}" >&2
  echo "  actual:   ${actual_sha}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"

if [ ! -f "${TMP_DIR}/fleet" ]; then
  echo "error: fleet binary not found in ${ARCHIVE}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/fleet" "${INSTALL_DIR}/fleet"
chmod 755 "${INSTALL_DIR}/fleet"

echo "Installed fleet to ${INSTALL_DIR}/fleet"

if [ -f "${TMP_DIR}/SKILL.md" ] && [ -d "${HOME}/.claude" ]; then
  SKILL_DIR="${FLEET_SKILL_DIR:-${HOME}/.claude/skills/fleet}"
  if [ ! -L "$SKILL_DIR" ] && [ ! -e "${SKILL_DIR}/SKILL.md" ]; then
    mkdir -p "$SKILL_DIR"
    cp "${TMP_DIR}/SKILL.md" "${SKILL_DIR}/SKILL.md"
    echo "Installed Agent skill to ${SKILL_DIR}/SKILL.md"
  fi
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    echo ""
    echo "Warning: ${INSTALL_DIR} is not in your PATH."
    echo "Add it to your shell profile:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
