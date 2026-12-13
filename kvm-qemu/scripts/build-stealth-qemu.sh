#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# build-stealth-qemu.sh
# Reproducible clone -> patch -> configure -> build -> install pipeline for
# hardened QEMU (x86_64-softmmu) 8.x / 9.x / 10.x.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCHER="${SCRIPT_DIR}/patch-qemu-source.py"

QEMU_VERSION="v9.2.2"
QEMU_REPO="https://gitlab.com/qemu-project/qemu.git"
WORK_DIR="${HOME}/build-stealth-qemu"
PREFIX="/usr/local"
BRAND="ASUS"
PROFILE=""
OEM_ID=""
OEM_TABLE_ID=""
CREATOR_ID=""
CHASSIS_TYPE=""
JOBS="$(nproc 2>/dev/null || echo 4)"
DO_INSTALL=0
SKIP_CLONE=0

usage() {
  cat <<'EOF'
Usage: build-stealth-qemu.sh [OPTIONS]

Clones, stealth-patches, verifies, and compiles QEMU x86_64-softmmu.

Options:
  --version <tag>        QEMU git tag/branch (default: v9.2.2)
  --work-dir <dir>       Working build directory (default: ~/build-stealth-qemu)
  --prefix <dir>         Install prefix (default: /usr/local)
  --brand <name>         Brand preset: ASUS, ACER, DELL, MSI, GIGABYTE (default: ASUS)
  --profile <json>       Hardware JSON profile from extract-host-hardware.sh
  --oem-id <6B>          Override ACPI 6-byte OEM ID
  --oem-table-id <8B>    Override ACPI 8-byte OEM Table ID
  --creator-id <4B>      Override ACPI 4-byte Creator ID
  --chassis-type <hex>   Override SMBIOS Type 3 chassis type (e.g. 0x03 or 0x0A)
  --jobs <n>             Parallel build jobs (default: nproc)
  --skip-clone           Reuse existing source checkout in --work-dir/qemu
  --install              Run 'sudo ninja -C build install' after build
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) QEMU_VERSION="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --brand) BRAND="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --oem-id) OEM_ID="$2"; shift 2 ;;
    --oem-table-id) OEM_TABLE_ID="$2"; shift 2 ;;
    --creator-id) CREATOR_ID="$2"; shift 2 ;;
    --chassis-type) CHASSIS_TYPE="$2"; shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --skip-clone) SKIP_CLONE=1; shift ;;
    --install) DO_INSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for tool in git python3 ninja pkg-config gcc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[ERROR] Missing required build dependency: $tool" >&2
    exit 1
  fi
done

if [[ ! -f "$PATCHER" ]]; then
  echo "[ERROR] Patcher script not found: $PATCHER" >&2
  exit 1
fi

SRC_DIR="${WORK_DIR}/qemu"
BUILD_DIR="${SRC_DIR}/build"

mkdir -p "$WORK_DIR"

if [[ "$SKIP_CLONE" -eq 0 ]]; then
  if [[ -d "${SRC_DIR}/.git" ]]; then
    echo "[INFO] Resetting existing QEMU checkout in ${SRC_DIR} to ${QEMU_VERSION}..."
    git -C "$SRC_DIR" fetch --depth 1 origin tag "$QEMU_VERSION" || git -C "$SRC_DIR" fetch --depth 1 origin "$QEMU_VERSION"
    git -C "$SRC_DIR" checkout --force FETCH_HEAD
    git -C "$SRC_DIR" clean -fdx -e build
  else
    echo "[INFO] Cloning QEMU ${QEMU_VERSION} into ${SRC_DIR}..."
    git clone --depth 1 --branch "$QEMU_VERSION" "$QEMU_REPO" "$SRC_DIR"
  fi
fi

PATCH_ARGS=(
  --qemu-dir "$SRC_DIR"
  --brand "$BRAND"
  --strict-all-files
)
[[ -n "$PROFILE" ]] && PATCH_ARGS+=(--profile "$PROFILE")
[[ -n "$OEM_ID" ]] && PATCH_ARGS+=(--oem-id "$OEM_ID")
[[ -n "$OEM_TABLE_ID" ]] && PATCH_ARGS+=(--oem-table-id "$OEM_TABLE_ID")
[[ -n "$CREATOR_ID" ]] && PATCH_ARGS+=(--creator-id "$CREATOR_ID")
[[ -n "$CHASSIS_TYPE" ]] && PATCH_ARGS+=(--chassis-type "$CHASSIS_TYPE")

echo "[INFO] Applying QEMU stealth source patches..."
python3 "$PATCHER" "${PATCH_ARGS[@]}"

echo "[INFO] Verifying patched QEMU source tree..."
python3 "$PATCHER" "${PATCH_ARGS[@]}" --verify

echo "[INFO] Configuring QEMU x86_64-softmmu (KVM + VFIO + TPM + minimal attack surface)..."
mkdir -p "$BUILD_DIR"
pushd "$BUILD_DIR" >/dev/null

../configure \
  --prefix="$PREFIX" \
  --target-list=x86_64-softmmu \
  --enable-kvm \
  --enable-linux-aio \
  --enable-libusb \
  --enable-tpm \
  --enable-vhost-net \
  --enable-slirp \
  --disable-werror \
  --disable-docs \
  --disable-guest-agent \
  --disable-spice \
  --disable-gtk \
  --disable-sdl \
  --disable-xen \
  --disable-brlapi

echo "[INFO] Building QEMU with ninja (-j ${JOBS})..."
ninja -j "$JOBS" qemu-system-x86_64

echo "[INFO] Sanity-checking compiled binary for leaked VMP keywords & hardware artifacts..."
echo "       Scrubbed targets: QEMU, BOCHS, BXPC, WAET, QEMU0002, QEMU HARDDISK, QEMU DVD-ROM,"
echo "                         QEMU USB, Red Hat, 1af4:1100, 1b36:000c, SMBIOS Type 0 bit4 (0x10),"
echo "                         Type 3 chassis (0x01), Type 4/17 defaults."
VMP_LEAK_PATTERN='^(BOCHS |BXPC    |QEMU0002|QEMU HARDDISK|QEMU DVD-ROM|QEMU USB Mouse|QEMU USB Tablet|QEMU USB Keyboard|QEMU USB Hub|QEMU USB HARDDRIVE|QEMU NVMe Ctrl)$'
if strings ./qemu-system-x86_64 | grep -E "$VMP_LEAK_PATTERN" >/dev/null 2>&1; then
  echo "[WARN] Residual VMP keyword literal detected in binary (inspect symbols below):" >&2
  strings ./qemu-system-x86_64 | grep -E "$VMP_LEAK_PATTERN" | sort -u >&2 || true
else
  echo "[OK] Zero leaked VMP firmware/storage/USB literals found in qemu-system-x86_64 binary."
fi

if [[ "$DO_INSTALL" -eq 1 ]]; then
  echo "[INFO] Installing hardened QEMU to ${PREFIX}..."
  sudo ninja install
  echo "[OK] Installed: ${PREFIX}/bin/qemu-system-x86_64"
else
  echo "[OK] Build complete: ${BUILD_DIR}/qemu-system-x86_64"
  echo "     Run with --install or 'sudo ninja -C ${BUILD_DIR} install' to install."
fi

popd >/dev/null
