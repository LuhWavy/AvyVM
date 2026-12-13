#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# build-stealth-ovmf.sh
# Clones EDK2, applies stealth OVMF patches (ACPI PCDs, FirmwareVendor, SMBIOS
# Type 0 VM bit clear, BGRT Logo.bmp replacement), compiles OVMF_CODE.fd &
# OVMF_VARS.fd with Secure Boot + SMM + TPM 2.0, enrolls Microsoft 2011+2023
# Secure Boot keys via virt-fw-vars, and emits swtpm/libtpms hardening notes.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCHER="${SCRIPT_DIR}/patch-edk2-ovmf.py"

EDK2_TAG="edk2-stable202411"
EDK2_REPO="https://github.com/tianocore/edk2.git"
WORK_DIR="${HOME}/build-stealth-ovmf"
INSTALL_DIR="/usr/local/share/ovmf"
NVRAM_OUT="/var/lib/libvirt/qemu/nvram/win11-hardened_VARS.fd"
BRAND="ASUS"
PROFILE=""
OEM_ID=""
OEM_TABLE_ID=""
CREATOR_ID=""
LOGO_BMP=""
OEM_PK_CERT=""
OEM_PK_GUID="77fa9abd-0359-4d32-bd60-28f4e78f784b"
JOBS="$(nproc 2>/dev/null || echo 4)"
SKIP_CLONE=0
DO_INSTALL=0

usage() {
  cat <<'EOF'
Usage: build-stealth-ovmf.sh [OPTIONS]

Builds hardened OVMF firmware (Secure Boot + SMM + TPM 2.0) and enrolls
Microsoft Secure Boot keys via virt-fw-vars.

Options:
  --tag <git-tag>        EDK2 release tag (default: edk2-stable202411)
  --work-dir <dir>       Working directory (default: ~/build-stealth-ovmf)
  --install-dir <dir>    Target install dir for OVMF_CODE_hardened.fd (default: /usr/local/share/ovmf)
  --nvram-out <path>     Enrolled OVMF_VARS output path (default: /var/lib/libvirt/qemu/nvram/win11-hardened_VARS.fd)
  --brand <name>         Brand preset: ASUS, ACER, DELL, MSI, GIGABYTE (default: ASUS)
  --profile <json>       Hardware profile JSON from extract-host-hardware.sh
  --oem-id <6B>          Override ACPI 6-byte OEM ID
  --oem-table-id <8B>    Override ACPI 8-byte OEM Table ID
  --creator-id <4B>      Override ACPI 4-byte Creator ID
  --logo-bmp <path>      Optional custom 24-bit BMP for BGRT Logo.bmp
  --oem-pk-cert <pem>    Optional OEM self-signed Platform Key cert (PEM) for virt-fw-vars
  --jobs <n>             Build parallelism (default: nproc)
  --skip-clone           Reuse existing EDK2 checkout
  --install              Install OVMF_CODE_hardened.fd & enrolled VARS with sudo
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) EDK2_TAG="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --nvram-out) NVRAM_OUT="$2"; shift 2 ;;
    --brand) BRAND="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --oem-id) OEM_ID="$2"; shift 2 ;;
    --oem-table-id) OEM_TABLE_ID="$2"; shift 2 ;;
    --creator-id) CREATOR_ID="$2"; shift 2 ;;
    --logo-bmp) LOGO_BMP="$2"; shift 2 ;;
    --oem-pk-cert) OEM_PK_CERT="$2"; shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --skip-clone) SKIP_CLONE=1; shift ;;
    --install) DO_INSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for tool in git python3 make gcc g++ nasm iasl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[ERROR] Missing required EDK2 build dependency: $tool" >&2
    exit 1
  fi
done

EDK2_DIR="${WORK_DIR}/edk2"
mkdir -p "$WORK_DIR"

if [[ "$SKIP_CLONE" -eq 0 ]]; then
  if [[ -d "${EDK2_DIR}/.git" ]]; then
    echo "[INFO] Updating existing EDK2 checkout to ${EDK2_TAG}..."
    git -C "$EDK2_DIR" fetch --depth 1 origin tag "$EDK2_TAG"
    git -C "$EDK2_DIR" checkout --force FETCH_HEAD
    git -C "$EDK2_DIR" submodule update --init --recursive --depth 1
  else
    echo "[INFO] Cloning EDK2 ${EDK2_TAG}..."
    git clone --depth 1 --branch "$EDK2_TAG" "$EDK2_REPO" "$EDK2_DIR"
    git -C "$EDK2_DIR" submodule update --init --recursive --depth 1
  fi
fi

PATCH_ARGS=(
  --edk2-dir "$EDK2_DIR"
  --brand "$BRAND"
  --strict-all-files
)
[[ -n "$PROFILE" ]] && PATCH_ARGS+=(--profile "$PROFILE")
[[ -n "$OEM_ID" ]] && PATCH_ARGS+=(--oem-id "$OEM_ID")
[[ -n "$OEM_TABLE_ID" ]] && PATCH_ARGS+=(--oem-table-id "$OEM_TABLE_ID")
[[ -n "$CREATOR_ID" ]] && PATCH_ARGS+=(--creator-id "$CREATOR_ID")
[[ -n "$LOGO_BMP" ]] && PATCH_ARGS+=(--logo-bmp "$LOGO_BMP")

echo "[INFO] Patching EDK2 / OVMF sources..."
python3 "$PATCHER" "${PATCH_ARGS[@]}"
python3 "$PATCHER" "${PATCH_ARGS[@]}" --verify

echo "[INFO] Building EDK2 BaseTools & OVMF (Secure Boot + SMM + TPM 2.0)..."
pushd "$EDK2_DIR" >/dev/null
make -C BaseTools -j "$JOBS"

set +u
# shellcheck disable=SC1091
source edksetup.sh
set -u

build \
  -a X64 \
  -t GCC5 \
  -b RELEASE \
  -n "$JOBS" \
  -p OvmfPkg/OvmfPkgX64.dsc \
  -D FD_SIZE_4MB \
  -D NETWORK_ENABLE=FALSE \
  -D SECURE_BOOT_ENABLE=TRUE \
  -D SMM_REQUIRE=TRUE \
  -D TPM2_ENABLE=TRUE \
  -D TPM2_CONFIG_ENABLE=TRUE

FV_DIR="${EDK2_DIR}/Build/OvmfX64/RELEASE_GCC5/FV"
CODE_FD="${FV_DIR}/OVMF_CODE.fd"
VARS_FD="${FV_DIR}/OVMF_VARS.fd"
ENROLLED_VARS="${WORK_DIR}/OVMF_VARS_enrolled.fd"

if [[ ! -f "$CODE_FD" || ! -f "$VARS_FD" ]]; then
  echo "[ERROR] Expected OVMF outputs not found in ${FV_DIR}" >&2
  exit 1
fi
popd >/dev/null

echo "[INFO] Enrolling Microsoft 2011 + 2023 Secure Boot keys via virt-fw-vars..."
if command -v virt-fw-vars >/dev/null 2>&1; then
  if [[ -n "$OEM_PK_CERT" && -f "$OEM_PK_CERT" ]]; then
    virt-fw-vars \
      --input "$VARS_FD" \
      --output "$ENROLLED_VARS" \
      --set-pk "$OEM_PK_GUID" "$OEM_PK_CERT" \
      --enroll-cert \
      --microsoft-kek \
      --microsoft-db \
      --secure-boot || \
    virt-fw-vars \
      --input "$VARS_FD" \
      --output "$ENROLLED_VARS" \
      --enroll-redhat \
      --secure-boot
  else
    # Note: Enrolls Microsoft KEK + db (2011 + 2023 UEFI CAs where supported by python3-virt-firmware).
    # For maximum stealth, generate a realistic OEM PK cert (e.g. CN=ASUSTeK MotherBoard SW Key Certificate)
    # and pass --oem-pk-cert to replace the Red Hat PK.
    virt-fw-vars \
      --input "$VARS_FD" \
      --output "$ENROLLED_VARS" \
      --enroll-redhat \
      --secure-boot
  fi
  echo "[OK] Enrolled Secure Boot VARS: ${ENROLLED_VARS}"
else
  echo "[WARN] virt-fw-vars (python3-virt-firmware) not installed; copying raw OVMF_VARS.fd." >&2
  cp "$VARS_FD" "$ENROLLED_VARS"
fi

if [[ "$DO_INSTALL" -eq 1 ]]; then
  sudo mkdir -p "$INSTALL_DIR" "$(dirname "$NVRAM_OUT")"
  sudo install -m 0644 "$CODE_FD" "${INSTALL_DIR}/OVMF_CODE_hardened.fd"
  sudo install -m 0644 "$VARS_FD" "${INSTALL_DIR}/OVMF_VARS_clean.fd"
  sudo install -m 0644 "$ENROLLED_VARS" "$NVRAM_OUT"
  echo "[OK] Installed OVMF_CODE_hardened.fd -> ${INSTALL_DIR}/OVMF_CODE_hardened.fd"
  echo "[OK] Installed enrolled NVRAM        -> ${NVRAM_OUT}"
fi

cat <<'EOF'

================================================================================
vTPM 2.0 (swtpm + libtpms) Hardening Notes:
================================================================================
1. Default libtpms reports TPM2_PT_MANUFACTURER="IBM" / "SW   TPM".
   To spoof an Infineon SLB9670 in libtpms before building libtpms from source:
     Edit src/tpm2/VendorString.h:
       #define MANUFACTURER    "IFX\0"
       #define VENDOR_STRING_1 "SLB9"
       #define VENDOR_STRING_2 "670\0"
2. Customize /etc/swtpm-localca.options so EK/Platform certs omit "swtpm"/"Red Hat":
     --platform-manufacturer "ASUSTeK COMPUTER INC."
     --platform-version "1.0"
     --platform-model "SLB9670"
3. Honest Cryptographic Boundary:
   swtpm-localca signs the EK certificate with a local host CA, NOT Infineon's
   hardware root CA. This satisfies Windows 11, VMProtect 3.x+, VMAware, Pafish,
   and Al-Khaser, but kernel anti-cheats performing remote EK CA chain attestation
   (e.g., Riot Vanguard) will still detect a virtual TPM.
================================================================================
EOF
