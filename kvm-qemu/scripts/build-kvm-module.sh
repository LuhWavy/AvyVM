#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# build-kvm-module.sh
# Patches Linux 6.x KVM sources (Approach A CPUID tsc_offset compensation,
# invalid CPUID leaf alignment, and strict #GP(0) on hidden KVM/HV MSRs),
# builds kvm/kvm-intel/kvm-amd kernel modules against the running or specified
# kernel source tree, and enforces kvm.ignore_msrs=0 in /etc/modprobe.d/.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCHER="${SCRIPT_DIR}/patch-kvm-kernel.py"

KERNEL_DIR=""
SYNTHETIC_CYCLES=120
VMEXIT_OVERHEAD=450
MAX_COMP=4000
JOBS="$(nproc 2>/dev/null || echo 4)"
DRY_RUN=0
DO_INSTALL=0

usage() {
  cat <<'EOF'
Usage: build-kvm-module.sh --kernel-dir <path> [OPTIONS]

Patches and compiles Linux 6.x arch/x86/kvm modules (kvm, kvm-intel, kvm-amd)
and enforces kvm.ignore_msrs=0.

Options:
  --kernel-dir <dir>        Path to matching Linux 6.x kernel source tree (required)
  --synthetic-cycles <n>    Bare-metal target CPUID cycles (default: 120)
  --vmexit-overhead <n>     Calibrated VM-exit/entry overhead cycles (default: 450)
  --max-comp <n>            Max per-exit tsc_offset subtraction clamp (default: 4000)
  --jobs <n>                Parallel make jobs (default: nproc)
  --dry-run                 Run patcher in --dry-run mode and skip build/install
  --install                 Install built modules + /etc/modprobe.d/kvm-stealth.conf (sudo)
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kernel-dir) KERNEL_DIR="$2"; shift 2 ;;
    --synthetic-cycles) SYNTHETIC_CYCLES="$2"; shift 2 ;;
    --vmexit-overhead) VMEXIT_OVERHEAD="$2"; shift 2 ;;
    --max-comp) MAX_COMP="$2"; shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --install) DO_INSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$KERNEL_DIR" ]]; then
  echo "[ERROR] --kernel-dir is required (must match your running Linux 6.x kernel version)." >&2
  usage >&2
  exit 2
fi

if [[ ! -d "$KERNEL_DIR" ]]; then
  echo "[ERROR] Kernel source directory not found: ${KERNEL_DIR}" >&2
  exit 1
fi

PATCH_ARGS=(
  --kernel-dir "$KERNEL_DIR"
  --synthetic-cpuid-cycles "$SYNTHETIC_CYCLES"
  --vmexit-overhead-cycles "$VMEXIT_OVERHEAD"
  --max-compensation-cycles "$MAX_COMP"
  --strict-all-files
)

if [[ "$DRY_RUN" -eq 1 ]]; then
  python3 "$PATCHER" "${PATCH_ARGS[@]}" --dry-run
  echo "[DRY-RUN] Skipping module compilation and modprobe installation."
  exit 0
fi

echo "[INFO] Applying Linux 6.x KVM stealth patches..."
python3 "$PATCHER" "${PATCH_ARGS[@]}"
python3 "$PATCHER" "${PATCH_ARGS[@]}" --verify

KVER="$(uname -r)"
KBUILD_DIR="/lib/modules/${KVER}/build"

pushd "$KERNEL_DIR" >/dev/null

if [[ ! -f .config ]]; then
  if [[ -f "/boot/config-${KVER}" ]]; then
    echo "[INFO] Copying /boot/config-${KVER} -> .config"
    cp "/boot/config-${KVER}" .config
    make olddefconfig
  elif [[ -f /proc/config.gz ]]; then
    echo "[INFO] Extracting /proc/config.gz -> .config"
    zcat /proc/config.gz > .config
    make olddefconfig
  else
    echo "[ERROR] No .config found in ${KERNEL_DIR} and no /boot/config-${KVER} available." >&2
    exit 1
  fi
fi

if [[ -f "${KBUILD_DIR}/Module.symvers" && ! -f Module.symvers ]]; then
  cp "${KBUILD_DIR}/Module.symvers" Module.symvers
fi

echo "[INFO] Preparing kernel module build tree and compiling arch/x86/kvm..."
make -j "$JOBS" modules_prepare
make -j "$JOBS" M=arch/x86/kvm modules

echo "[OK] Built modules:"
ls -la arch/x86/kvm/kvm*.ko

if [[ "$DO_INSTALL" -eq 1 ]]; then
  echo "[INFO] Installing patched KVM modules to /lib/modules/${KVER}/updates/kvm/..."
  sudo make M=arch/x86/kvm INSTALL_MOD_DIR=updates/kvm modules_install
  sudo depmod -a "$KVER"

  # CRITICAL: Explicitly enforce ignore_msrs=0!
  # Why: Setting ignore_msrs=1 causes RDMSR on hypervisor MSRs (0x40000000 / 0x4b564d00)
  # to silently return 0 instead of raising #GP(0), which immediately exposes KVM to
  # anti-VM #GP probes (VMAware, Al-Khaser, Pafish).
  echo "[INFO] Writing /etc/modprobe.d/kvm-stealth.conf (enforcing kvm.ignore_msrs=0)..."
  sudo tee /etc/modprobe.d/kvm-stealth.conf >/dev/null <<'EOF'
# Tier-1 KVM Stealth Module Policy
# CRITICAL: ignore_msrs MUST be 0 (never 1).
# Setting ignore_msrs=1 suppresses #GP(0) faults on RDMSR(0x40000000/0x4b564d00),
# which is a high-confidence hypervisor detection vector on bare metal.
options kvm ignore_msrs=0
options kvm report_ignored_msrs=0
EOF

  echo "[OK] Installed patched KVM modules. Reboot (or reload kvm_intel/kvm_amd & kvm) to activate."
else
  echo "[INFO] Build finished. Re-run with --install to install modules and /etc/modprobe.d/kvm-stealth.conf."
fi

popd >/dev/null
