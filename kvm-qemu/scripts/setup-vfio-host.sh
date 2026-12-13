#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# setup-vfio-host.sh
# End-to-end Linux host setup for Tier-1 KVM/QEMU + VFIO-PCI stealth:
#   - GRUB IOMMU (intel_iommu=on / amd_iommu=on), iommu=pt, vfio-pci.ids,
#     CPU isolation (isolcpus / nohz_full / rcu_nocbs), static hugepages,
#     and strict kvm.ignore_msrs=0
#   - /etc/modprobe.d/vfio.conf, gpu driver blacklist, /etc/modprobe.d/kvm-stealth.conf
#   - Initramfs regeneration (mkinitcpio / dracut / update-initramfs)
#   - swtpm / libvirt permissions & /etc/swtpm-localca.options hardening
#
# Includes --profile ph315-52 tailored to the Acer Predator PH315-52
# (Intel Core i7-9750H 6C/12T + NVIDIA RTX 2060 Mobile:
#  10de:1f11, 10de:10f9, 10de:1ada, 10de:1adb).
# ==============================================================================

PROFILE="custom"
CPU_VENDOR="intel"
VFIO_IDS=""
ISOL_CPUS=""
HUGEPAGES_SZ="1G"
HUGEPAGES_CNT="16"
OEM_MFG="ASUSTeK COMPUTER INC."
APPLY=0

usage() {
  cat <<'EOF'
Usage: setup-vfio-host.sh [OPTIONS]

Configures a Linux host for Tier-1 VFIO-PCI GPU passthrough + KVM stealth.
Defaults to safe DRY-RUN preview unless --apply is passed!

Options:
  --profile <name>         Preset profile: 'ph315-52' (Acer Predator PH315-52 i7-9750H +
                           RTX 2060 Mobile) or 'desktop-intel' or 'desktop-amd'
  --cpu-vendor <vendor>    'intel' or 'amd' (default: intel)
  --vfio-ids <list>        Comma-separated PCI vendor:device IDs for vfio-pci
  --isolcpus <list>        CPU list to isolate for VM (e.g. 2-5,8-11)
  --hugepages-size <sz>    Hugepage size: 2M or 1G (default: 1G)
  --hugepages-count <n>    Number of static hugepages (default: 16)
  --apply                  Apply changes to /etc/default/grub, /etc/modprobe.d/,
                           initramfs, and swtpm config (requires root/sudo)
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --cpu-vendor) CPU_VENDOR="$2"; shift 2 ;;
    --vfio-ids) VFIO_IDS="$2"; shift 2 ;;
    --isolcpus) ISOL_CPUS="$2"; shift 2 ;;
    --hugepages-size) HUGEPAGES_SZ="$2"; shift 2 ;;
    --hugepages-count) HUGEPAGES_CNT="$2"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$PROFILE" in
  ph315-52)
    # Tailored to Acer Predator PH315-52 (Helios 300):
    # - CPU: Intel Core i7-9750H (6C/12T); isolate 4C/8T (2-5,8-11) for Windows guest,
    #        leave 2C/4T (0-1,6-7) for lightweight Linux host.
    # - Host GPU: Intel UHD Graphics 630 (8086:3e9b) stays on Linux host.
    # - Guest GPU: NVIDIA GeForce RTX 2060 Mobile + 3 companion functions:
    #     10de:1f11 (RTX 2060 Mobile VGA)
    #     10de:10f9 (NVIDIA HDA Audio)
    #     10de:1ada (NVIDIA USB 3.10 xHCI)
    #     10de:1adb (NVIDIA USB-C Port Policy)
    # - RAM: 16 GB host -> 10 GiB (5120 x 2M) static hugepages for Windows 11 guest.
    CPU_VENDOR="intel"
    VFIO_IDS="${VFIO_IDS:-10de:1f11,10de:10f9,10de:1ada,10de:1adb}"
    ISOL_CPUS="${ISOL_CPUS:-2-5,8-11}"
    HUGEPAGES_SZ="2M"
    HUGEPAGES_CNT="5120"
    OEM_MFG="Acer"
    ;;
  desktop-intel)
    CPU_VENDOR="intel"
    ISOL_CPUS="${ISOL_CPUS:-4-7,12-15}"
    HUGEPAGES_SZ="1G"
    HUGEPAGES_CNT="16"
    OEM_MFG="ASUSTeK COMPUTER INC."
    ;;
  desktop-amd)
    CPU_VENDOR="amd"
    ISOL_CPUS="${ISOL_CPUS:-4-7,12-15}"
    HUGEPAGES_SZ="1G"
    HUGEPAGES_CNT="16"
    OEM_MFG="ASUSTeK COMPUTER INC."
    ;;
  custom)
    ;;
  *)
    echo "[ERROR] Unsupported --profile: ${PROFILE} (expected ph315-52, desktop-intel, desktop-amd, custom)" >&2
    exit 2
    ;;
esac

if [[ "$CPU_VENDOR" == "intel" ]]; then
  IOMMU_FLAG="intel_iommu=on"
elif [[ "$CPU_VENDOR" == "amd" ]]; then
  IOMMU_FLAG="amd_iommu=on"
else
  echo "[ERROR] --cpu-vendor must be 'intel' or 'amd'" >&2
  exit 2
fi

KERNEL_ARGS=("${IOMMU_FLAG}" "iommu=pt" "kvm.ignore_msrs=0")
[[ -n "$VFIO_IDS" ]] && KERNEL_ARGS+=("vfio-pci.ids=${VFIO_IDS}")
if [[ -n "$ISOL_CPUS" ]]; then
  KERNEL_ARGS+=("isolcpus=${ISOL_CPUS}" "nohz_full=${ISOL_CPUS}" "rcu_nocbs=${ISOL_CPUS}")
fi
KERNEL_ARGS+=("default_hugepagesz=${HUGEPAGES_SZ}" "hugepagesz=${HUGEPAGES_SZ}" "hugepages=${HUGEPAGES_CNT}")

GRUB_APPEND="${KERNEL_ARGS[*]}"

echo "=== Tier-1 VFIO Host Setup (profile=${PROFILE}, mode=$([[ $APPLY -eq 1 ]] && echo APPLY || echo DRY-RUN)) ==="
echo "  CPU Vendor:       ${CPU_VENDOR} (${IOMMU_FLAG})"
echo "  VFIO PCI IDs:     ${VFIO_IDS:-<none specified>}"
echo "  Isolated CPUs:    ${ISOL_CPUS:-<none specified>}"
echo "  Hugepages:        ${HUGEPAGES_CNT} x ${HUGEPAGES_SZ}"
echo "  KVM MSR Policy:   kvm.ignore_msrs=0 (ENFORCED for #GP anti-VM stealth)"
echo "  Kernel cmdline:   ${GRUB_APPEND}"

if [[ "$APPLY" -eq 0 ]]; then
  echo ""
  echo "[DRY-RUN] No host files were modified. Review the planned configuration above."
  echo "          Re-run with --apply as root (or sudo) on your Linux host to configure:"
  echo "            1. /etc/default/grub (backed up before edit)"
  echo "            2. /etc/modprobe.d/vfio.conf (softdep + vfio-pci ids + nouveau/nvidia blacklist)"
  echo "            3. /etc/modprobe.d/kvm-stealth.conf (options kvm ignore_msrs=0)"
  echo "            4. Initramfs rebuild (mkinitcpio / dracut / update-initramfs)"
  echo "            5. /etc/swtpm-localca.options (sanitized TPM 2.0 platform strings)"
  exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[ERROR] --apply requires root privileges (run with sudo)." >&2
  exit 1
fi

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"

# 1. Configure /etc/modprobe.d/vfio.conf
echo "[INFO] Writing /etc/modprobe.d/vfio.conf..."
cat >/etc/modprobe.d/vfio.conf <<EOF
# Managed by setup-vfio-host.sh (profile: ${PROFILE})
softdep drm pre: vfio-pci
softdep nouveau pre: vfio-pci
softdep nvidia pre: vfio-pci
softdep snd_hda_intel pre: vfio-pci
blacklist nouveau
${VFIO_IDS:+options vfio-pci ids=${VFIO_IDS} disable_vga=1}
EOF

# 2. Enforce kvm.ignore_msrs=0 (NEVER 1!)
echo "[INFO] Writing /etc/modprobe.d/kvm-stealth.conf..."
cat >/etc/modprobe.d/kvm-stealth.conf <<'EOF'
# Managed by setup-vfio-host.sh
# CRITICAL: ignore_msrs MUST be 0 so guest RDMSR probes on 0x40000000/0x4b564d00 raise #GP(0).
options kvm ignore_msrs=0
options kvm report_ignored_msrs=0
EOF

# 3. Ensure VFIO kernel modules load early in initramfs
mkdir -p /etc/modules-load.d
cat >/etc/modules-load.d/vfio.conf <<'EOF'
vfio
vfio_iommu_type1
vfio_pci
EOF

# 4. Update /etc/default/grub safely (with timestamped backup)
if [[ -f /etc/default/grub ]]; then
  cp /etc/default/grub "/etc/default/grub.bak.${TIMESTAMP}"
  echo "[INFO] Backed up /etc/default/grub -> /etc/default/grub.bak.${TIMESTAMP}"
  python3 - "$GRUB_APPEND" <<'PYEOF'
import re
import sys
from pathlib import Path

append_str = sys.argv[1]
grub_path = Path("/etc/default/grub")
text = grub_path.read_text(encoding="utf-8")

m = re.search(r'(?m)^(GRUB_CMDLINE_LINUX_DEFAULT=")([^"]*)(")', text)
if not m:
    raise SystemExit("[ERROR] Could not find GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub")

existing_tokens = m.group(2).split()
managed_prefixes = (
    "intel_iommu=", "amd_iommu=", "iommu=", "vfio-pci.ids=",
    "isolcpus=", "nohz_full=", "rcu_nocbs=",
    "default_hugepagesz=", "hugepagesz=", "hugepages=", "kvm.ignore_msrs=",
)
filtered = [t for t in existing_tokens if not t.startswith(managed_prefixes)]
new_val = " ".join(filtered + append_str.split())
updated = text[:m.start()] + f'{m.group(1)}{new_val}{m.group(3)}' + text[m.end():]
grub_path.write_text(updated, encoding="utf-8")
print(f"[OK] Updated GRUB_CMDLINE_LINUX_DEFAULT=\"{new_val}\"")
PYEOF

  if command -v update-grub >/dev/null 2>&1; then
    update-grub
  elif command -v grub-mkconfig >/dev/null 2>&1; then
    grub-mkconfig -o /boot/grub/grub.cfg
  elif command -v grub2-mkconfig >/dev/null 2>&1; then
    grub2-mkconfig -o /boot/grub2/grub.cfg
  else
    echo "[WARN] Could not auto-run grub-mkconfig; regenerate your bootloader config manually." >&2
  fi
fi

# 5. Regenerate initramfs
if command -v mkinitcpio >/dev/null 2>&1; then
  echo "[INFO] Regenerating initramfs via mkinitcpio -P..."
  mkinitcpio -P
elif command -v dracut >/dev/null 2>&1; then
  echo "[INFO] Regenerating initramfs via dracut --force..."
  dracut --force
elif command -v update-initramfs >/dev/null 2>&1; then
  echo "[INFO] Regenerating initramfs via update-initramfs -u..."
  update-initramfs -u
else
  echo "[WARN] No initramfs generator found; regenerate initramfs manually." >&2
fi

# 6. Configure swtpm-localca options to remove default virtual TPM strings
if [[ -f /etc/swtpm-localca.options ]]; then
  cp /etc/swtpm-localca.options "/etc/swtpm-localca.options.bak.${TIMESTAMP}"
fi
cat >/etc/swtpm-localca.options <<EOF
--platform-manufacturer ${OEM_MFG}
--platform-version 1.0
--platform-model SLB9670
EOF
echo "[OK] Wrote /etc/swtpm-localca.options"

if systemctl list-unit-files | grep -q '^libvirtd\.service'; then
  systemctl enable --now libvirtd || true
fi

echo ""
echo "[DONE] VFIO host configuration applied for profile '${PROFILE}'."
echo "       Reboot your Linux host and verify with:"
echo "         dmesg | grep -iE 'DMAR|IOMMU|vfio'"
echo "         lspci -nnk -d 10de:1f11  # (for ph315-52: confirm Kernel driver in use: vfio-pci)"
echo "         cat /sys/module/kvm/parameters/ignore_msrs  # MUST output: N"
