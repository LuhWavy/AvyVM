#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# extract-host-hardware.sh
# Extracts bare-metal Linux host SMBIOS, ACPI headers (6B OEM ID, 8B OEM Table
# ID, 4B Creator ID), physical NIC OUIs, PCI GPU/NVMe/USB IDs & IOMMU groups,
# and CPU topology into a ready-to-use JSON profile + shell constants file.
# ==============================================================================

OUTPUT_JSON="./host-hardware-profile.json"
OUTPUT_ENV="./host-hardware.env"
ANONYMIZE_SERIALS=1

usage() {
  cat <<'EOF'
Usage: extract-host-hardware.sh [OPTIONS]

Extracts bare-metal Linux host hardware telemetry for Tier-1 KVM/QEMU/OVMF
stealth configuration.

Options:
  -o, --output <path>       Output JSON profile path (default: ./host-hardware-profile.json)
  -e, --env-output <path>   Output shell env constants path (default: ./host-hardware.env)
      --keep-serials        Keep real host serial numbers & UUID instead of deterministic anonymization
      --anonymize-serials   Deterministically anonymize serials & UUID (default)
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)
      OUTPUT_JSON="$2"
      shift 2
      ;;
    -e|--env-output)
      OUTPUT_ENV="$2"
      shift 2
      ;;
    --keep-serials)
      ANONYMIZE_SERIALS=0
      shift
      ;;
    --anonymize-serials)
      ANONYMIZE_SERIALS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required to parse binary ACPI/SMBIOS tables and emit JSON." >&2
  exit 1
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "[WARN] This script targets a bare-metal Linux host (detected: $(uname -s))." >&2
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[WARN] Running without root privileges; /sys/firmware/acpi/tables and dmidecode may be restricted." >&2
fi

mkdir -p "$(dirname "$OUTPUT_JSON")" "$(dirname "$OUTPUT_ENV")"

python3 - "$OUTPUT_JSON" "$OUTPUT_ENV" "$ANONYMIZE_SERIALS" <<'PYEOF'
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import uuid
from pathlib import Path

output_json = Path(sys.argv[1])
output_env = Path(sys.argv[2])
anonymize = sys.argv[3] == "1"

BANNED_VM_TOKENS = (
    "qemu", "bochs", "bxpc", "kvm", "vmware", "vbox", "virtualbox",
    "innotek", "red hat", "ovmf", "edk ii", "edk2", "tianocore",
    "seabios", "parallels", "xen", "bhyve", "virtual machine",
)

PLACEHOLDER_STRINGS = (
    "default string", "to be filled by o.e.m.", "to be filled by oem",
    "not specified", "system product name", "system manufacturer",
    "system serial number", "base board serial number", "chassis serial number",
    "none", "n/a", "",
)

BANNED_MAC_OUIS = {
    "52:54:00",  # QEMU/KVM
    "00:05:69", "00:0c:29", "00:1c:14", "00:50:56",  # VMware
    "08:00:27", "0a:00:27",  # VirtualBox
    "00:15:5d",  # Hyper-V
    "00:1c:42",  # Parallels
    "00:16:3e",  # Xen
}


def run_cmd(cmd):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode == 0:
            return res.stdout
    except OSError:
        pass
    return ""


def read_sysfs(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


def is_clean_string(val):
    low = (val or "").strip().lower()
    if low in PLACEHOLDER_STRINGS:
        return False
    for tok in BANNED_VM_TOKENS:
        if tok in low:
            return False
    return True


def sanitize_string(val, fallback):
    s = (val or "").strip()
    if not is_clean_string(s):
        return fallback
    return s


def anonymize_serial(val, salt, fallback):
    s = sanitize_string(val, fallback)
    if not anonymize:
        return s
    digest = hashlib.sha256(f"{salt}:{s}".encode("utf-8")).hexdigest().upper()
    # Preserve approximate length & alphanumeric format
    target_len = max(10, min(len(s), 20))
    return digest[:target_len]


def pad_ascii_exact(raw_bytes, length, fallback):
    try:
        text = raw_bytes.decode("ascii", errors="ignore")
    except Exception:
        text = ""
    text = "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in text)
    if not text.strip() or any(tok in text.lower() for tok in BANNED_VM_TOKENS):
        text = fallback
    text = text[:length].ljust(length, " ")
    assert len(text.encode("ascii")) == length
    return text


def ascii_to_le_hex(text):
    raw = text.encode("ascii")
    if len(raw) == 4:
        val = struct.unpack("<I", raw)[0]
        return f"0x{val:08X}"
    if len(raw) == 8:
        val = struct.unpack("<Q", raw)[0]
        return f"0x{val:016X}"
    raise ValueError(f"Unsupported LE conversion length: {len(raw)}")


def parse_acpi_table_header(table_name):
    table_path = Path("/sys/firmware/acpi/tables") / table_name
    if not table_path.is_file():
        return None
    try:
        data = table_path.read_bytes()
    except OSError:
        return None
    if len(data) < 36:
        return None
    sig = data[0:4].decode("ascii", errors="replace")
    length, revision, checksum = struct.unpack("<IBB", data[4:10])
    oem_id_raw = data[10:16]
    oem_table_id_raw = data[16:24]
    oem_rev = struct.unpack("<I", data[24:28])[0]
    creator_id_raw = data[28:32]
    creator_rev = struct.unpack("<I", data[32:36])[0]
    return {
        "signature": sig,
        "length": length,
        "revision": revision,
        "checksum_valid": (sum(data) % 256) == 0,
        "oem_id_raw": oem_id_raw.decode("ascii", errors="replace"),
        "oem_id": pad_ascii_exact(oem_id_raw, 6, "ALASKA"),
        "oem_table_id_raw": oem_table_id_raw.decode("ascii", errors="replace"),
        "oem_table_id": pad_ascii_exact(oem_table_id_raw, 8, "A M I   "),
        "oem_revision": f"0x{oem_rev:08X}",
        "creator_id_raw": creator_id_raw.decode("ascii", errors="replace"),
        "creator_id": pad_ascii_exact(creator_id_raw, 4, "AMI "),
        "creator_revision": f"0x{creator_rev:08X}",
    }


def parse_dmidecode_type(dmi_type):
    out = run_cmd(["dmidecode", "-t", str(dmi_type)])
    records = []
    current = {}
    for line in out.splitlines():
        if line.startswith("Handle "):
            if current:
                records.append(current)
                current = {}
        elif ":" in line and line.startswith("\t") and not line.startswith("\t\t"):
            k, v = line.strip().split(":", 1)
            current[k.strip()] = v.strip()
    if current:
        records.append(current)
    return records


def parse_chassis_type_hex():
    raw = read_sysfs("/sys/class/dmi/id/chassis_type")
    try:
        val = int(raw)
        if 2 <= val <= 0x24:
            return f"0x{val:02X}"
    except ValueError:
        pass
    return "0x03"


def extract_smbios():
    t0 = (parse_dmidecode_type(0) or [{}])[0]
    t1 = (parse_dmidecode_type(1) or [{}])[0]
    t2 = (parse_dmidecode_type(2) or [{}])[0]
    t3 = (parse_dmidecode_type(3) or [{}])[0]
    t4 = (parse_dmidecode_type(4) or [{}])[0]
    t17_list = parse_dmidecode_type(17)

    bios_vendor = sanitize_string(
        t0.get("Vendor") or read_sysfs("/sys/class/dmi/id/bios_vendor"),
        "American Megatrends Inc.",
    )
    bios_version = sanitize_string(
        t0.get("Version") or read_sysfs("/sys/class/dmi/id/bios_version"),
        "2401",
    )
    bios_date = sanitize_string(
        t0.get("Release Date") or read_sysfs("/sys/class/dmi/id/bios_date"),
        "08/14/2024",
    )
    bios_release = sanitize_string(
        t0.get("BIOS Revision") or read_sysfs("/sys/class/dmi/id/bios_release"),
        "5.27",
    )

    sys_mfg = sanitize_string(
        t1.get("Manufacturer") or read_sysfs("/sys/class/dmi/id/sys_vendor"),
        "ASUSTeK COMPUTER INC.",
    )
    sys_prod = sanitize_string(
        t1.get("Product Name") or read_sysfs("/sys/class/dmi/id/product_name"),
        "ROG STRIX Z790-E GAMING WIFI",
    )
    sys_ver = sanitize_string(
        t1.get("Version") or read_sysfs("/sys/class/dmi/id/product_version"),
        "Rev 1.02",
    )
    sys_serial = anonymize_serial(
        t1.get("Serial Number") or read_sysfs("/sys/class/dmi/id/product_serial"),
        "sys",
        "R8M0KC142897B4A",
    )
    raw_uuid = t1.get("UUID") or read_sysfs("/sys/class/dmi/id/product_uuid")
    if anonymize or not is_clean_string(raw_uuid):
        sys_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{sys_mfg}:{sys_prod}:{sys_serial}"))
    else:
        sys_uuid = raw_uuid.lower()

    sys_sku = sanitize_string(
        t1.get("SKU Number") or read_sysfs("/sys/class/dmi/id/product_sku"),
        "90MB1CL0-M0EAY0",
    )
    sys_family = sanitize_string(
        t1.get("Family") or read_sysfs("/sys/class/dmi/id/product_family"),
        "Desktop",
    )

    board_mfg = sanitize_string(
        t2.get("Manufacturer") or read_sysfs("/sys/class/dmi/id/board_vendor"),
        sys_mfg,
    )
    board_prod = sanitize_string(
        t2.get("Product Name") or read_sysfs("/sys/class/dmi/id/board_name"),
        sys_prod,
    )
    board_ver = sanitize_string(
        t2.get("Version") or read_sysfs("/sys/class/dmi/id/board_version"),
        sys_ver,
    )
    board_serial = anonymize_serial(
        t2.get("Serial Number") or read_sysfs("/sys/class/dmi/id/board_serial"),
        "board",
        "230912345601234",
    )
    board_asset = sanitize_string(
        t2.get("Asset Tag") or read_sysfs("/sys/class/dmi/id/board_asset_tag"),
        "MB-ASSET-004819",
    )

    chassis_mfg = sanitize_string(
        t3.get("Manufacturer") or read_sysfs("/sys/class/dmi/id/chassis_vendor"),
        sys_mfg,
    )
    chassis_type = parse_chassis_type_hex()
    chassis_ver = sanitize_string(
        t3.get("Version") or read_sysfs("/sys/class/dmi/id/chassis_version"),
        "Rev 1.0",
    )
    chassis_serial = anonymize_serial(
        t3.get("Serial Number") or read_sysfs("/sys/class/dmi/id/chassis_serial"),
        "chassis",
        "CS-230912345601",
    )
    chassis_asset = sanitize_string(
        t3.get("Asset Tag") or read_sysfs("/sys/class/dmi/id/chassis_asset_tag"),
        "AT-230912345601",
    )

    mem_devices = []
    for idx, rec in enumerate(t17_list):
        size_str = rec.get("Size", "")
        if not size_str or "No Module Installed" in size_str:
            continue
        speed_m = re.search(r"(\d+)", rec.get("Configured Memory Speed") or rec.get("Speed") or "")
        mem_devices.append({
            "locator": sanitize_string(rec.get("Locator"), f"DIMM_{idx}"),
            "bank_locator": sanitize_string(rec.get("Bank Locator"), f"BANK {idx}"),
            "size": size_str,
            "manufacturer": sanitize_string(rec.get("Manufacturer"), "SK Hynix"),
            "part_number": sanitize_string(rec.get("Part Number"), "HMA81GS6JJR8N-VK"),
            "serial": anonymize_serial(rec.get("Serial Number"), f"mem{idx}", f"1A4F89C{idx}"),
            "speed_mhz": int(speed_m.group(1)) if speed_m else 2667,
        })

    cpu_max = re.search(r"(\d+)", t4.get("Max Speed", ""))
    cpu_cur = re.search(r"(\d+)", t4.get("Current Speed", ""))
    return {
        "type0_bios": {
            "vendor": bios_vendor,
            "version": bios_version,
            "date": bios_date,
            "release": bios_release,
        },
        "type1_system": {
            "manufacturer": sys_mfg,
            "product": sys_prod,
            "version": sys_ver,
            "serial": sys_serial,
            "uuid": sys_uuid,
            "sku": sys_sku,
            "family": sys_family,
        },
        "type2_baseboard": {
            "manufacturer": board_mfg,
            "product": board_prod,
            "version": board_ver,
            "serial": board_serial,
            "asset": board_asset,
        },
        "type3_chassis": {
            "manufacturer": chassis_mfg,
            "type_hex": chassis_type,
            "version": chassis_ver,
            "serial": chassis_serial,
            "asset": chassis_asset,
        },
        "type4_processor": {
            "socket": sanitize_string(t4.get("Socket Designation"), "LGA1700"),
            "manufacturer": sanitize_string(t4.get("Manufacturer"), "Intel(R) Corporation"),
            "version": sanitize_string(t4.get("Version"), "Intel(R) Core(TM) Processor"),
            "max_speed_mhz": int(cpu_max.group(1)) if cpu_max else 4500,
            "current_speed_mhz": int(cpu_cur.group(1)) if cpu_cur else 2600,
        },
        "type17_memory": mem_devices,
    }


def extract_nics():
    nics = []
    net_dir = Path("/sys/class/net")
    if net_dir.is_dir():
        for iface in sorted(net_dir.iterdir()):
            if iface.name == "lo":
                continue
            if not (iface / "device").exists():
                continue  # skip virtual/bridge/veth interfaces
            mac = read_sysfs(iface / "address").lower()
            if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                continue
            oui = mac[:8]
            if oui in BANNED_MAC_OUIS:
                continue
            digest = hashlib.sha256(f"vm-mac:{mac}".encode("utf-8")).digest()
            spoofed_mac = f"{oui}:{digest[0]:02x}:{digest[1]:02x}:{digest[2]:02x}"
            nics.append({
                "interface": iface.name,
                "host_mac": mac if not anonymize else f"{oui}:xx:xx:xx",
                "oui": oui.upper(),
                "recommended_guest_mac": spoofed_mac,
            })
    if not nics:
        nics.append({
            "interface": "fallback",
            "host_mac": "unknown",
            "oui": "3C:FD:FE",
            "recommended_guest_mac": "3c:fd:fe:a4:7b:19",
        })
    return nics


def extract_pci_devices():
    result = {"gpus": [], "nvme": [], "usb_xhci": [], "nics": []}
    out = run_cmd(["lspci", "-Dnn"])
    for line in out.splitlines():
        m = re.match(
            r"^([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])\s+([^\[]+)\[([0-9a-fA-F]{4})\]:\s+(.+)\s+\[([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\](.*)$",
            line.strip(),
        )
        if not m:
            continue
        bdf, cls_name, cls_code, desc, vid, did, _rest = m.groups()
        iommu_link = Path(f"/sys/bus/pci/devices/{bdf}/iommu_group")
        iommu_group = os.path.basename(os.readlink(iommu_link)) if iommu_link.is_symlink() else None
        entry = {
            "bdf": bdf,
            "class_code": cls_code.lower(),
            "class_name": cls_name.strip(),
            "vendor_id": vid.lower(),
            "device_id": did.lower(),
            "pci_id": f"{vid.lower()}:{did.lower()}",
            "description": desc.strip(),
            "iommu_group": int(iommu_group) if iommu_group and iommu_group.isdigit() else None,
        }
        if cls_code.lower() in ("0300", "0302"):
            result["gpus"].append(entry)
        elif cls_code.lower() == "0108":
            result["nvme"].append(entry)
        elif cls_code.lower() == "0c03":
            result["usb_xhci"].append(entry)
        elif cls_code.lower() in ("0200", "0280"):
            result["nics"].append(entry)
    return result


def extract_cpu_topology():
    cpuinfo = read_sysfs("/proc/cpuinfo")
    vendor = "GenuineIntel"
    brand = "Unknown CPU"
    for line in cpuinfo.splitlines():
        if line.startswith("vendor_id"):
            vendor = line.split(":", 1)[1].strip()
        elif line.startswith("model name"):
            brand = line.split(":", 1)[1].strip()
            break

    sibling_groups = []
    seen = set()
    cpu_root = Path("/sys/devices/system/cpu")
    if cpu_root.is_dir():
        for entry in sorted(cpu_root.glob("cpu[0-9]*"), key=lambda p: int(p.name[3:])):
            sib = read_sysfs(entry / "topology/thread_siblings_list")
            if sib and sib not in seen:
                seen.add(sib)
                sibling_groups.append(sib)

    logical_cpus = os.cpu_count() or 1
    physical_cores = len(sibling_groups) if sibling_groups else max(1, logical_cpus // 2)
    threads_per_core = max(1, logical_cpus // max(1, physical_cores))
    return {
        "vendor_id": vendor,
        "brand_string": brand,
        "logical_cpus": logical_cpus,
        "physical_cores": physical_cores,
        "threads_per_core": threads_per_core,
        "is_intel": vendor == "GenuineIntel",
        "is_amd": vendor == "AuthenticAMD",
        "thread_sibling_groups": sibling_groups,
    }


facp = parse_acpi_table_header("FACP")
dsdt = parse_acpi_table_header("DSDT")
acpi_primary = facp or dsdt or {
    "oem_id": "ALASKA",
    "oem_table_id": "A M I   ",
    "creator_id": "AMI ",
}

oem_id = acpi_primary["oem_id"]
oem_table_id = acpi_primary["oem_table_id"]
creator_id = acpi_primary["creator_id"]

smbios = extract_smbios()
nics = extract_nics()
pci = extract_pci_devices()
cpu = extract_cpu_topology()

profile = {
    "schema_version": "1.0",
    "anonymized": anonymize,
    "acpi": {
        "oem_id_6b": oem_id,
        "oem_table_id_8b": oem_table_id,
        "creator_id_4b": creator_id,
        "edk2_oem_table_id_le_u64": ascii_to_le_hex(oem_table_id),
        "edk2_creator_id_le_u32": ascii_to_le_hex(creator_id),
        "facp": facp,
        "dsdt": dsdt,
    },
    "smbios": smbios,
    "cpu": cpu,
    "nics": nics,
    "pci": pci,
}

output_json.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")

env_lines = [
    "# Auto-generated sanitized host hardware constants for QEMU/OVMF stealth builds",
    f'STEALTH_ACPI_OEM_ID="{oem_id}"',
    f'STEALTH_ACPI_OEM_TABLE_ID="{oem_table_id}"',
    f'STEALTH_ACPI_CREATOR_ID="{creator_id}"',
    f'STEALTH_EDK2_OEM_TABLE_ID_HEX="{ascii_to_le_hex(oem_table_id)}"',
    f'STEALTH_EDK2_CREATOR_ID_HEX="{ascii_to_le_hex(creator_id)}"',
    f'STEALTH_SMBIOS_BIOS_VENDOR="{smbios["type0_bios"]["vendor"]}"',
    f'STEALTH_SMBIOS_BIOS_VERSION="{smbios["type0_bios"]["version"]}"',
    f'STEALTH_SMBIOS_BIOS_DATE="{smbios["type0_bios"]["date"]}"',
    f'STEALTH_SMBIOS_SYS_MANUFACTURER="{smbios["type1_system"]["manufacturer"]}"',
    f'STEALTH_SMBIOS_SYS_PRODUCT="{smbios["type1_system"]["product"]}"',
    f'STEALTH_SMBIOS_CHASSIS_TYPE="{smbios["type3_chassis"]["type_hex"]}"',
    f'STEALTH_GUEST_MAC="{nics[0]["recommended_guest_mac"]}"',
    f'STEALTH_CPU_VENDOR="{cpu["vendor_id"]}"',
]
output_env.write_text("\n".join(env_lines) + "\n", encoding="utf-8")

print(f"[OK] Wrote JSON hardware profile to: {output_json}")
print(f"[OK] Wrote shell constants to:       {output_env}")
print(f"     ACPI OEM ID (6B):       '{oem_id}'")
print(f"     ACPI OEM Table ID (8B): '{oem_table_id}' (LE: {ascii_to_le_hex(oem_table_id)})")
print(f"     ACPI Creator ID (4B):   '{creator_id}' (LE: {ascii_to_le_hex(creator_id)})")
print(f"     SMBIOS Chassis Type:    {smbios['type3_chassis']['type_hex']}")
print(f"     Recommended Guest MAC:  {nics[0]['recommended_guest_mac']} (OUI {nics[0]['oui']})")
PYEOF
