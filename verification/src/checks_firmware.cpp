#include "checks.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace vmaudit {
namespace {

constexpr DWORD kSigRSMB = 0x52534D42u; // 'RSMB'
constexpr DWORD kSigACPI = 0x41435049u; // 'ACPI'
constexpr DWORD kSigFIRM = 0x4649524Du; // 'FIRM'

constexpr ULONG kSystemFirmwareTableInformation = 0x4Cu;
constexpr LONG kStatusSuccess = 0x00000000L;
constexpr LONG kStatusBufferTooSmall = static_cast<LONG>(0xC0000023L);

enum SYSTEM_FIRMWARE_TABLE_ACTION : ULONG {
    SystemFirmwareTable_Enumerate = 0,
    SystemFirmwareTable_Get = 1
};

struct SYSTEM_FIRMWARE_TABLE_INFORMATION_LOCAL {
    ULONG ProviderSignature;
    SYSTEM_FIRMWARE_TABLE_ACTION Action;
    ULONG TableID;
    ULONG TableBufferLength;
    UCHAR TableBuffer[1];
};

using FnNtQuerySystemInformation = LONG (NTAPI*)(ULONG, PVOID, ULONG, PULONG);

FnNtQuerySystemInformation resolve_nt_qsi() {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) {
        return nullptr;
    }
    return reinterpret_cast<FnNtQuerySystemInformation>(
        reinterpret_cast<void*>(GetProcAddress(hNt, "NtQuerySystemInformation")));
}

bool nt_query_firmware_table(
    DWORD provider_sig,
    SYSTEM_FIRMWARE_TABLE_ACTION action,
    DWORD table_id,
    std::vector<uint8_t>& out_buf,
    LONG& out_status) {
    out_buf.clear();
    out_status = -1;
    auto fn = resolve_nt_qsi();
    if (!fn) {
        return false;
    }

    SYSTEM_FIRMWARE_TABLE_INFORMATION_LOCAL probe{};
    probe.ProviderSignature = provider_sig;
    probe.Action = action;
    probe.TableID = table_id;
    probe.TableBufferLength = 0;

    ULONG ret_len = 0;
    LONG st = fn(kSystemFirmwareTableInformation, &probe, sizeof(probe), &ret_len);
    out_status = st;

    const size_t header_sz = offsetof(SYSTEM_FIRMWARE_TABLE_INFORMATION_LOCAL, TableBuffer);
    if (st != kStatusBufferTooSmall && st != kStatusSuccess) {
        return false;
    }

    const size_t needed_payload = probe.TableBufferLength;
    if (needed_payload == 0 && ret_len <= header_sz) {
        return (st == kStatusSuccess);
    }

    const size_t total_sz = std::max<size_t>(
        static_cast<size_t>(ret_len),
        header_sz + needed_payload);
    std::vector<uint8_t> raw(total_sz, 0);
    auto* hdr = reinterpret_cast<SYSTEM_FIRMWARE_TABLE_INFORMATION_LOCAL*>(raw.data());
    hdr->ProviderSignature = provider_sig;
    hdr->Action = action;
    hdr->TableID = table_id;
    hdr->TableBufferLength = static_cast<ULONG>(total_sz - header_sz);

    ret_len = 0;
    st = fn(kSystemFirmwareTableInformation, raw.data(), static_cast<ULONG>(raw.size()), &ret_len);
    out_status = st;
    if (st != kStatusSuccess) {
        return false;
    }

    const size_t actual_len = std::min<size_t>(hdr->TableBufferLength, total_sz - header_sz);
    out_buf.assign(hdr->TableBuffer, hdr->TableBuffer + actual_len);
    return true;
}

bool win32_get_firmware_table(DWORD provider_sig, DWORD table_id, std::vector<uint8_t>& out_buf) {
    out_buf.clear();
    UINT sz = GetSystemFirmwareTable(provider_sig, table_id, nullptr, 0);
    if (sz == 0) {
        return false;
    }
    out_buf.resize(sz);
    UINT got = GetSystemFirmwareTable(provider_sig, table_id, out_buf.data(), sz);
    if (got == 0 || got > sz) {
        out_buf.clear();
        return false;
    }
    out_buf.resize(got);
    return true;
}

#pragma pack(push, 1)
struct RawSMBIOSDataHeader {
    BYTE  Used20CallingMethod;
    BYTE  SMBIOSMajorVersion;
    BYTE  SMBIOSMinorVersion;
    BYTE  DmiRevision;
    DWORD Length;
};

struct AcpiDescriptionHeader {
    char     Signature[4];
    uint32_t Length;
    uint8_t  Revision;
    uint8_t  Checksum;
    char     OemId[6];
    char     OemTableId[8];
    uint32_t OemRevision;
    char     CreatorId[4];
    uint32_t CreatorRevision;
};
#pragma pack(pop)

const char* chassis_type_name(uint8_t t) {
    switch (t) {
        case 0x01: return "Other";
        case 0x02: return "Unknown";
        case 0x03: return "Desktop";
        case 0x04: return "Low Profile Desktop";
        case 0x06: return "Mini Tower";
        case 0x07: return "Tower";
        case 0x08: return "Portable";
        case 0x09: return "Laptop";
        case 0x0A: return "Notebook";
        case 0x0B: return "Hand Held";
        case 0x0D: return "All in One";
        case 0x0E: return "Sub Notebook";
        case 0x17: return "Rack Mount Chassis";
        case 0x1E: return "Tablet";
        case 0x1F: return "Convertible";
        case 0x20: return "Detachable";
        default:   return "OEM/Standard";
    }
}

std::string fourcc_to_string(DWORD id) {
    char s[5] = {};
    std::memcpy(s, &id, 4);
    s[4] = '\0';
    return sanitize_printable(std::string_view(s, 4));
}

// Scan printable ASCII runs of length >= 4 inside binary blobs (like DSDT AML or FIRM ROM)
std::vector<std::string> scan_binary_ascii_tokens(
    const std::vector<uint8_t>& blob,
    const std::vector<const char*>& tokens) {
    std::vector<std::string> hits;
    std::set<std::string> seen;

    std::string run;
    run.reserve(64);
    auto flush_run = [&]() {
        if (run.size() >= 4) {
            for (const char* tok : tokens) {
                if (contains_ci(run, tok)) {
                    std::string key = std::string(tok);
                    if (seen.insert(key).second) {
                        std::string snippet = run.size() > 48 ? run.substr(0, 48) : run;
                        hits.push_back(std::string(tok) + " (\"" + snippet + "\")");
                    }
                }
            }
        }
        run.clear();
    };

    for (uint8_t b : blob) {
        if (b >= 0x20 && b <= 0x7E) {
            run.push_back(static_cast<char>(b));
        } else {
            flush_run();
        }
    }
    flush_run();
    return hits;
}

} // namespace

void run_firmware_checks(AuditContext& ctx, std::vector<CheckResult>& out) {
    // --- Query 'RSMB' via BOTH NtQuerySystemInformation(0x4C) and GetSystemFirmwareTable ---
    std::vector<uint8_t> rsmb_nt;
    std::vector<uint8_t> rsmb_win32;
    LONG nt_rsmb_status = 0;
    bool nt_rsmb_ok = nt_query_firmware_table(kSigRSMB, SystemFirmwareTable_Get, 0, rsmb_nt, nt_rsmb_status);
    bool w32_rsmb_ok = win32_get_firmware_table(kSigRSMB, 0, rsmb_win32);

    const std::vector<uint8_t>& rsmb = nt_rsmb_ok ? rsmb_nt : rsmb_win32;

    bool found_type0 = false;
    uint8_t type0_ext2 = 0;
    bool type0_vm_bit = false;

    bool found_type2 = false;
    bool found_type3 = false;
    uint8_t type3_chassis = 0;
    bool found_type17 = false;

    std::vector<std::string> hard_smbios_hits;
    std::vector<std::string> soft_smbios_placeholders;
    std::vector<std::string> sample_identities;

    static const char* kHardVmTokens[] = {
        "QEMU", "BOCHS", "BXPC", "VMware", "VirtualBox", "VBOX", "innotek",
        "Red Hat", "KVM", "EDK II", "EDK2", "OVMF", "TianoCore", "SeaBIOS",
        "Parallels", "Xen", "Virtual Machine", "VRTUAL", "BHYVE", "Plex86",
        "vboxVer_", "vboxRev_", "Welcome to the Virtual Machine",
        "Standard PC (Q35", "Standard PC (i440FX"
    };

    static const char* kSoftPlaceholderTokens[] = {
        "Default string", "To be filled by O.E.M.", "To be filled by OEM",
        "System Product Name", "System Manufacturer", "0000000000000000"
    };

    if (rsmb.size() >= sizeof(RawSMBIOSDataHeader)) {
        const auto* hdr = reinterpret_cast<const RawSMBIOSDataHeader*>(rsmb.data());
        const size_t data_start = sizeof(RawSMBIOSDataHeader);
        const size_t data_end = std::min<size_t>(rsmb.size(), data_start + hdr->Length);

        size_t pos = data_start;
        while (pos + 4 <= data_end) {
            const uint8_t stype = rsmb[pos];
            const uint8_t slen  = rsmb[pos + 1];
            if (slen < 4 || pos + slen > data_end) {
                break;
            }

            const uint8_t* formatted = rsmb.data() + pos;
            if (stype == 0 && !found_type0) {
                found_type0 = true;
                if (slen >= 0x14) {
                    type0_ext2 = formatted[0x13];
                    type0_vm_bit = ((type0_ext2 & 0x10u) != 0);
                }
            } else if (stype == 2) {
                found_type2 = true;
            } else if (stype == 3 && !found_type3) {
                found_type3 = true;
                if (slen > 0x05) {
                    type3_chassis = formatted[0x05] & 0x7Fu;
                }
            } else if (stype == 4 && slen >= 0x24) {
                uint8_t core_count = formatted[0x23];
                if (core_count > 0 && core_count < 0xFF) {
                    ctx.smbios_core_count = core_count;
                }
            } else if (stype == 17) {
                found_type17 = true;
            }

            // Parse null-terminated string section following formatted area
            size_t str_pos = pos + slen;
            std::vector<std::string> strings;
            if (str_pos + 1 < data_end && rsmb[str_pos] == 0 && rsmb[str_pos + 1] == 0) {
                str_pos += 2;
            } else {
                while (str_pos < data_end) {
                    if (rsmb[str_pos] == 0) {
                        ++str_pos;
                        break;
                    }
                    size_t s_start = str_pos;
                    while (str_pos < data_end && rsmb[str_pos] != 0) {
                        ++str_pos;
                    }
                    std::string s = trim_ascii(sanitize_printable(
                        std::string_view(reinterpret_cast<const char*>(rsmb.data() + s_start), str_pos - s_start)));
                    if (!s.empty()) {
                        strings.push_back(s);
                    }
                    if (str_pos < data_end) {
                        ++str_pos; // consume string NUL
                    }
                }
            }

            // Inspect strings for Types 0, 1, 2, 3, 4, 11, 17 (and any other structure)
            const bool key_type = (stype == 0 || stype == 1 || stype == 2 || stype == 3 ||
                                   stype == 4 || stype == 11 || stype == 17);
            for (const auto& s : strings) {
                if ((stype == 0 || stype == 1 || stype == 2) && sample_identities.size() < 6) {
                    sample_identities.push_back("T" + std::to_string(stype) + ":\"" + s + "\"");
                }
                for (const char* tok : kHardVmTokens) {
                    if (contains_ci(s, tok)) {
                        hard_smbios_hits.push_back("Type" + std::to_string(stype) + " \"" + s + "\" [" + tok + "]");
                        break;
                    }
                }
                if (key_type) {
                    for (const char* ph : kSoftPlaceholderTokens) {
                        if (contains_ci(s, ph)) {
                            soft_smbios_placeholders.push_back("Type" + std::to_string(stype) + " \"" + s + "\"");
                            break;
                        }
                    }
                }
            }

            pos = str_pos;
            if (stype == 127) {
                break; // End-of-table
            }
        }
    }

    // --- FW-01: SMBIOS Type 0 Offset 0x13 Bit 4 (DMTF Virtual Machine Bit) ---
    {
        if (!found_type0) {
            out.push_back(make_result(
                "FW-01", "Firmware",
                "SMBIOS Type 0 Offset 0x13 Bit 4 (DMTF VM Flag)",
                Severity::SOFT_WARNING, true,
                "Could not locate SMBIOS Type 0 structure in 'RSMB' table."));
        } else {
            std::ostringstream d;
            d << "Type 0 BIOS Characteristics Ext Byte 2 (0x13) = 0x"
              << std::uppercase << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(type0_ext2)
              << " (Bit 4 VM flag = " << (type0_vm_bit ? "1 [SET]" : "0 [CLEAR]") << ").";
            if (type0_vm_bit) {
                out.push_back(make_result(
                    "FW-01", "Firmware",
                    "SMBIOS Type 0 Offset 0x13 Bit 4 (DMTF VM Flag)",
                    Severity::HARD_VM_DETECT, true, d.str(),
                    "Patch QEMU hw/smbios/smbios.c smbios_build_type_0_table() and OVMF SmbiosPlatformDxe to clear bit 4 (0x10) on bios_characteristics_extension_bytes[1]."));
            } else {
                out.push_back(make_result(
                    "FW-01", "Firmware",
                    "SMBIOS Type 0 Offset 0x13 Bit 4 (DMTF VM Flag)",
                    Severity::PASS, true, d.str()));
            }
        }
    }

    // --- FW-02: SMBIOS Structures (Types 0,1,2,3,4,11,17) Vendor & Placeholder Audit ---
    {
        std::ostringstream d;
        d << "RSMB size: NtQSI(0x4C)=" << (nt_rsmb_ok ? std::to_string(rsmb_nt.size()) : "ERR")
          << "B, GetSystemFirmwareTable=" << (w32_rsmb_ok ? std::to_string(rsmb_win32.size()) : "ERR") << "B";
        if (!sample_identities.empty()) {
            d << "; Sample=[";
            for (size_t i = 0; i < sample_identities.size(); ++i) {
                if (i > 0) d << ", ";
                d << sample_identities[i];
            }
            d << "]";
        }
        d << "; Type2=" << (found_type2 ? "OK" : "MISSING")
          << ", Type17=" << (found_type17 ? "OK" : "MISSING");

        if (!hard_smbios_hits.empty()) {
            d << "; HARD VM HITS (" << hard_smbios_hits.size() << "): ";
            for (size_t i = 0; i < std::min<size_t>(hard_smbios_hits.size(), 6); ++i) {
                if (i > 0) d << "; ";
                d << hard_smbios_hits[i];
            }
            out.push_back(make_result(
                "FW-02", "Firmware",
                "SMBIOS Table Strings (Types 0/1/2/3/4/11/17) via NtQSI(0x4C)",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Patch QEMU hw/smbios/smbios.c & pc_q35.c, configure libvirt <sysinfo type='smbios'> + -smbios type=4/type=17, and compile hardened OVMF."));
        } else if (!found_type2 || !found_type17 || !soft_smbios_placeholders.empty()) {
            if (!soft_smbios_placeholders.empty()) {
                d << "; Soft OEM placeholders (" << soft_smbios_placeholders.size() << "): ";
                for (size_t i = 0; i < std::min<size_t>(soft_smbios_placeholders.size(), 4); ++i) {
                    if (i > 0) d << ", ";
                    d << soft_smbios_placeholders[i];
                }
                d << " (common on real AMI/Insyde/ASUS bare-metal boards; non-fatal to VMP)";
            }
            out.push_back(make_result(
                "FW-02", "Firmware",
                "SMBIOS Table Strings (Types 0/1/2/3/4/11/17) via NtQSI(0x4C)",
                Severity::SOFT_WARNING, true, d.str(),
                "For hardened VMs, populate Type 2/Type 17 and replace generic OEM placeholders with authentic cloned serials/SKUs."));
        } else {
            out.push_back(make_result(
                "FW-02", "Firmware",
                "SMBIOS Table Strings (Types 0/1/2/3/4/11/17) via NtQSI(0x4C)",
                Severity::PASS, true, d.str() + " — zero VM vendor strings found."));
        }
    }

    // --- FW-03: SMBIOS Type 3 Chassis Type ---
    {
        if (!found_type3) {
            out.push_back(make_result(
                "FW-03", "Firmware",
                "SMBIOS Type 3 Enclosure / Chassis Type",
                Severity::SOFT_WARNING, true,
                "SMBIOS Type 3 (Chassis) structure not present.",
                "Populate SMBIOS Type 3 with realistic chassis type (0x03 Desktop, 0x07 Tower, or 0x0A Notebook)."));
        } else {
            std::ostringstream d;
            d << "Chassis Type = 0x" << std::uppercase << std::hex << std::setw(2) << std::setfill('0')
              << static_cast<unsigned>(type3_chassis) << " (" << chassis_type_name(type3_chassis) << ")";
            if (type3_chassis == 0x01 || type3_chassis == 0x02) {
                out.push_back(make_result(
                    "FW-03", "Firmware",
                    "SMBIOS Type 3 Enclosure / Chassis Type",
                    Severity::SOFT_WARNING, true,
                    d.str() + " — QEMU defaults to 0x01 (Other); real hardware uses Desktop(0x03)/Tower(0x07)/Notebook(0x0A).",
                    "Patch QEMU hw/smbios/smbios.c smbios_build_type_3_table() t->type from 0x01 to 0x03/0x07/0x0A."));
            } else {
                out.push_back(make_result(
                    "FW-03", "Firmware",
                    "SMBIOS Type 3 Enclosure / Chassis Type",
                    Severity::PASS, true, d.str() + " — authentic physical chassis type."));
            }
        }
    }

    // --- FW-04 & FW-05: ACPI Table Header Audit, Checksums, DSDT Scan & WAET Presence ---
    {
        std::vector<uint8_t> acpi_enum_nt;
        LONG nt_acpi_st = 0;
        bool nt_enum_ok = nt_query_firmware_table(kSigACPI, SystemFirmwareTable_Enumerate, 0, acpi_enum_nt, nt_acpi_st);

        std::vector<DWORD> table_ids;
        if (nt_enum_ok && acpi_enum_nt.size() >= 4) {
            size_t count = acpi_enum_nt.size() / 4;
            table_ids.resize(count);
            std::memcpy(table_ids.data(), acpi_enum_nt.data(), count * 4);
        } else {
            UINT sz = EnumSystemFirmwareTables(kSigACPI, nullptr, 0);
            if (sz >= 4) {
                table_ids.resize(sz / 4);
                EnumSystemFirmwareTables(kSigACPI, table_ids.data(), sz);
            }
        }

        // Also cross-check Win32 EnumSystemFirmwareTables count
        UINT w32_enum_sz = EnumSystemFirmwareTables(kSigACPI, nullptr, 0);
        size_t w32_table_count = w32_enum_sz / 4;

        bool waet_present = false;
        std::vector<std::string> acpi_vm_hits;
        std::vector<std::string> bad_checksums;
        std::set<std::string> unique_oem_ids;
        std::set<DWORD> processed_ids;

        static const char* kAcpiSubstrBlacklist[] = {
            "BOCHS", "BXPC", "QEMU", "VBOX", "VMWARE", "VRTUAL", "OVMF", "EDK2", "BHYVE", "XENVMM", "WAET"
        };

        for (DWORD tid : table_ids) {
            std::string sig_str = fourcc_to_string(tid);
            if (sig_str == "WAET") {
                waet_present = true;
            }
            if (!processed_ids.insert(tid).second) {
                continue;
            }

            std::vector<uint8_t> tbl;
            LONG get_st = 0;
            bool ok = nt_query_firmware_table(kSigACPI, SystemFirmwareTable_Get, tid, tbl, get_st);
            if (!ok) {
                ok = win32_get_firmware_table(kSigACPI, tid, tbl);
            }
            if (!ok || tbl.size() < sizeof(AcpiDescriptionHeader)) {
                continue;
            }

            const auto* ah = reinterpret_cast<const AcpiDescriptionHeader*>(tbl.data());
            const std::string t_sig = sanitize_printable(std::string_view(ah->Signature, 4));
            const std::string oem_id = trim_ascii(sanitize_printable(std::string_view(ah->OemId, 6)));
            const std::string oem_tid = trim_ascii(sanitize_printable(std::string_view(ah->OemTableId, 8)));
            const std::string creator = trim_ascii(sanitize_printable(std::string_view(ah->CreatorId, 4)));

            if (!oem_id.empty()) {
                unique_oem_ids.insert(oem_id);
            }

            // Verify ACPI byte-sum checksum == 0 (mod 256)
            uint8_t sum = 0;
            const size_t chk_len = std::min<size_t>(tbl.size(), ah->Length);
            for (size_t i = 0; i < chk_len; ++i) {
                sum = static_cast<uint8_t>(sum + tbl[i]);
            }
            if (sum != 0) {
                bad_checksums.push_back(t_sig);
            }

            auto check_field = [&](const std::string& field_name, const std::string& val) {
                for (const char* tok : kAcpiSubstrBlacklist) {
                    if (contains_ci(val, tok)) {
                        acpi_vm_hits.push_back(t_sig + "." + field_name + "=\"" + val + "\" [" + tok + "]");
                        return;
                    }
                }
                const std::string lower = to_lower_ascii(val);
                if (lower == "vmw" || lower == "prl" || lower == "xen") {
                    acpi_vm_hits.push_back(t_sig + "." + field_name + "=\"" + val + "\"");
                }
            };
            check_field("OEMID", oem_id);
            check_field("OEMTableID", oem_tid);
            check_field("CreatorID", creator);

            // Scan DSDT and SSDT AML payloads for QEMU0002 / VM vendor tokens
            if (t_sig == "DSDT" || t_sig == "SSDT") {
                static const std::vector<const char*> kAmlTokens = {
                    "QEMU0002", "QEMU0001", "QEMUVGID", "BOCHS", "VBOX", "VMWARE", "QEMU"
                };
                auto aml_hits = scan_binary_ascii_tokens(tbl, kAmlTokens);
                for (const auto& h : aml_hits) {
                    acpi_vm_hits.push_back(t_sig + ".AML:" + h);
                }
            }
        }

        // FW-04 result
        std::ostringstream d;
        d << "Enumerated " << table_ids.size() << " ACPI table entries (Win32=" << w32_table_count
          << ", unique IDs=" << processed_ids.size() << "); OEMIDs={";
        size_t idx = 0;
        for (const auto& oid : unique_oem_ids) {
            if (idx++ > 0) d << ", ";
            if (idx > 6) { d << "..."; break; }
            d << "\"" << oid << "\"";
        }
        d << "}";
        if (!bad_checksums.empty()) {
            d << "; BadChecksums=" << bad_checksums.size();
        }

        if (!acpi_vm_hits.empty()) {
            d << "; VM HITS (" << acpi_vm_hits.size() << "): ";
            for (size_t i = 0; i < std::min<size_t>(acpi_vm_hits.size(), 6); ++i) {
                if (i > 0) d << "; ";
                d << acpi_vm_hits[i];
            }
            out.push_back(make_result(
                "FW-04", "Firmware",
                "ACPI Table Headers (OEMID/TableID/CreatorID) & DSDT Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Patch QEMU aml-build.h (6B OEMID / 8B OEMTableID), aml-build.c (4B CreatorID), acpi-build.c (suppress QEMU0002), and OVMF PCDs."));
        } else {
            out.push_back(make_result(
                "FW-04", "Firmware",
                "ACPI Table Headers (OEMID/TableID/CreatorID) & DSDT Scan",
                Severity::PASS, true, d.str() + " — zero virtual OEM/Creator/DSDT artifacts."));
        }

        // FW-05 result: WAET presence
        if (waet_present) {
            out.push_back(make_result(
                "FW-05", "Firmware",
                "ACPI WAET (Windows Emulated Devices Table) Presence",
                Severity::HARD_VM_DETECT, true,
                "ACPI 'WAET' table IS PRESENT! Microsoft WAET exists solely on hypervisors (QEMU/VMware/Hyper-V/Cloud).",
                "Remove/disable build_waet() in QEMU hw/i386/acpi-build.c."));
        } else {
            out.push_back(make_result(
                "FW-05", "Firmware",
                "ACPI WAET (Windows Emulated Devices Table) Presence",
                Severity::PASS, true,
                "ACPI 'WAET' table absent (matches physical bare-metal motherboard)."));
        }
    }

    // --- FW-06: Legacy 'FIRM' Physical BIOS (0xC0000 / 0xE0000) Scan (VMP #7) ---
    {
        std::vector<uint8_t> firm_enum;
        LONG nt_firm_st = 0;
        bool nt_ok = nt_query_firmware_table(kSigFIRM, SystemFirmwareTable_Enumerate, 0, firm_enum, nt_firm_st);
        UINT w32_sz = EnumSystemFirmwareTables(kSigFIRM, nullptr, 0);

        if ((!nt_ok || firm_enum.empty()) && w32_sz == 0) {
            out.push_back(make_result(
                "FW-06", "Firmware",
                "Legacy 'FIRM' Raw Physical BIOS Scan (0xC0000/0xE0000)",
                Severity::PASS, true,
                "Pure UEFI mode detected: 'FIRM' provider returned 0 entries/unsupported (eliminates legacy Option ROM string leaks)."));
        } else {
            std::vector<DWORD> ids;
            if (nt_ok && firm_enum.size() >= 4) {
                ids.resize(firm_enum.size() / 4);
                std::memcpy(ids.data(), firm_enum.data(), ids.size() * 4);
            } else if (w32_sz >= 4) {
                ids.resize(w32_sz / 4);
                EnumSystemFirmwareTables(kSigFIRM, ids.data(), w32_sz);
            }

            static const std::vector<const char*> kFirmTokens = {
                "VMware", "VirtualBox", "VBOX", "QEMU", "BOCHS", "SeaBIOS", "Plex86", "Parallels"
            };
            std::vector<std::string> hits;
            size_t total_bytes = 0;
            for (DWORD tid : ids) {
                std::vector<uint8_t> blob;
                LONG gst = 0;
                if (!nt_query_firmware_table(kSigFIRM, SystemFirmwareTable_Get, tid, blob, gst)) {
                    win32_get_firmware_table(kSigFIRM, tid, blob);
                }
                total_bytes += blob.size();
                auto found = scan_binary_ascii_tokens(blob, kFirmTokens);
                for (const auto& h : found) {
                    hits.push_back(hex_u32(tid) + ":" + h);
                }
            }

            std::ostringstream d;
            d << "Legacy BIOS 'FIRM' tables present (" << ids.size() << " regions, " << total_bytes << " bytes)";
            if (!hits.empty()) {
                d << "; VM HITS: ";
                for (size_t i = 0; i < std::min<size_t>(hits.size(), 5); ++i) {
                    if (i > 0) d << "; ";
                    d << hits[i];
                }
                out.push_back(make_result(
                    "FW-06", "Firmware",
                    "Legacy 'FIRM' Raw Physical BIOS Scan (0xC0000/0xE0000)",
                    Severity::HARD_VM_DETECT, true, d.str(),
                    "Boot Windows in pure UEFI mode (OVMF without CSM) so 'FIRM' returns empty, or scrub legacy VGA/BIOS Option ROMs."));
            } else {
                out.push_back(make_result(
                    "FW-06", "Firmware",
                    "Legacy 'FIRM' Raw Physical BIOS Scan (0xC0000/0xE0000)",
                    Severity::PASS, true, d.str() + " — zero hypervisor strings found."));
            }
        }
    }
}

} // namespace vmaudit
