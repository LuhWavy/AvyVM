#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <winioctl.h>
#include <dxgi.h>

#include "checks.hpp"

#include <cstdio>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace vmaudit {
namespace {

std::vector<std::string> get_device_multi_sz_prop(HDEVINFO dev_info, SP_DEVINFO_DATA* dev_data, DWORD prop) {
    std::vector<std::string> res;
    DWORD req_sz = 0;
    DWORD reg_type = 0;
    SetupDiGetDeviceRegistryPropertyW(dev_info, dev_data, prop, &reg_type, nullptr, 0, &req_sz);
    if (req_sz == 0) {
        return res;
    }
    std::vector<BYTE> buf(req_sz + 4, 0);
    if (!SetupDiGetDeviceRegistryPropertyW(dev_info, dev_data, prop, &reg_type, buf.data(), req_sz, nullptr)) {
        return res;
    }
    const wchar_t* p = reinterpret_cast<const wchar_t*>(buf.data());
    if (reg_type == REG_MULTI_SZ) {
        while (*p != L'\0') {
            std::wstring ws(p);
            std::string s = trim_ascii(wide_to_utf8(ws));
            if (!s.empty()) {
                res.push_back(std::move(s));
            }
            p += ws.size() + 1;
        }
    } else if (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ) {
        std::string s = trim_ascii(wide_to_utf8(p));
        if (!s.empty()) {
            res.push_back(std::move(s));
        }
    }
    return res;
}

std::string format_mac(const BYTE* addr, ULONG len) {
    if (!addr || len < 6) return {};
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
    return buf;
}

struct VmOui {
    BYTE b0, b1, b2;
    const char* vendor;
};

constexpr VmOui kVmOuis[] = {
    { 0x52, 0x54, 0x00, "QEMU/KVM" },
    { 0x00, 0x05, 0x69, "VMware" },
    { 0x00, 0x0C, 0x29, "VMware" },
    { 0x00, 0x1C, 0x14, "VMware" },
    { 0x00, 0x50, 0x56, "VMware" },
    { 0x08, 0x00, 0x27, "Oracle VirtualBox" },
    { 0x0A, 0x00, 0x27, "Oracle VirtualBox" },
    { 0x00, 0x15, 0x5D, "Microsoft Hyper-V" },
    { 0x00, 0x16, 0x3E, "Xen" },
    { 0x00, 0x1C, 0x42, "Parallels" },
};

const char* match_vm_oui(const BYTE* addr, ULONG len) {
    if (!addr || len < 3) return nullptr;
    for (const auto& o : kVmOuis) {
        if (addr[0] == o.b0 && addr[1] == o.b1 && addr[2] == o.b2) {
            return o.vendor;
        }
    }
    return nullptr;
}

struct TPM_DEVICE_INFO_LOCAL {
    UINT32 structVersion;
    UINT32 tpmVersion;
    UINT32 tpmInterfaceType;
    UINT32 tpmImpRevision;
};

using FnTbsiGetDeviceInfo = UINT32 (WINAPI*)(UINT32, void*);

} // namespace

void run_hardware_checks(const AuditContext& /*ctx*/, std::vector<CheckResult>& out) {
    // --- HW-01: SetupAPI PCI & USB Vendor/Device ID Scan (VMP #11) ---
    {
        struct PciSignature {
            const char* pattern;
            const char* label;
        };
        static const PciSignature kVmPciSigs[] = {
            { "VEN_1AF4",            "Red Hat / VirtIO (1AF4)" },
            { "VEN_1B36",            "Red Hat / QEMU PCIe/XHCI/NVMe (1B36)" },
            { "VEN_1234&DEV_1111",   "Bochs / QEMU Standard VGA (1234:1111)" },
            { "VEN_15AD",            "VMware (15AD)" },
            { "VEN_80EE",            "Oracle VirtualBox (80EE)" },
            { "VEN_1414",            "Microsoft Hyper-V Virtual PCI (1414)" },
            { "VEN_1AB8",            "Parallels (1AB8)" },
            { "VEN_5853",            "Xen (5853)" },
            { "VEN_8086&DEV_1237",   "Legacy i440FX Virtual Chipset (8086:1237)" },
            { "SUBSYS_11001AF4",     "QEMU Default PCI Subsystem (1AF4:1100)" },
        };

        std::vector<std::string> hits;
        size_t pci_count = 0;
        size_t usb_count = 0;

        HDEVINFO hPci = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (hPci != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA dev{};
            dev.cbSize = sizeof(dev);
            for (DWORD i = 0; SetupDiEnumDeviceInfo(hPci, i, &dev); ++i) {
                ++pci_count;
                auto hwids = get_device_multi_sz_prop(hPci, &dev, SPDRP_HARDWAREID);
                auto descs = get_device_multi_sz_prop(hPci, &dev, SPDRP_DEVICEDESC);
                std::string desc = descs.empty() ? "" : descs[0];
                bool matched_this = false;
                for (const auto& id : hwids) {
                    for (const auto& sig : kVmPciSigs) {
                        if (contains_ci(id, sig.pattern)) {
                            hits.push_back(id + " (" + sig.label + (desc.empty() ? "" : ", " + desc) + ")");
                            matched_this = true;
                            break;
                        }
                    }
                    if (matched_this) break;
                }
            }
            SetupDiDestroyDeviceInfoList(hPci);
        }

        HDEVINFO hUsb = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (hUsb != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA dev{};
            dev.cbSize = sizeof(dev);
            for (DWORD i = 0; SetupDiEnumDeviceInfo(hUsb, i, &dev); ++i) {
                ++usb_count;
                auto hwids = get_device_multi_sz_prop(hUsb, &dev, SPDRP_HARDWAREID);
                auto descs = get_device_multi_sz_prop(hUsb, &dev, SPDRP_DEVICEDESC);
                std::string desc = descs.empty() ? "" : descs[0];
                bool matched_this = false;
                for (const auto& id : hwids) {
                    if (contains_ci(id, "VID_0627") || contains_ci(desc, "QEMU USB") ||
                        contains_ci(desc, "VirtualBox USB") || contains_ci(desc, "VMware Virtual USB")) {
                        hits.push_back(id + " (" + (desc.empty() ? "Virtual USB" : desc) + ")");
                        matched_this = true;
                        break;
                    }
                }
                (void)matched_this;
            }
            SetupDiDestroyDeviceInfoList(hUsb);
        }

        std::ostringstream d;
        d << "Scanned " << pci_count << " PCI devices and " << usb_count << " USB devices";
        if (!hits.empty()) {
            d << "; VIRTUAL HARDWARE DETECTED (" << hits.size() << "): ";
            for (size_t i = 0; i < std::min<size_t>(hits.size(), 6); ++i) {
                if (i > 0) d << "; ";
                d << hits[i];
            }
            out.push_back(make_result(
                "HW-01", "Hardware",
                "SetupAPI PCI & USB Hardware ID Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Use Q35 + VFIO-PCI passthrough (GPU/NVMe/USB), eliminate VirtIO/QXL/Bochs/VMware/VBox devices, and patch QEMU pci.c default subvendor 1AF4:1100 & gen_pcie_root_port.c 1B36:000C."));
        } else {
            out.push_back(make_result(
                "HW-01", "Hardware",
                "SetupAPI PCI & USB Hardware ID Scan",
                Severity::PASS, true, d.str() + " — zero virtual PCI/USB VID:DIDs detected."));
        }
    }

    // --- HW-02: Storage Disk Inquiry (IOCTL + SetupAPI fallback) (VMP #11) ---
    {
        static const char* kVmDiskTokens[] = {
            "QEMU HARDDISK", "QEMU DVD-ROM", "QEMU NVMe", "QEMU MICRODRIVE",
            "VBOX HARDDISK", "VBOX CD-ROM", "VMware Virtual", "VMware, VMware",
            "Red Hat VirtIO", "VEN_QEMU", "PROD_QEMU", "VEN_VBOX", "VEN_VMWARE", "Msft Virtual Disk"
        };

        std::set<std::string> disks_seen;
        std::vector<std::string> vm_disk_hits;

        // 1) Try IOCTL_STORAGE_QUERY_PROPERTY on PhysicalDrive0..3 (works with access=0 on many configs)
        for (int idx = 0; idx < 4; ++idx) {
            std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(idx);
            HANDLE hDisk = CreateFileW(
                path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, 0, nullptr);
            if (hDisk == INVALID_HANDLE_VALUE) {
                continue;
            }
            STORAGE_PROPERTY_QUERY query{};
            query.PropertyId = StorageDeviceProperty;
            query.QueryType = PropertyStandardQuery;
            std::vector<BYTE> buf(1024, 0);
            DWORD bytes_ret = 0;
            if (DeviceIoControl(
                    hDisk, IOCTL_STORAGE_QUERY_PROPERTY,
                    &query, sizeof(query),
                    buf.data(), static_cast<DWORD>(buf.size()),
                    &bytes_ret, nullptr) &&
                bytes_ret >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
                const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
                std::string vendor, product;
                if (desc->VendorIdOffset > 0 && desc->VendorIdOffset < bytes_ret) {
                    vendor = trim_ascii(reinterpret_cast<const char*>(buf.data() + desc->VendorIdOffset));
                }
                if (desc->ProductIdOffset > 0 && desc->ProductIdOffset < bytes_ret) {
                    product = trim_ascii(reinterpret_cast<const char*>(buf.data() + desc->ProductIdOffset));
                }
                std::string combined = trim_ascii(vendor + " " + product);
                if (!combined.empty()) {
                    disks_seen.insert(combined);
                    for (const char* tok : kVmDiskTokens) {
                        if (contains_ci(combined, tok)) {
                            vm_disk_hits.push_back("PhysicalDrive" + std::to_string(idx) + "=\"" + combined + "\"");
                            break;
                        }
                    }
                }
            }
            CloseHandle(hDisk);
        }

        // 2) SetupAPI disk enumeration (always works without admin!)
        static const GUID kGuidDisk = { 0x53f56307, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } };
        HDEVINFO hDisks = SetupDiGetClassDevsW(&kGuidDisk, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (hDisks != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA dev{};
            dev.cbSize = sizeof(dev);
            for (DWORD i = 0; SetupDiEnumDeviceInfo(hDisks, i, &dev); ++i) {
                auto names = get_device_multi_sz_prop(hDisks, &dev, SPDRP_FRIENDLYNAME);
                auto hwids = get_device_multi_sz_prop(hDisks, &dev, SPDRP_HARDWAREID);
                std::string label = !names.empty() ? names[0] : (!hwids.empty() ? hwids[0] : "");
                if (!label.empty()) {
                    disks_seen.insert(label);
                }
                bool hit = false;
                for (const auto& s : names) {
                    for (const char* tok : kVmDiskTokens) {
                        if (contains_ci(s, tok)) {
                            vm_disk_hits.push_back("Disk=\"" + s + "\"");
                            hit = true;
                            break;
                        }
                    }
                    if (hit) break;
                }
                if (!hit) {
                    for (const auto& s : hwids) {
                        for (const char* tok : kVmDiskTokens) {
                            if (contains_ci(s, tok)) {
                                vm_disk_hits.push_back("DiskHWID=\"" + s + "\"");
                                hit = true;
                                break;
                            }
                        }
                        if (hit) break;
                    }
                }
            }
            SetupDiDestroyDeviceInfoList(hDisks);
        }

        std::ostringstream d;
        d << "Disks=[" ;
        size_t idx = 0;
        for (const auto& dk : disks_seen) {
            if (idx++ > 0) d << ", ";
            d << "\"" << dk << "\"";
        }
        d << "]";
        if (!vm_disk_hits.empty()) {
            d << "; VIRTUAL DISK DETECTED: ";
            for (size_t i = 0; i < std::min<size_t>(vm_disk_hits.size(), 4); ++i) {
                if (i > 0) d << "; ";
                d << vm_disk_hits[i];
            }
            out.push_back(make_result(
                "HW-02", "Hardware",
                "Storage Disk Inquiry & Hardware ID Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Pass through a physical NVMe drive via VFIO-PCI, or spoof SATA/NVMe model/serial strings via QEMU source patch / libvirt <qemu:override>."));
        } else {
            out.push_back(make_result(
                "HW-02", "Hardware",
                "Storage Disk Inquiry & Hardware ID Scan",
                Severity::PASS, true, d.str() + " — authentic physical storage models."));
        }
    }

    // --- HW-03: Network Adapter MAC OUI Scan (GetAdaptersAddresses) (VMP #12) ---
    {
        ULONG buf_len = 16384;
        std::vector<BYTE> buf(buf_len, 0);
        ULONG ret = GetAdaptersAddresses(
            AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
        if (ret == ERROR_BUFFER_OVERFLOW) {
            buf.resize(buf_len);
            ret = GetAdaptersAddresses(
                AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
                reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
        }

        std::vector<std::string> guest_vm_mac_hits;
        std::vector<std::string> host_side_vm_adapters;
        size_t physical_nic_count = 0;
        size_t total_macs = 0;

        if (ret == NO_ERROR) {
            for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a != nullptr; a = a->Next) {
                if (a->PhysicalAddressLength != 6) {
                    continue;
                }
                bool all_zero = true;
                for (int i = 0; i < 6; ++i) {
                    if (a->PhysicalAddress[i] != 0) {
                        all_zero = false;
                        break;
                    }
                }
                if (all_zero) continue;

                ++total_macs;
                std::string desc = a->Description ? wide_to_utf8(a->Description) : "";
                std::string fname = a->FriendlyName ? wide_to_utf8(a->FriendlyName) : "";
                std::string mac = format_mac(a->PhysicalAddress, a->PhysicalAddressLength);

                const bool is_host_virtual_switch =
                    contains_ci(desc, "Host-Only") ||
                    contains_ci(fname, "Host-Only") ||
                    contains_ci(desc, "VMware Virtual Ethernet Adapter for VMnet") ||
                    contains_ci(desc, "Hyper-V Virtual Ethernet") ||
                    contains_ci(fname, "vEthernet");

                if (const char* vm_vendor = match_vm_oui(a->PhysicalAddress, a->PhysicalAddressLength)) {
                    std::string item = mac + " (" + vm_vendor + " — " + desc + ")";
                    if (is_host_virtual_switch) {
                        host_side_vm_adapters.push_back(item);
                    } else {
                        guest_vm_mac_hits.push_back(item);
                    }
                } else if (!is_host_virtual_switch &&
                           (a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211)) {
                    ++physical_nic_count;
                }
            }
        }

        std::ostringstream d;
        d << "Checked " << total_macs << " MACs (physical OEM NICs=" << physical_nic_count << ")";
        if (!guest_vm_mac_hits.empty()) {
            d << "; BANNED VM OUI DETECTED: ";
            for (size_t i = 0; i < guest_vm_mac_hits.size(); ++i) {
                if (i > 0) d << "; ";
                d << guest_vm_mac_hits[i];
            }
            out.push_back(make_result(
                "HW-03", "Hardware",
                "Network Adapter MAC OUI Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Assign a static MAC with a real consumer NIC OUI (e.g., Intel 3C:FD:FE or Realtek 00:E0:4C) on e1000e or passed-through NIC."));
        } else if (!host_side_vm_adapters.empty() && physical_nic_count > 0) {
            d << "; Host-side hypervisor virtual switch present (NOT a guest NIC): ";
            for (size_t i = 0; i < host_side_vm_adapters.size(); ++i) {
                if (i > 0) d << "; ";
                d << host_side_vm_adapters[i];
            }
            out.push_back(make_result(
                "HW-03", "Hardware",
                "Network Adapter MAC OUI Scan",
                Severity::INFO, true, d.str()));
        } else if (!host_side_vm_adapters.empty()) {
            d << "; Only virtual NIC adapter found: " << host_side_vm_adapters[0];
            out.push_back(make_result(
                "HW-03", "Hardware",
                "Network Adapter MAC OUI Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Replace virtual NIC OUI with a real hardware OUI."));
        } else {
            out.push_back(make_result(
                "HW-03", "Hardware",
                "Network Adapter MAC OUI Scan",
                Severity::PASS, true, d.str() + " — zero virtual MAC OUIs."));
        }
    }

    // --- HW-04: DXGI GPU Adapter Enumeration (IDXGIFactory1) (VMP #11) ---
    {
        IDXGIFactory1* factory = nullptr;
        HRESULT hr = CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&factory));
        std::vector<std::string> hw_gpus;
        std::vector<std::string> vm_gpus;
        bool has_basic_render_only = false;
        bool saw_warp = false;

        if (SUCCEEDED(hr) && factory) {
            IDXGIAdapter1* adapter = nullptr;
            for (UINT i = 0; factory->EnumAdapters1(i, &adapter) != DXGI_ERROR_NOT_FOUND; ++i) {
                DXGI_ADAPTER_DESC1 desc{};
                if (SUCCEEDED(adapter->GetDesc1(&desc))) {
                    std::string name = trim_ascii(wide_to_utf8(desc.Description));
                    char vid_did[32];
                    std::snprintf(vid_did, sizeof(vid_did), "%04X:%04X", desc.VendorId, desc.DeviceId);
                    std::string entry = name + " [" + vid_did + "]";

                    const bool is_software = ((desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0);
                    const bool is_vm_vid =
                        desc.VendorId == 0x15AD || // VMware
                        desc.VendorId == 0x80EE || // VirtualBox
                        desc.VendorId == 0x1234 || // Bochs/QEMU VGA
                        desc.VendorId == 0x1AF4 || // VirtIO GPU
                        desc.VendorId == 0x1B36 || // QXL/QEMU
                        desc.VendorId == 0x1AB8;   // Parallels

                    if (is_vm_vid || (desc.VendorId == 0x1414 && desc.DeviceId == 0x5353)) {
                        vm_gpus.push_back(entry);
                    } else if (desc.VendorId == 0x1414 || is_software) {
                        saw_warp = true;
                    } else {
                        hw_gpus.push_back(entry);
                    }
                }
                adapter->Release();
                adapter = nullptr;
            }
            factory->Release();
        }

        if (hw_gpus.empty() && vm_gpus.empty() && saw_warp) {
            has_basic_render_only = true;
        }

        std::ostringstream d;
        d << "HardwareGPUs=[";
        for (size_t i = 0; i < hw_gpus.size(); ++i) {
            if (i > 0) d << ", ";
            d << hw_gpus[i];
        }
        d << "]";
        if (saw_warp) d << " (+ Windows WARP Basic Render Driver)";

        if (!vm_gpus.empty()) {
            d << "; VIRTUAL GPU DETECTED: ";
            for (size_t i = 0; i < vm_gpus.size(); ++i) {
                if (i > 0) d << ", ";
                d << vm_gpus[i];
            }
            out.push_back(make_result(
                "HW-04", "Hardware",
                "DXGI GPU Adapter VendorId & Description Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Pass through a physical GPU via VFIO-PCI and set <video><model type='none'/></video> to remove virtual display adapters."));
        } else if (has_basic_render_only) {
            out.push_back(make_result(
                "HW-04", "Hardware",
                "DXGI GPU Adapter VendorId & Description Scan",
                Severity::HARD_VM_DETECT, true,
                "Only Microsoft Basic Render Driver (1414 software adapter) present — no hardware GPU!",
                "Pass through a physical GPU via VFIO-PCI with vendor drivers installed."));
        } else {
            out.push_back(make_result(
                "HW-04", "Hardware",
                "DXGI GPU Adapter VendorId & Description Scan",
                Severity::PASS, true, d.str() + " — authentic physical GPU(s)."));
        }
    }

    // --- HW-05: UEFI Secure Boot & TPM 2.0 Presence ---
    {
        DWORD sb_val = 0;
        DWORD sb_sz = sizeof(sb_val);
        bool sb_known = false;
        bool sb_enabled = false;
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            DWORD type = 0;
            if (RegQueryValueExW(hKey, L"UEFISecureBootEnabled", nullptr, &type, reinterpret_cast<LPBYTE>(&sb_val), &sb_sz) == ERROR_SUCCESS && type == REG_DWORD) {
                sb_known = true;
                sb_enabled = (sb_val != 0);
            }
            RegCloseKey(hKey);
        }

        bool tpm2_present = false;
        uint32_t tpm_ver = 0;
        HMODULE hTbs = LoadLibraryW(L"tbs.dll");
        if (hTbs) {
            auto fn = reinterpret_cast<FnTbsiGetDeviceInfo>(
                reinterpret_cast<void*>(GetProcAddress(hTbs, "Tbsi_GetDeviceInfo")));
            if (fn) {
                TPM_DEVICE_INFO_LOCAL info{};
                if (fn(sizeof(info), &info) == 0) {
                    tpm_ver = info.tpmVersion;
                    tpm2_present = (tpm_ver == 2);
                }
            }
            FreeLibrary(hTbs);
        }

        std::ostringstream d;
        d << "UEFI SecureBoot=" << (sb_known ? (sb_enabled ? "ON" : "OFF") : "Unavailable")
          << ", TPM=" << (tpm2_present ? "TPM 2.0 Present" : ("Absent/Version " + std::to_string(tpm_ver)));

        if (sb_enabled && tpm2_present) {
            out.push_back(make_result(
                "HW-05", "Hardware",
                "UEFI Secure Boot & TPM 2.0 Platform Security",
                Severity::PASS, false, d.str()));
        } else {
            out.push_back(make_result(
                "HW-05", "Hardware",
                "UEFI Secure Boot & TPM 2.0 Platform Security",
                Severity::SOFT_WARNING, false, d.str(),
                "Enable UEFI Secure Boot (enrolled OVMF_VARS via virt-fw-vars) and TPM 2.0 (swtpm + patched libtpms VendorString.h) for Windows 11 bare-metal parity."));
        }
    }
}

} // namespace vmaudit
