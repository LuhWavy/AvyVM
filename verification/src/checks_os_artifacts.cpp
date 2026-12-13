#include "checks.hpp"

#include <tlhelp32.h>

#include <cmath>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace vmaudit {
namespace {

std::vector<std::string> reg_read_strings(HKEY root, const wchar_t* subkey, const wchar_t* value_name) {
    std::vector<std::string> res;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return res;
    }
    DWORD type = 0;
    DWORD sz = 0;
    if (RegQueryValueExW(hKey, value_name, nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz > 0) {
        std::vector<BYTE> buf(sz + 4, 0);
        if (RegQueryValueExW(hKey, value_name, nullptr, &type, buf.data(), &sz) == ERROR_SUCCESS) {
            const wchar_t* p = reinterpret_cast<const wchar_t*>(buf.data());
            if (type == REG_MULTI_SZ) {
                while (*p != L'\0') {
                    std::wstring ws(p);
                    std::string s = trim_ascii(wide_to_utf8(ws));
                    if (!s.empty()) res.push_back(std::move(s));
                    p += ws.size() + 1;
                }
            } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
                std::string s = trim_ascii(wide_to_utf8(p));
                if (!s.empty()) res.push_back(std::move(s));
            }
        }
    }
    RegCloseKey(hKey);
    return res;
}

std::vector<std::string> reg_enum_subkeys(HKEY root, const wchar_t* subkey) {
    std::vector<std::string> res;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return res;
    }
    wchar_t name[256];
    for (DWORD i = 0; ; ++i) {
        DWORD name_len = 256;
        LONG st = RegEnumKeyExW(hKey, i, name, &name_len, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st == ERROR_SUCCESS) {
            res.push_back(wide_to_utf8(std::wstring_view(name, name_len)));
        }
    }
    RegCloseKey(hKey);
    return res;
}

bool reg_key_exists(HKEY root, const wchar_t* subkey) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

bool device_or_file_exists(const wchar_t* path) {
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return true;
    }
    // ERROR_ACCESS_DENIED on a kernel device object also proves the device exists!
    DWORD err = GetLastError();
    return (err == ERROR_ACCESS_DENIED);
}

} // namespace

void run_os_artifact_checks(const AuditContext& ctx, std::vector<CheckResult>& out) {
    // --- OS-01: Registry Hardware, ACPI Mirrors, SCSI & Guest Services Scan ---
    {
        static const char* kRegVmTokens[] = {
            "QEMU", "BOCHS", "BXPC", "VMware", "VirtualBox", "VBOX", "innotek",
            "Red Hat", "VirtIO", "KVM", "OVMF", "EDK II", "SeaBIOS", "Parallels",
            "Xen", "VRTUAL", "Virtual Machine"
        };

        std::vector<std::string> hits;

        // 1) HARDWARE\DESCRIPTION\System & BIOS values
        struct RegProbe { const wchar_t* key; const wchar_t* val; const char* label; };
        static const RegProbe kSysProbes[] = {
            { L"HARDWARE\\DESCRIPTION\\System",       L"SystemBiosVersion",    "SystemBiosVersion" },
            { L"HARDWARE\\DESCRIPTION\\System",       L"VideoBiosVersion",     "VideoBiosVersion" },
            { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor",           "BIOSVendor" },
            { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion",          "BIOSVersion" },
            { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer",   "SystemManufacturer" },
            { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName",    "SystemProductName" },
            { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardManufacturer","BaseBoardManufacturer" },
            { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardProduct",     "BaseBoardProduct" },
        };

        for (const auto& p : kSysProbes) {
            auto vals = reg_read_strings(HKEY_LOCAL_MACHINE, p.key, p.val);
            for (const auto& v : vals) {
                for (const char* tok : kRegVmTokens) {
                    if (contains_ci(v, tok)) {
                        hits.push_back(std::string(p.label) + "=\"" + v + "\"");
                        break;
                    }
                }
            }
        }

        // 2) HARDWARE\ACPI mirrors (DSDT, FADT, RSDT, WAET)
        if (reg_key_exists(HKEY_LOCAL_MACHINE, L"HARDWARE\\ACPI\\WAET")) {
            hits.push_back("HKLM\\HARDWARE\\ACPI\\WAET key exists");
        }
        const wchar_t* acpi_roots[] = {
            L"HARDWARE\\ACPI\\DSDT", L"HARDWARE\\ACPI\\FADT", L"HARDWARE\\ACPI\\RSDT"
        };
        for (const wchar_t* aroot : acpi_roots) {
            auto subs = reg_enum_subkeys(HKEY_LOCAL_MACHINE, aroot);
            for (const auto& sk : subs) {
                for (const char* tok : kRegVmTokens) {
                    if (contains_ci(sk, tok)) {
                        hits.push_back(wide_to_utf8(aroot) + "\\" + sk);
                        break;
                    }
                }
            }
        }

        // 3) HARDWARE\DEVICEMAP\Scsi identifiers
        auto ports = reg_enum_subkeys(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\Scsi");
        for (const auto& port : ports) {
            std::wstring port_path = L"HARDWARE\\DEVICEMAP\\Scsi\\" + std::wstring(port.begin(), port.end());
            auto buses = reg_enum_subkeys(HKEY_LOCAL_MACHINE, port_path.c_str());
            for (const auto& bus : buses) {
                std::wstring bus_path = port_path + L"\\" + std::wstring(bus.begin(), bus.end());
                auto targets = reg_enum_subkeys(HKEY_LOCAL_MACHINE, bus_path.c_str());
                for (const auto& tgt : targets) {
                    std::wstring tgt_path = bus_path + L"\\" + std::wstring(tgt.begin(), tgt.end());
                    auto luns = reg_enum_subkeys(HKEY_LOCAL_MACHINE, tgt_path.c_str());
                    for (const auto& lun : luns) {
                        std::wstring lun_path = tgt_path + L"\\" + std::wstring(lun.begin(), lun.end());
                        auto ids = reg_read_strings(HKEY_LOCAL_MACHINE, lun_path.c_str(), L"Identifier");
                        for (const auto& id : ids) {
                            for (const char* tok : kRegVmTokens) {
                                if (contains_ci(id, tok)) {
                                    hits.push_back("Scsi\\Identifier=\"" + id + "\"");
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4) Guest-only Services (explicitly excluding VirtualBox/VMware/Hyper-V HOST drivers!)
        static const wchar_t* kGuestServices[] = {
            L"VBoxGuest", L"VBoxMouse", L"VBoxSF", L"VBoxVideo", L"VBoxWddm", L"VBoxService",
            L"vmmouse", L"vmhgfs", L"vmci", L"vm3dmp", L"vmxnet", L"VMTools", L"VGAuthService",
            L"vioscsi", L"viostor", L"netkvm", L"balloon", L"vioserial", L"qemufwcfg",
            L"QEMU-GA", L"spice-vdagent", L"pvpanic"
        };
        for (const wchar_t* svc : kGuestServices) {
            std::wstring path = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + svc;
            if (reg_key_exists(HKEY_LOCAL_MACHINE, path.c_str())) {
                hits.push_back("GuestService:" + wide_to_utf8(svc));
            }
        }

        if (!hits.empty()) {
            std::ostringstream d;
            d << "Found " << hits.size() << " VM registry artifact(s): ";
            for (size_t i = 0; i < std::min<size_t>(hits.size(), 6); ++i) {
                if (i > 0) d << "; ";
                d << hits[i];
            }
            out.push_back(make_result(
                "OS-01", "OS Artifacts",
                "Registry Hardware/ACPI/SCSI & Guest Services Scan",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Fix SMBIOS/ACPI at firmware/hypervisor layer and install Windows cleanly without VirtIO/VMware/VBox guest tools."));
        } else {
            out.push_back(make_result(
                "OS-01", "OS Artifacts",
                "Registry Hardware/ACPI/SCSI & Guest Services Scan",
                Severity::PASS, true,
                "BIOS/ACPI/SCSI registry mirrors and guest service keys are completely clean."));
        }
    }

    // --- OS-02: Devices, Pipes, Sandboxie DLL, Guest Drivers & Processes (VMP #12) ---
    {
        std::vector<std::string> hits;

        // 1) Sandboxie DLL check (native VMP 3.5-3.10.x check!)
        if (GetModuleHandleW(L"SbieDll.dll") != nullptr) {
            hits.push_back("LoadedModule:SbieDll.dll (Sandboxie)");
        }

        // 2) Guest device objects & pipes
        static const wchar_t* kGuestDevices[] = {
            L"\\\\.\\VBoxGuest",
            L"\\\\.\\VBoxMiniRdrDN",
            L"\\\\.\\VBoxTrayIPC",
            L"\\\\.\\HGFS",
            L"\\\\.\\vmci",
            L"\\\\.\\pipe\\VBoxMiniRdDN",
            L"\\\\.\\pipe\\VBoxTrayIPC"
        };
        for (const wchar_t* dev : kGuestDevices) {
            if (device_or_file_exists(dev)) {
                hits.push_back("Device:" + wide_to_utf8(dev));
            }
        }

        // 3) Guest driver files in System32\drivers
        wchar_t sys_dir[MAX_PATH] = {};
        if (GetSystemDirectoryW(sys_dir, MAX_PATH) > 0) {
            static const wchar_t* kGuestDrivers[] = {
                L"VBoxGuest.sys", L"VBoxMouse.sys", L"VBoxSF.sys", L"VBoxVideo.sys",
                L"vmmouse.sys", L"vmhgfs.sys", L"vm3dmp.sys", L"viostor.sys",
                L"vioscsi.sys", L"netkvm.sys", L"balloon.sys"
            };
            for (const wchar_t* drv : kGuestDrivers) {
                std::wstring full = std::wstring(sys_dir) + L"\\drivers\\" + drv;
                if (GetFileAttributesW(full.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    hits.push_back("DriverFile:" + wide_to_utf8(drv));
                }
            }
        }

        // 4) Running guest integration processes
        static const char* kGuestProcs[] = {
            "vmtoolsd.exe", "vmwaretray.exe", "vmwareuser.exe", "VGAuthService.exe",
            "VBoxService.exe", "VBoxTray.exe", "qemu-ga.exe", "spice-vdagent.exe",
            "vdservice.exe", "xenservice.exe", "prl_tools.exe", "prl_cc.exe"
        };
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hSnap, &pe)) {
                do {
                    std::string exe = wide_to_utf8(pe.szExeFile);
                    for (const char* gp : kGuestProcs) {
                        if (to_lower_ascii(exe) == to_lower_ascii(gp)) {
                            hits.push_back("Process:" + exe);
                            break;
                        }
                    }
                } while (Process32NextW(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }

        if (!hits.empty()) {
            std::ostringstream d;
            d << "Found " << hits.size() << " guest artifact(s): ";
            for (size_t i = 0; i < std::min<size_t>(hits.size(), 6); ++i) {
                if (i > 0) d << "; ";
                d << hits[i];
            }
            out.push_back(make_result(
                "OS-02", "OS Artifacts",
                "Guest Devices, Pipes, Sandboxie DLL, Drivers & Processes",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Never install VMware Tools, VirtualBox Guest Additions, QEMU Guest Agent, or SPICE/VirtIO drivers; avoid running under Sandboxie."));
        } else {
            out.push_back(make_result(
                "OS-02", "OS Artifacts",
                "Guest Devices, Pipes, Sandboxie DLL, Drivers & Processes",
                Severity::PASS, true,
                "Zero Sandboxie modules, guest devices/pipes, guest driver binaries, or guest agent processes."));
        }
    }

    // --- OS-03: Workstation Resource & Sandbox Heuristics ---
    {
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);
        const double ram_gb = static_cast<double>(ms.ullTotalPhys) / (1024.0 * 1024.0 * 1024.0);

        ULARGE_INTEGER total_bytes{};
        double disk_gb = 0.0;
        if (GetDiskFreeSpaceExW(L"C:\\", nullptr, &total_bytes, nullptr)) {
            disk_gb = static_cast<double>(total_bytes.QuadPart) / (1024.0 * 1024.0 * 1024.0);
        }

        const int scr_w = GetSystemMetrics(SM_CXSCREEN);
        const int scr_h = GetSystemMetrics(SM_CYSCREEN);
        const double uptime_min = static_cast<double>(GetTickCount64()) / 60000.0;

        std::ostringstream d;
        d << std::fixed << std::setprecision(1)
          << "RAM=" << ram_gb << " GiB, LogicalCores=" << ctx.logical_processors
          << ", C:\\=" << disk_gb << " GiB, Screen=" << scr_w << "x" << scr_h
          << ", Uptime=" << uptime_min << " min";

        std::vector<std::string> warns;
        if (ram_gb < 7.5) warns.push_back("RAM < 8 GiB");
        if (ctx.logical_processors < 4) warns.push_back("Cores < 4");
        if (disk_gb > 0.1 && disk_gb < 100.0) warns.push_back("Disk < 100 GiB");
        if (scr_w < 1024 || scr_h < 768) warns.push_back("Low screen resolution");

        if (!warns.empty()) {
            d << " [Sandbox-like constraints: ";
            for (size_t i = 0; i < warns.size(); ++i) {
                if (i > 0) d << ", ";
                d << warns[i];
            }
            d << "]";
            out.push_back(make_result(
                "OS-03", "OS Artifacts",
                "Workstation Resource & Sandbox Heuristics",
                Severity::SOFT_WARNING, false, d.str(),
                "Provision workstation-grade resources (>= 8 GiB RAM, >= 4 vCPUs, >= 100 GiB disk, >= 1920x1080 display)."));
        } else if (uptime_min < 10.0) {
            out.push_back(make_result(
                "OS-03", "OS Artifacts",
                "Workstation Resource & Sandbox Heuristics",
                Severity::INFO, false, d.str() + " (fresh boot uptime < 10 min; normal right after reboot)."));
        } else {
            out.push_back(make_result(
                "OS-03", "OS Artifacts",
                "Workstation Resource & Sandbox Heuristics",
                Severity::PASS, false, d.str() + " — meets workstation hardware profile."));
        }
    }
}

} // namespace vmaudit
