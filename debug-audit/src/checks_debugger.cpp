#include "checks.hpp"

#include <intrin.h>
#include <tlhelp32.h>

#include <array>
#include <cstring>
#include <unordered_set>

namespace dbgaudit {
namespace {

using NTSTATUS = LONG;

constexpr NTSTATUS kStatusSuccess = 0x00000000L;
constexpr NTSTATUS kStatusPortNotSet = static_cast<NTSTATUS>(0xC0000353UL);

constexpr ULONG kProcessBasicInformation = 0;
constexpr ULONG kProcessDebugPort = 7;
constexpr ULONG kProcessDebugObjectHandle = 30;
constexpr ULONG kProcessDebugFlags = 31;

struct ProcessBasicInfo {
    NTSTATUS exit_status;
    PVOID peb_base_address;
    ULONG_PTR affinity_mask;
    LONG base_priority;
    ULONG_PTR unique_process_id;
    ULONG_PTR inherited_from_unique_process_id;
};

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(
    HANDLE process_handle,
    ULONG process_information_class,
    PVOID process_information,
    ULONG process_information_length,
    PULONG return_length);

NtQueryInformationProcessFn resolve_nt_query_information_process() {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        return nullptr;
    }
    auto proc = GetProcAddress(hNtdll, "NtQueryInformationProcess");
    if (!proc) {
        return nullptr;
    }
    NtQueryInformationProcessFn fn = nullptr;
    std::memcpy(&fn, &proc, sizeof(fn));
    return fn;
}

bool is_readable_memory(const void* address, size_t bytes) {
    if (!address || bytes == 0) {
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(address, &mbi, sizeof(mbi)) == 0) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) {
        return false;
    }
    const DWORD prot = mbi.Protect & 0xFF;
    const bool readable =
        prot == PAGE_READONLY ||
        prot == PAGE_READWRITE ||
        prot == PAGE_WRITECOPY ||
        prot == PAGE_EXECUTE_READ ||
        prot == PAGE_EXECUTE_READWRITE ||
        prot == PAGE_EXECUTE_WRITECOPY;
    if (!readable || (mbi.Protect & PAGE_GUARD) != 0) {
        return false;
    }
    const auto base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    const auto addr = reinterpret_cast<uintptr_t>(address);
    return (addr >= base) && ((addr - base) + bytes <= mbi.RegionSize);
}

std::string get_current_image_name() {
    std::wstring buf(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (len == 0) {
        return "unknown";
    }
    buf.resize(len);
    const size_t slash = buf.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        buf = buf.substr(slash + 1);
    }
    return wide_to_utf8(buf);
}

std::string query_process_path_by_pid(uint32_t pid) {
    if (pid == 0) {
        return {};
    }
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) {
        return {};
    }
    std::wstring buf(1024, L'\0');
    DWORD size = static_cast<DWORD>(buf.size());
    std::string result;
    if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &size) != 0 && size > 0) {
        buf.resize(size);
        result = wide_to_utf8(buf);
    }
    CloseHandle(hProc);
    return result;
}

bool is_known_debugger_process_name(const std::string& lower_exe) {
    static const std::unordered_set<std::string> kDebuggers = {
        "x64dbg.exe",
        "x32dbg.exe",
        "x96dbg.exe",
        "windbg.exe",
        "windbgx.exe",
        "dbg.shell.exe",
        "cdb.exe",
        "ntsd.exe",
        "kd.exe",
        "ollydbg.exe",
        "immunitydebugger.exe",
        "ida.exe",
        "ida64.exe",
        "idag.exe",
        "idag64.exe",
        "idaq.exe",
        "idaq64.exe",
        "idaw.exe",
        "idaw64.exe",
        "cheatengine-x86_64.exe",
        "cheatengine-i386.exe",
        "cheatengine-x86_64-sse4-avx2.exe",
        "radare2.exe",
        "cutter.exe",
        "binaryninja.exe",
        "dnspy.exe",
        "dnspy-x86.exe",
        "scylla.exe",
        "scylla_x64.exe",
        "scylla_x86.exe",
        "lordpe.exe",
        "importrec.exe",
        "pestudio.exe"
    };
    return kDebuggers.find(lower_exe) != kDebuggers.end();
}

bool is_known_monitor_process_name(const std::string& lower_exe) {
    static const std::unordered_set<std::string> kMonitors = {
        "procmon.exe",
        "procmon64.exe",
        "procexp.exe",
        "procexp64.exe",
        "processhacker.exe",
        "systeminformer.exe",
        "wireshark.exe",
        "fiddler.exe",
        "tcpview.exe",
        "tcpview64.exe",
        "apimonitor-x64.exe",
        "apimonitor-x86.exe",
        "regshot.exe"
    };
    return kMonitors.find(lower_exe) != kMonitors.end();
}

struct WindowScanState {
    DWORD self_pid = 0;
    std::vector<std::string> debugger_hits;
    size_t inspected_windows = 0;
};

BOOL CALLBACK enum_windows_callback(HWND hwnd, LPARAM lparam) {
    auto* state = reinterpret_cast<WindowScanState*>(lparam);
    if (!state) {
        return FALSE;
    }

    DWORD window_pid = 0;
    GetWindowThreadProcessId(hwnd, &window_pid);
    if (window_pid == state->self_pid) {
        return TRUE;
    }

    ++state->inspected_windows;

    wchar_t class_buf[256] = {};
    wchar_t title_buf[512] = {};
    const int class_len = GetClassNameW(hwnd, class_buf, static_cast<int>(std::size(class_buf)));
    const int title_len = GetWindowTextW(hwnd, title_buf, static_cast<int>(std::size(title_buf)));

    const std::string cls = (class_len > 0) ? wide_to_utf8(std::wstring_view(class_buf, static_cast<size_t>(class_len))) : "";
    const std::string title = (title_len > 0) ? wide_to_utf8(std::wstring_view(title_buf, static_cast<size_t>(title_len))) : "";

    static constexpr std::array<std::string_view, 8> kExactClasses = {
        "WinDbgFrameClass",
        "OLLYDBG",
        "ID",
        "Zeta Debugger",
        "Rock Debugger",
        "ObsidianGUI",
        "x64dbg",
        "x32dbg"
    };

    for (std::string_view target_cls : kExactClasses) {
        if (to_lower_ascii(cls) == to_lower_ascii(target_cls)) {
            state->debugger_hits.push_back(
                "class='" + cls + "' title='" + title + "' (PID " + std::to_string(window_pid) + ")");
            return TRUE;
        }
    }

    // Specific debugger GUI title markers (avoiding generic substrings like "debug")
    static constexpr std::array<std::string_view, 10> kTitleMarkers = {
        "x64dbg",
        "x32dbg",
        "ollydbg",
        "windbg",
        "immunity debugger",
        "cheat engine",
        "ida -",
        "ida pro",
        "ghidra:",
        "scylla x64"
    };

    if (!title.empty()) {
        for (std::string_view marker : kTitleMarkers) {
            if (contains_ci(title, marker)) {
                state->debugger_hits.push_back(
                    "title_match='" + std::string(marker) + "' class='" + cls +
                    "' title='" + title + "' (PID " + std::to_string(window_pid) + ")");
                break;
            }
        }
    }

    return TRUE;
}

} // namespace

void run_all_debugger_checks(AuditMetadata& meta, std::vector<CheckResult>& out) {
    meta.current_pid = GetCurrentProcessId();
    meta.current_image = get_current_image_name();
    meta.arch = "x64";

    const auto nt_query_info = resolve_nt_query_information_process();

    // 1. DBG-01: IsDebuggerPresent()
    {
        const BOOL present = IsDebuggerPresent();
        out.push_back(make_result(
            "DBG-01",
            "Win32-API",
            "IsDebuggerPresent",
            present ? Status::DETECTED : Status::CLEAR,
            present ? "1" : "0",
            present ? "Win32 IsDebuggerPresent() returned TRUE"
                    : "Win32 IsDebuggerPresent() returned FALSE"));
    }

    // 2. DBG-02: CheckRemoteDebuggerPresent()
    {
        BOOL remote_present = FALSE;
        const BOOL ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote_present);
        if (!ok) {
            const DWORD err = GetLastError();
            out.push_back(make_result(
                "DBG-02",
                "Win32-API",
                "CheckRemoteDebuggerPresent",
                Status::INFO,
                "error=" + std::to_string(err),
                "CheckRemoteDebuggerPresent() call failed (GetLastError=" + std::to_string(err) + ")"));
        } else {
            out.push_back(make_result(
                "DBG-02",
                "Win32-API",
                "CheckRemoteDebuggerPresent",
                remote_present ? Status::DETECTED : Status::CLEAR,
                remote_present ? "1" : "0",
                remote_present ? "CheckRemoteDebuggerPresent() returned TRUE (DebugPort active)"
                               : "CheckRemoteDebuggerPresent() returned FALSE"));
        }
    }

    // Read PEB pointer directly from GS:[0x60] (x64 architectural TEB->ProcessEnvironmentBlock)
    const uintptr_t peb_addr = static_cast<uintptr_t>(__readgsqword(0x60));

    // 3. DBG-03: PEB.BeingDebugged (PEB + 0x02)
    {
        const auto* ptr = reinterpret_cast<const uint8_t*>(peb_addr + 0x02);
        if (peb_addr != 0 && is_readable_memory(ptr, sizeof(uint8_t))) {
            const uint8_t val = *ptr;
            out.push_back(make_result(
                "DBG-03",
                "PEB",
                "PEB.BeingDebugged",
                (val != 0) ? Status::DETECTED : Status::CLEAR,
                format_hex(val, 2),
                (val != 0) ? "PEB+0x02 BeingDebugged is non-zero (" + format_hex(val, 2) + ")"
                           : "PEB+0x02 BeingDebugged is 0x00"));
        } else {
            out.push_back(make_result(
                "DBG-03",
                "PEB",
                "PEB.BeingDebugged",
                Status::INFO,
                "unreadable",
                "Unable to read PEB+0x02"));
        }
    }

    // 4. DBG-04: PEB.NtGlobalFlag (x64 PEB + 0xBC)
    {
        constexpr uint32_t kDebugHeapFlagsMask = 0x70; // FLG_HEAP_ENABLE_TAIL_CHECK | FREE_CHECK | VALIDATE_PARAMETERS
        const auto* ptr = reinterpret_cast<const uint32_t*>(peb_addr + 0xBC);
        if (peb_addr != 0 && is_readable_memory(ptr, sizeof(uint32_t))) {
            const uint32_t flags = *ptr;
            const bool flagged = (flags & kDebugHeapFlagsMask) != 0;
            out.push_back(make_result(
                "DBG-04",
                "PEB",
                "PEB.NtGlobalFlag",
                flagged ? Status::DETECTED : Status::CLEAR,
                format_hex(flags, 8),
                flagged ? "PEB+0xBC NtGlobalFlag has debug heap bits set (" + format_hex(flags, 8) + ", mask 0x70)"
                        : "PEB+0xBC NtGlobalFlag=" + format_hex(flags, 8) + " (0x70 debug heap bits clear)"));
        } else {
            out.push_back(make_result(
                "DBG-04",
                "PEB",
                "PEB.NtGlobalFlag",
                Status::INFO,
                "unreadable",
                "Unable to read PEB+0xBC"));
        }
    }

    // 5. DBG-05: ProcessHeap Flags & ForceFlags (x64 PEB+0x30 -> Heap+0x70 / +0x74)
    {
        const auto* heap_ptr_loc = reinterpret_cast<const uintptr_t*>(peb_addr + 0x30);
        if (peb_addr != 0 && is_readable_memory(heap_ptr_loc, sizeof(uintptr_t))) {
            const uintptr_t heap_addr = *heap_ptr_loc;
            const auto* flags_ptr = reinterpret_cast<const uint32_t*>(heap_addr + 0x70);
            const auto* force_ptr = reinterpret_cast<const uint32_t*>(heap_addr + 0x74);
            if (heap_addr != 0 &&
                is_readable_memory(flags_ptr, sizeof(uint32_t)) &&
                is_readable_memory(force_ptr, sizeof(uint32_t))) {
                const uint32_t heap_flags = *flags_ptr;
                const uint32_t force_flags = *force_ptr;
                constexpr uint32_t kHeapGrowable = 0x00000002U;
                const bool suspicious = (force_flags != 0) || ((heap_flags & ~kHeapGrowable) != 0);
                out.push_back(make_result(
                    "DBG-05",
                    "Heap",
                    "ProcessHeap.Flags/ForceFlags",
                    suspicious ? Status::DETECTED : Status::CLEAR,
                    "Flags=" + format_hex(heap_flags, 8) + ",ForceFlags=" + format_hex(force_flags, 8),
                    suspicious
                        ? "ProcessHeap has debug/extra heap flags (Flags=" + format_hex(heap_flags, 8) +
                              ", ForceFlags=" + format_hex(force_flags, 8) + ")"
                        : "ProcessHeap clean (Flags=" + format_hex(heap_flags, 8) +
                              ", ForceFlags=" + format_hex(force_flags, 8) + ")"));
            } else {
                out.push_back(make_result(
                    "DBG-05",
                    "Heap",
                    "ProcessHeap.Flags/ForceFlags",
                    Status::INFO,
                    "unreadable",
                    "ProcessHeap header fields not readable"));
            }
        } else {
            out.push_back(make_result(
                "DBG-05",
                "Heap",
                "ProcessHeap.Flags/ForceFlags",
                Status::INFO,
                "unreadable",
                "Unable to read PEB->ProcessHeap"));
        }
    }

    // 6. DBG-06: NtQueryInformationProcess(ProcessDebugPort = 0x07)
    {
        if (!nt_query_info) {
            out.push_back(make_result(
                "DBG-06", "Native-API", "NtQIP(ProcessDebugPort)", Status::INFO,
                "unresolved", "Failed to resolve ntdll!NtQueryInformationProcess"));
        } else {
            ULONG_PTR debug_port = 0;
            ULONG ret_len = 0;
            const NTSTATUS st = nt_query_info(
                GetCurrentProcess(), kProcessDebugPort, &debug_port, sizeof(debug_port), &ret_len);
            if (st == kStatusSuccess) {
                const bool active = (debug_port != 0);
                out.push_back(make_result(
                    "DBG-06",
                    "Native-API",
                    "NtQIP(ProcessDebugPort)",
                    active ? Status::DETECTED : Status::CLEAR,
                    "status=" + format_hex(static_cast<uint32_t>(st), 8) + ",port=" + format_hex(debug_port),
                    active ? "ProcessDebugPort is non-zero (" + format_hex(debug_port) + ")"
                           : "ProcessDebugPort is 0 (no user-mode debug port attached)"));
            } else {
                out.push_back(make_result(
                    "DBG-06",
                    "Native-API",
                    "NtQIP(ProcessDebugPort)",
                    Status::INFO,
                    "status=" + format_hex(static_cast<uint32_t>(st), 8),
                    "NtQueryInformationProcess(ProcessDebugPort) returned " +
                        format_hex(static_cast<uint32_t>(st), 8)));
            }
        }
    }

    // 7. DBG-07: NtQueryInformationProcess(ProcessDebugObjectHandle = 0x1E)
    {
        if (!nt_query_info) {
            out.push_back(make_result(
                "DBG-07", "Native-API", "NtQIP(ProcessDebugObjectHandle)", Status::INFO,
                "unresolved", "Failed to resolve ntdll!NtQueryInformationProcess"));
        } else {
            HANDLE debug_obj = nullptr;
            ULONG ret_len = 0;
            const NTSTATUS st = nt_query_info(
                GetCurrentProcess(), kProcessDebugObjectHandle, &debug_obj, sizeof(debug_obj), &ret_len);
            if (st == kStatusSuccess && debug_obj != nullptr) {
                const auto handle_val = reinterpret_cast<uintptr_t>(debug_obj);
                CloseHandle(debug_obj);
                out.push_back(make_result(
                    "DBG-07",
                    "Native-API",
                    "NtQIP(ProcessDebugObjectHandle)",
                    Status::DETECTED,
                    "status=0x00000000,handle=" + format_hex(handle_val),
                    "Kernel Debug Object handle returned (" + format_hex(handle_val) + ")"));
            } else if (st == kStatusPortNotSet) {
                out.push_back(make_result(
                    "DBG-07",
                    "Native-API",
                    "NtQIP(ProcessDebugObjectHandle)",
                    Status::CLEAR,
                    "status=0xC0000353",
                    "Returned STATUS_PORT_NOT_SET (0xC0000353; no debug object attached)"));
            } else {
                out.push_back(make_result(
                    "DBG-07",
                    "Native-API",
                    "NtQIP(ProcessDebugObjectHandle)",
                    Status::INFO,
                    "status=" + format_hex(static_cast<uint32_t>(st), 8),
                    "Returned NTSTATUS " + format_hex(static_cast<uint32_t>(st), 8)));
            }
        }
    }

    // 8. DBG-08: NtQueryInformationProcess(ProcessDebugFlags = 0x1F)
    {
        if (!nt_query_info) {
            out.push_back(make_result(
                "DBG-08", "Native-API", "NtQIP(ProcessDebugFlags)", Status::INFO,
                "unresolved", "Failed to resolve ntdll!NtQueryInformationProcess"));
        } else {
            DWORD no_debug_inherit = 1;
            ULONG ret_len = 0;
            const NTSTATUS st = nt_query_info(
                GetCurrentProcess(), kProcessDebugFlags, &no_debug_inherit, sizeof(no_debug_inherit), &ret_len);
            if (st == kStatusSuccess) {
                const bool debugged = (no_debug_inherit == 0);
                out.push_back(make_result(
                    "DBG-08",
                    "Native-API",
                    "NtQIP(ProcessDebugFlags)",
                    debugged ? Status::DETECTED : Status::CLEAR,
                    "status=0x00000000,NoDebugInherit=" + std::to_string(no_debug_inherit),
                    debugged ? "NoDebugInherit is 0 (process is being debugged)"
                             : "NoDebugInherit is " + std::to_string(no_debug_inherit) + " (normal non-debugged state)"));
            } else {
                out.push_back(make_result(
                    "DBG-08",
                    "Native-API",
                    "NtQIP(ProcessDebugFlags)",
                    Status::INFO,
                    "status=" + format_hex(static_cast<uint32_t>(st), 8),
                    "Returned NTSTATUS " + format_hex(static_cast<uint32_t>(st), 8)));
            }
        }
    }

    // 9. DBG-09: Hardware Debug Registers DR0-DR7
    {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(GetCurrentThread(), &ctx)) {
            const DWORD err = GetLastError();
            out.push_back(make_result(
                "DBG-09",
                "CPU-Context",
                "DebugRegisters(DR0-DR7)",
                Status::INFO,
                "error=" + std::to_string(err),
                "GetThreadContext(CONTEXT_DEBUG_REGISTERS) failed (err=" + std::to_string(err) + ")"));
        } else {
            // Check DR0-DR3 address registers and DR7 local/global enable bits (L0..G3 = bits 0..7).
            // Note: DR7 bit 10 (0x400) is an architectural reserved-1 bit and DR6 has fixed bits;
            // we inspect DR0-DR3 != 0 or (DR7 & 0xFF) != 0 to avoid false positives.
            const bool addr_set = (ctx.Dr0 != 0) || (ctx.Dr1 != 0) || (ctx.Dr2 != 0) || (ctx.Dr3 != 0);
            const bool dr7_enabled = (ctx.Dr7 & 0xFFULL) != 0;
            const bool active = addr_set || dr7_enabled;

            std::ostringstream raw;
            raw << "DR0=" << format_hex(ctx.Dr0)
                << ",DR1=" << format_hex(ctx.Dr1)
                << ",DR2=" << format_hex(ctx.Dr2)
                << ",DR3=" << format_hex(ctx.Dr3)
                << ",DR6=" << format_hex(ctx.Dr6)
                << ",DR7=" << format_hex(ctx.Dr7);

            out.push_back(make_result(
                "DBG-09",
                "CPU-Context",
                "DebugRegisters(DR0-DR7)",
                active ? Status::DETECTED : Status::CLEAR,
                raw.str(),
                active ? "Active hardware breakpoint registers detected (" + raw.str() + ")"
                       : "DR0-DR3 are zero and DR7 enable bits (0..7) are clear (DR7=" + format_hex(ctx.Dr7) + ")"));
        }
    }

    // 10. DBG-10: KUSER_SHARED_DATA->KdDebuggerEnabled (0x7FFE0000 + 0x2D4)
    {
        constexpr uintptr_t kSharedUserDataKdOffset = 0x7FFE02D4ULL;
        const auto* kd_ptr = reinterpret_cast<const volatile uint8_t*>(kSharedUserDataKdOffset);
        if (is_readable_memory(reinterpret_cast<const void*>(kSharedUserDataKdOffset), sizeof(uint8_t))) {
            const uint8_t kd_byte = *kd_ptr;
            const bool kd_enabled = (kd_byte & 0x01U) != 0;
            const bool kd_not_present = (kd_byte & 0x02U) != 0;
            out.push_back(make_result(
                "DBG-10",
                "Kernel-State",
                "SharedUserData.KdDebuggerEnabled",
                kd_enabled ? Status::DETECTED : Status::CLEAR,
                format_hex(kd_byte, 2),
                kd_enabled
                    ? "Kernel debugging enabled (0x7FFE02D4=" + format_hex(kd_byte, 2) +
                          ", KdDebuggerNotPresent=" + std::string(kd_not_present ? "1" : "0") + ")"
                    : "Kernel debugging disabled (0x7FFE02D4=" + format_hex(kd_byte, 2) + ")"));
        } else {
            out.push_back(make_result(
                "DBG-10",
                "Kernel-State",
                "SharedUserData.KdDebuggerEnabled",
                Status::INFO,
                "unreadable",
                "KUSER_SHARED_DATA+0x2D4 not readable"));
        }
    }

    // 11. DBG-11: CreateToolhelp32Snapshot Common Debugger Process Enumeration
    // Also collect parent PID/image mapping from the same snapshot.
    uint32_t snapshot_parent_pid = 0;
    std::string snapshot_parent_name;
    {
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            out.push_back(make_result(
                "DBG-11",
                "Process-Enum",
                "Toolhelp32.DebuggerProcesses",
                Status::INFO,
                "error=" + std::to_string(err),
                "CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed (err=" + std::to_string(err) + ")"));
        } else {
            struct ProcEntry {
                uint32_t pid = 0;
                uint32_t ppid = 0;
                std::string name;
            };
            std::vector<ProcEntry> procs;
            std::vector<std::string> debugger_hits;
            std::vector<std::string> monitor_hits;

            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hSnap, &pe)) {
                do {
                    const std::string exe_name = wide_to_utf8(pe.szExeFile);
                    const std::string lower_exe = to_lower_ascii(exe_name);
                    procs.push_back(ProcEntry{pe.th32ProcessID, pe.th32ParentProcessID, exe_name});

                    if (pe.th32ProcessID == meta.current_pid) {
                        snapshot_parent_pid = pe.th32ParentProcessID;
                    }
                    if (is_known_debugger_process_name(lower_exe)) {
                        debugger_hits.push_back(exe_name + " (PID " + std::to_string(pe.th32ProcessID) + ")");
                    } else if (is_known_monitor_process_name(lower_exe)) {
                        monitor_hits.push_back(exe_name + " (PID " + std::to_string(pe.th32ProcessID) + ")");
                    }
                } while (Process32NextW(hSnap, &pe));
            }
            CloseHandle(hSnap);

            for (const auto& p : procs) {
                if (snapshot_parent_pid != 0 && p.pid == snapshot_parent_pid) {
                    snapshot_parent_name = p.name;
                    break;
                }
            }

            if (!debugger_hits.empty()) {
                std::ostringstream oss;
                oss << "Matched " << debugger_hits.size() << " debugger process(es): ";
                for (size_t i = 0; i < debugger_hits.size(); ++i) {
                    if (i > 0) oss << ", ";
                    oss << debugger_hits[i];
                }
                out.push_back(make_result(
                    "DBG-11",
                    "Process-Enum",
                    "Toolhelp32.DebuggerProcesses",
                    Status::DETECTED,
                    "procs=" + std::to_string(procs.size()) + ",debuggers=" + std::to_string(debugger_hits.size()),
                    oss.str()));
            } else if (!monitor_hits.empty()) {
                std::ostringstream oss;
                oss << "No debuggers; found " << monitor_hits.size() << " analysis/monitor tool(s): ";
                for (size_t i = 0; i < monitor_hits.size(); ++i) {
                    if (i > 0) oss << ", ";
                    oss << monitor_hits[i];
                }
                out.push_back(make_result(
                    "DBG-11",
                    "Process-Enum",
                    "Toolhelp32.DebuggerProcesses",
                    Status::WARNING,
                    "procs=" + std::to_string(procs.size()) + ",monitors=" + std::to_string(monitor_hits.size()),
                    oss.str()));
            } else {
                out.push_back(make_result(
                    "DBG-11",
                    "Process-Enum",
                    "Toolhelp32.DebuggerProcesses",
                    Status::CLEAR,
                    "procs=" + std::to_string(procs.size()) + ",hits=0",
                    "Scanned " + std::to_string(procs.size()) + " running processes; 0 debugger/monitor matches"));
            }
        }
    }

    // 12. DBG-12: EnumWindows Common Debugger Window Title/Class Check
    {
        WindowScanState scan{};
        scan.self_pid = meta.current_pid;
        EnumWindows(enum_windows_callback, reinterpret_cast<LPARAM>(&scan));

        if (!scan.debugger_hits.empty()) {
            std::ostringstream oss;
            oss << "Matched " << scan.debugger_hits.size() << " debugger window(s): ";
            const size_t limit = std::min<size_t>(scan.debugger_hits.size(), 5);
            for (size_t i = 0; i < limit; ++i) {
                if (i > 0) oss << "; ";
                oss << scan.debugger_hits[i];
            }
            out.push_back(make_result(
                "DBG-12",
                "GUI-Enum",
                "EnumWindows.DebuggerWindows",
                Status::DETECTED,
                "windows=" + std::to_string(scan.inspected_windows) + ",hits=" + std::to_string(scan.debugger_hits.size()),
                oss.str()));
        } else {
            out.push_back(make_result(
                "DBG-12",
                "GUI-Enum",
                "EnumWindows.DebuggerWindows",
                Status::CLEAR,
                "windows=" + std::to_string(scan.inspected_windows) + ",hits=0",
                "Inspected " + std::to_string(scan.inspected_windows) + " top-level windows; 0 debugger class/title matches"));
        }
    }

    // 13. DBG-13: Parent Process Ancestry Lookup
    {
        uint32_t nt_ppid = 0;
        if (nt_query_info) {
            ProcessBasicInfo pbi{};
            ULONG ret_len = 0;
            if (nt_query_info(GetCurrentProcess(), kProcessBasicInformation, &pbi, sizeof(pbi), &ret_len) == kStatusSuccess) {
                nt_ppid = static_cast<uint32_t>(pbi.inherited_from_unique_process_id);
            }
        }

        meta.parent_pid = (nt_ppid != 0) ? nt_ppid : snapshot_parent_pid;
        meta.parent_path = query_process_path_by_pid(meta.parent_pid);
        if (!snapshot_parent_name.empty()) {
            meta.parent_image = snapshot_parent_name;
        } else if (!meta.parent_path.empty()) {
            const size_t slash = meta.parent_path.find_last_of("\\/");
            meta.parent_image = (slash != std::string::npos) ? meta.parent_path.substr(slash + 1) : meta.parent_path;
        } else {
            meta.parent_image = "unknown";
        }

        const std::string lower_parent = to_lower_ascii(meta.parent_image);
        const bool parent_is_debugger = is_known_debugger_process_name(lower_parent);

        static const std::unordered_set<std::string> kExpectedLaunchers = {
            "explorer.exe",
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "windowsterminal.exe",
            "conhost.exe",
            "services.exe",
            "sshd.exe",
            "python.exe",
            "python3.exe",
            "code.exe"
        };
        const bool standard_launcher = kExpectedLaunchers.find(lower_parent) != kExpectedLaunchers.end();

        Status st = Status::INFO;
        std::string detail = "Parent process: " + meta.parent_image + " (PID " + std::to_string(meta.parent_pid) + ")";
        if (parent_is_debugger) {
            st = Status::DETECTED;
            detail = "Launched directly by known debugger: " + meta.parent_image + " (PID " + std::to_string(meta.parent_pid) + ")";
        } else if (standard_launcher) {
            st = Status::CLEAR;
            detail = "Standard launcher parent: " + meta.parent_image + " (PID " + std::to_string(meta.parent_pid) + ")";
        }

        out.push_back(make_result(
            "DBG-13",
            "Process-Ancestry",
            "ParentProcess.Lookup",
            st,
            "ppid=" + std::to_string(meta.parent_pid) + ",image=" + meta.parent_image,
            detail));
    }
}

} // namespace dbgaudit
