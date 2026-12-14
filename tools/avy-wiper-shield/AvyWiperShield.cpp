// AvyWiperShield.dll v2.0 - Defensive Real-Time Anti-Wiper, Anti-Exfil & Safe-Debug Hook Engine
// Designed for AvyVM (Windows 10 x64) to safely analyze wiper-protected & VMProtect-packed malware.
// Features:
//  - Smart Raw-Disk Shield: allows read-only serial/HWID queries while blocking ALL write/wipe/destructive IOCTLs
//  - Anti-Shutdown / Anti-BSOD: NtShutdownSystem, NtRaiseHardError, ExitWindowsEx, InitiateSystemShutdownEx, shutdown.exe
//  - Anti-Self-Destruct: blocks NtSetInformationFile EOF=0 / delete disposition on .exe/.dll
//  - Full Plaintext HTTPS Telemetry + Exfil Blocking across WinHTTP, WinINet, AND Schannel (libcurl)
//  - Anti-Anti-Debug Stealth (AVY_STEALTH=1): VMP-CRC safe (ZERO target image bytes modified)
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <windows.h>
#include <winternl.h>
#include <winhttp.h>
#include <wininet.h>
#include <security.h>
#include <intrin.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <string>
#include <map>
#include <set>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

CRITICAL_SECTION g_logCs;
CRITICAL_SECTION g_netCs;
CRITICAL_SECTION g_diskCs;
HANDLE g_logFile = INVALID_HANDLE_VALUE;
std::wstring g_capDir = L"C:\\Users\\Alex\\Desktop\\ai work\\shield_captures";
bool g_stealth = false;
bool g_traceIpc = false;
bool g_freezeTime = false;
LONG g_capSeq = 0;
CRITICAL_SECTION g_timeCs;
ULONGLONG g_lastRealTick = 0;
ULONGLONG g_virtTick = 0;
LONGLONG g_lastRealQpc = 0;
LONGLONG g_virtQpc = 0;
LONGLONG g_qpcFreq = 10000000;
BYTE* g_trampBase = nullptr;
size_t g_trampOff = 0;
std::set<HANDLE> g_diskHandles;

typedef VOID (WINAPI* PFN_OutputDebugStringA)(LPCSTR);
typedef VOID (WINAPI* PFN_OutputDebugStringW)(LPCWSTR);
typedef HMODULE (WINAPI* PFN_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);
typedef NTSTATUS (NTAPI* PFN_NtOpenSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI* PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI* PFN_NtOpenMutant)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI* PFN_NtCreateMutant)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, BOOLEAN);
typedef NTSTATUS (NTAPI* PFN_NtGetContextThread)(HANDLE, PCONTEXT);
typedef ULONGLONG (WINAPI* PFN_GetTickCount64)();
typedef BOOL (NTAPI* PFN_RtlQueryPerformanceCounter)(PLARGE_INTEGER);

PFN_OutputDebugStringA o_OutputDebugStringA = nullptr;
PFN_OutputDebugStringW o_OutputDebugStringW = nullptr;
PFN_LoadLibraryExW o_LoadLibraryExW = nullptr;
PFN_NtOpenSection o_NtOpenSection = nullptr;
PFN_NtCreateSection o_NtCreateSection = nullptr;
PFN_NtOpenMutant o_NtOpenMutant = nullptr;
PFN_NtCreateMutant o_NtCreateMutant = nullptr;
PFN_NtGetContextThread o_NtGetContextThread = nullptr;
PFN_GetTickCount64 o_GetTickCount64 = nullptr;
PFN_RtlQueryPerformanceCounter o_RtlQueryPerformanceCounter = nullptr;

void EnsureDir(const std::wstring& dir) {
    CreateDirectoryW(dir.c_str(), nullptr);
}

void LogLine(const char* fmt, ...) {
    static thread_local bool t_inLog = false;
    if (t_inLog) return;
    t_inLog = true;
    EnterCriticalSection(&g_logCs);
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[4096];
    int n = _snprintf_s(buf, sizeof(buf), _TRUNCATE, "[%02u:%02u:%02u.%03u][PID:%lu] ",
                        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentProcessId());
    va_list ap;
    va_start(ap, fmt);
    int m = _vsnprintf_s(buf + n, sizeof(buf) - n - 3, _TRUNCATE, fmt, ap);
    va_end(ap);
    if (m < 0) m = (int)strlen(buf + n);
    size_t len = (size_t)n + (size_t)m;
    buf[len++] = '\r';
    buf[len++] = '\n';
    buf[len] = '\0';

    if (g_logFile != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(g_logFile, buf, (DWORD)len, &w, nullptr);
        FlushFileBuffers(g_logFile);
    }
    if (o_OutputDebugStringA) o_OutputDebugStringA(buf);
    else OutputDebugStringA(buf);
    LeaveCriticalSection(&g_logCs);
    t_inLog = false;
}

std::string WideToUtf8(const wchar_t* ws, int wlen = -1) {
    if (!ws) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws, wlen, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string out(needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, wlen, &out[0], needed, nullptr, nullptr);
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::string ToLowerA(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return s;
}

bool ContainsI(const std::string& hay, const char* needle) {
    return ToLowerA(hay).find(ToLowerA(needle)) != std::string::npos;
}

bool IsDangerousDiskPath(const std::string& path) {
    std::string p = ToLowerA(path);
    if (p.find("physicaldrive") != std::string::npos) return true;
    if (p.find("\\device\\harddisk") != std::string::npos) return true;
    if (p == "\\\\.\\c:" || p == "\\??\\c:" || p == "\\global??\\c:") return true;
    if (p == "\\\\.\\d:" || p == "\\??\\d:" || p == "\\global??\\d:") return true;
    if (p.find("bootsect") != std::string::npos) return true;
    return false;
}

bool HasWriteAccess(DWORD access) {
    const DWORD kWriteMask =
        GENERIC_WRITE | GENERIC_ALL |
        FILE_WRITE_DATA | FILE_APPEND_DATA |
        DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED;
    return (access & kWriteMask) != 0;
}

bool IsDestructiveDiskIoctl(ULONG ioctl) {
    switch (ioctl) {
        case 0x00090018: // FSCTL_LOCK_VOLUME
        case 0x00090020: // FSCTL_DISMOUNT_VOLUME
        case 0x0007C010: // IOCTL_DISK_SET_DRIVE_LAYOUT
        case 0x0007C054: // IOCTL_DISK_SET_DRIVE_LAYOUT_EX
        case 0x0007C058: // IOCTL_DISK_CREATE_DISK
        case 0x0007C100: // IOCTL_DISK_DELETE_DRIVE_LAYOUT
        case 0x0007C018: // IOCTL_DISK_FORMAT_TRACKS
        case 0x0007C02C: // IOCTL_DISK_FORMAT_TRACKS_EX
        case 0x0004D004: // IOCTL_SCSI_PASS_THROUGH
        case 0x0004D014: // IOCTL_SCSI_PASS_THROUGH_DIRECT
            return true;
        default:
            return false;
    }
}

bool IsDangerousCommand(const std::string& cmd) {
    std::string c = ToLowerA(cmd);
    if (c.find("shutdown") != std::string::npos) return true;
    if (c.find("shexitwindowsex") != std::string::npos) return true;
    if (c.find("bcdedit") != std::string::npos) return true;
    if (c.find("vssadmin") != std::string::npos) return true;
    if (c.find("diskpart") != std::string::npos) return true;
    if (c.find("wbadmin") != std::string::npos) return true;
    if (c.find("cipher /w") != std::string::npos) return true;
    return false;
}

bool IsExfilTarget(const std::string& host, const std::string& path) {
    if (ContainsI(host, "api.telegram.org")) return true;
    if (ContainsI(path, "/sendphoto") || ContainsI(path, "/sendmessage") || ContainsI(path, "/senddocument")) return true;
    if (ContainsI(host, "geekfiles.to") && ContainsI(path, "/ban/ban.php")) return true;
    return false;
}

bool IsExfilPlaintextHttp(const std::string& data) {
    if (ContainsI(data, "api.telegram.org")) return true;
    if (ContainsI(data, "/sendphoto") || ContainsI(data, "/sendmessage") || ContainsI(data, "/senddocument")) return true;
    if (ContainsI(data, "/ban/ban.php") && ContainsI(data, "geekfiles.to")) return true;
    return false;
}

bool IsBlacklistedTitle(const std::string& title) {
    static const char* kBad[] = {
        "avyhook", "x64dbg", "x32dbg", "windbg", "ollydbg", "ida", "ghidra",
        "process hacker", "procmon", "http debugger", "hyperdbg", "dnspy",
        "cheat engine", "cheatengine", "[elevated]", "- pid:", "- thread:", "- module:",
        "dexzunpacker", "hiddenpacker"
    };
    std::string low = ToLowerA(title);
    for (const char* b : kBad) {
        if (low.find(b) != std::string::npos) return true;
    }
    return false;
}

std::string PreviewText(const void* data, size_t len, size_t maxOut = 320) {
    if (!data || len == 0) return "";
    const unsigned char* p = (const unsigned char*)data;
    std::string out;
    size_t lim = (len < maxOut) ? len : maxOut;
    for (size_t i = 0; i < lim; i++) {
        unsigned char c = p[i];
        if (c >= 32 && c <= 126) out.push_back((char)c);
        else if (c == '\r' || c == '\n' || c == '\t') out.push_back(' ');
        else out.push_back('.');
    }
    return out;
}

void SaveCapture(const std::string& tag, const void* data, size_t len) {
    if (!data || len == 0) return;
    EnsureDir(g_capDir);
    LONG seq = InterlockedIncrement(&g_capSeq);
    std::string safeTag;
    for (char c : tag) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
            safeTag.push_back(c);
        else safeTag.push_back('_');
    }
    if (safeTag.size() > 48) safeTag.resize(48);
    wchar_t fname[512];
    swprintf_s(fname, L"%s\\%04ld_%S.bin", g_capDir.c_str(), seq, safeTag.c_str());
    HANDLE h = CreateFileW(fname, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, (DWORD)len, &w, nullptr);
        CloseHandle(h);
    }
}

void TrackDiskHandle(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return;
    EnterCriticalSection(&g_diskCs);
    g_diskHandles.insert(h);
    LeaveCriticalSection(&g_diskCs);
}

bool IsTrackedDiskHandle(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    EnterCriticalSection(&g_diskCs);
    bool found = (g_diskHandles.find(h) != g_diskHandles.end());
    LeaveCriticalSection(&g_diskCs);
    return found;
}

// ---------- Exact x64 Trampoline Hooker ----------
bool InstallHookExact(void* target, void* detour, size_t copyLen, void** outOrig, const char* name) {
    if (!target || copyLen < 14 || copyLen > 32) return false;
    if (!g_trampBase) {
        g_trampBase = (BYTE*)VirtualAlloc(nullptr, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_trampBase) return false;
    }
    BYTE* tramp = g_trampBase + g_trampOff;
    g_trampOff += 64;

    memcpy(tramp, target, copyLen);
    tramp[copyLen + 0] = 0xFF;
    tramp[copyLen + 1] = 0x25;
    *(uint32_t*)(tramp + copyLen + 2) = 0;
    *(uint64_t*)(tramp + copyLen + 6) = (uint64_t)((BYTE*)target + copyLen);

    DWORD oldProt = 0;
    if (!VirtualProtect(target, copyLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
        LogLine("[HOOK-FAIL] VirtualProtect failed for %s err=%lu", name, GetLastError());
        return false;
    }
    BYTE patch[32];
    memset(patch, 0x90, copyLen);
    patch[0] = 0xFF;
    patch[1] = 0x25;
    *(uint32_t*)(patch + 2) = 0;
    *(uint64_t*)(patch + 6) = (uint64_t)detour;
    memcpy(target, patch, copyLen);
    VirtualProtect(target, copyLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), target, copyLen);

    *outOrig = tramp;
    return true;
}

// Specialized trampoline for Win10 21H2 sspicli!EncryptMessage / DecryptMessage:
//   00: 40 53 55 56 57          (push rbx/rbp/rsi/rdi)
//   05: 48 83 EC 58             (sub rsp, 58h)
//   09: 48 8B 05 xx xx xx xx    (mov rax, [rip+disp32]  <- relocated cleanly!)
bool InstallSspiHook(void* target, void* detour, void** outOrig, const char* name) {
    BYTE* fn = (BYTE*)target;
    if (!fn) return false;
    if (!(fn[0] == 0x40 && fn[1] == 0x53 && fn[5] == 0x48 && fn[6] == 0x83 && fn[7] == 0xEC &&
          fn[9] == 0x48 && fn[10] == 0x8B && fn[11] == 0x05)) {
        LogLine("[HOOK-SKIP] Unexpected SSPI prologue for %s", name);
        return false;
    }
    if (!g_trampBase) {
        g_trampBase = (BYTE*)VirtualAlloc(nullptr, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_trampBase) return false;
    }
    BYTE* tramp = g_trampBase + g_trampOff;
    g_trampOff += 64;

    int32_t disp = *(int32_t*)(fn + 12);
    uint64_t absCookieAddr = (uint64_t)(fn + 16) + (int64_t)disp;

    size_t pos = 0;
    memcpy(tramp + pos, fn, 9); pos += 9;
    // mov rax, absCookieAddr (48 B8 <8 bytes>)
    tramp[pos++] = 0x48; tramp[pos++] = 0xB8;
    *(uint64_t*)(tramp + pos) = absCookieAddr; pos += 8;
    // mov rax, [rax] (48 8B 00)
    tramp[pos++] = 0x48; tramp[pos++] = 0x8B; tramp[pos++] = 0x00;
    // jmp fn + 16
    tramp[pos++] = 0xFF; tramp[pos++] = 0x25;
    *(uint32_t*)(tramp + pos) = 0; pos += 4;
    *(uint64_t*)(tramp + pos) = (uint64_t)(fn + 16); pos += 8;

    DWORD oldProt = 0;
    if (!VirtualProtect(fn, 16, PAGE_EXECUTE_READWRITE, &oldProt)) return false;
    BYTE patch[16];
    memset(patch, 0x90, 16);
    patch[0] = 0xFF; patch[1] = 0x25;
    *(uint32_t*)(patch + 2) = 0;
    *(uint64_t*)(patch + 6) = (uint64_t)detour;
    memcpy(fn, patch, 16);
    VirtualProtect(fn, 16, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), fn, 16);

    *outOrig = tramp;
    return true;
}

bool HookNtSyscall(HMODULE ntdll, const char* name, void* detour, void** outOrig) {
    BYTE* fn = (BYTE*)GetProcAddress(ntdll, name);
    if (!fn) return false;
    if (fn[0] != 0x4C || fn[1] != 0x8B || fn[2] != 0xD1 || fn[3] != 0xB8) {
        LogLine("[HOOK-SKIP] Unexpected ntdll stub for %s (%02X %02X %02X %02X)", name, fn[0], fn[1], fn[2], fn[3]);
        return false;
    }
    return InstallHookExact(fn, detour, 16, outOrig, name);
}

// ---------- Hooked Function Typedefs & Originals ----------
typedef NTSTATUS (NTAPI* PFN_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI* PFN_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI* PFN_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI* PFN_NtShutdownSystem)(ULONG);
typedef NTSTATUS (NTAPI* PFN_NtRaiseHardError)(NTSTATUS, ULONG, ULONG, PULONG_PTR, ULONG, PULONG);
typedef NTSTATUS (NTAPI* PFN_NtSetInformationFile)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI* PFN_NtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI* PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI* PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef HANDLE (WINAPI* PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE (WINAPI* PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI* PFN_CreateProcessInternalW)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION, PHANDLE);
typedef BOOL (WINAPI* PFN_ExitWindowsEx)(UINT, DWORD);
typedef BOOL (WINAPI* PFN_InitiateSystemShutdownExW)(LPWSTR, LPWSTR, DWORD, BOOL, BOOL, DWORD);
typedef BOOL (WINAPI* PFN_InitiateSystemShutdownExA)(LPSTR, LPSTR, DWORD, BOOL, BOOL, DWORD);
typedef int (WINAPI* PFN_GetWindowTextW)(HWND, LPWSTR, int);
typedef int (WINAPI* PFN_GetWindowTextA)(HWND, LPSTR, int);

typedef HINTERNET (WINAPI* PFN_WinHttpConnect)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
typedef HINTERNET (WINAPI* PFN_WinHttpOpenRequest)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
typedef BOOL (WINAPI* PFN_WinHttpSendRequest)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI* PFN_WinHttpWriteData)(HINTERNET, LPCVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI* PFN_WinHttpReadData)(HINTERNET, LPVOID, DWORD, LPDWORD);

typedef HINTERNET (WINAPI* PFN_InternetConnectW)(HINTERNET, LPCWSTR, INTERNET_PORT, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI* PFN_InternetConnectA)(HINTERNET, LPCSTR, INTERNET_PORT, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI* PFN_HttpOpenRequestW)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI* PFN_HttpOpenRequestA)(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR*, DWORD, DWORD_PTR);
typedef BOOL (WINAPI* PFN_HttpSendRequestW)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI* PFN_HttpSendRequestA)(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI* PFN_InternetWriteFile)(HINTERNET, LPCVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI* PFN_InternetReadFile)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef HINTERNET (WINAPI* PFN_InternetOpenUrlW)(HINTERNET, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI* PFN_InternetOpenUrlA)(HINTERNET, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);

typedef SECURITY_STATUS (SEC_ENTRY* PFN_EncryptMessage)(PCtxtHandle, unsigned long, PSecBufferDesc, unsigned long);
typedef SECURITY_STATUS (SEC_ENTRY* PFN_DecryptMessage)(PCtxtHandle, PSecBufferDesc, unsigned long, unsigned long*);

PFN_NtCreateFile o_NtCreateFile = nullptr;
PFN_NtWriteFile o_NtWriteFile = nullptr;
PFN_NtDeviceIoControlFile o_NtDeviceIoControlFile = nullptr;
PFN_NtShutdownSystem o_NtShutdownSystem = nullptr;
PFN_NtRaiseHardError o_NtRaiseHardError = nullptr;
PFN_NtSetInformationFile o_NtSetInformationFile = nullptr;
PFN_NtSetInformationThread o_NtSetInformationThread = nullptr;
PFN_NtQueryInformationProcess o_NtQueryInformationProcess = nullptr;
PFN_NtQuerySystemInformation o_NtQuerySystemInformation = nullptr;
PFN_CreateFileW o_CreateFileW = nullptr;
PFN_CreateFileA o_CreateFileA = nullptr;
PFN_CreateProcessInternalW o_CreateProcessInternalW = nullptr;
PFN_ExitWindowsEx o_ExitWindowsEx = nullptr;
PFN_InitiateSystemShutdownExW o_InitiateSystemShutdownExW = nullptr;
PFN_InitiateSystemShutdownExA o_InitiateSystemShutdownExA = nullptr;
PFN_GetWindowTextW o_GetWindowTextW = nullptr;
PFN_GetWindowTextA o_GetWindowTextA = nullptr;

PFN_WinHttpConnect o_WinHttpConnect = nullptr;
PFN_WinHttpOpenRequest o_WinHttpOpenRequest = nullptr;
PFN_WinHttpSendRequest o_WinHttpSendRequest = nullptr;
PFN_WinHttpWriteData o_WinHttpWriteData = nullptr;
PFN_WinHttpReadData o_WinHttpReadData = nullptr;

PFN_InternetConnectW o_InternetConnectW = nullptr;
PFN_InternetConnectA o_InternetConnectA = nullptr;
PFN_HttpOpenRequestW o_HttpOpenRequestW = nullptr;
PFN_HttpOpenRequestA o_HttpOpenRequestA = nullptr;
PFN_HttpSendRequestW o_HttpSendRequestW = nullptr;
PFN_HttpSendRequestA o_HttpSendRequestA = nullptr;
PFN_InternetWriteFile o_InternetWriteFile = nullptr;
PFN_InternetReadFile o_InternetReadFile = nullptr;
PFN_InternetOpenUrlW o_InternetOpenUrlW = nullptr;
PFN_InternetOpenUrlA o_InternetOpenUrlA = nullptr;

PFN_EncryptMessage o_EncryptMessage = nullptr;
PFN_DecryptMessage o_DecryptMessage = nullptr;

struct NetCtx {
    std::string host;
    INTERNET_PORT port = 0;
    std::string verb;
    std::string path;
    std::string respAccum;
};
std::map<HINTERNET, NetCtx> g_netMap;

// ---------- Smart Anti-Wiper & Anti-Shutdown Detours ----------
NTSTATUS NTAPI hk_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjAttr,
                               PIO_STATUS_BLOCK IoStatus, PLARGE_INTEGER AllocSize, ULONG FileAttr,
                               ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpt, PVOID EaBuf, ULONG EaLen) {
    bool isDisk = false;
    std::string path;
    if (ObjAttr && ObjAttr->ObjectName && ObjAttr->ObjectName->Buffer && ObjAttr->ObjectName->Length > 0) {
        path = WideToUtf8(ObjAttr->ObjectName->Buffer, ObjAttr->ObjectName->Length / 2);
        isDisk = IsDangerousDiskPath(path);
        if (isDisk && HasWriteAccess(DesiredAccess)) {
            LogLine("[BLOCKED-WIPER] NtCreateFile WRITE blocked: path='%s' access=0x%08lX", path.c_str(), (unsigned long)DesiredAccess);
            if (FileHandle) *FileHandle = nullptr;
            return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
        }
        // Block self-truncation via FILE_SUPERSEDE (0), FILE_OVERWRITE (4), FILE_OVERWRITE_IF (5)
        if (!isDisk && (CreateDisp == 0 || CreateDisp == 4 || CreateDisp == 5)) {
            wchar_t selfPath[512] = {};
            GetModuleFileNameW(nullptr, selfPath, 511);
            std::string selfLow = ToLowerA(WideToUtf8(selfPath));
            size_t sl = selfLow.find_last_of("\\/");
            std::string selfBase = (sl != std::string::npos) ? selfLow.substr(sl + 1) : selfLow;
            if (!selfBase.empty() && ContainsI(path, selfBase.c_str())) {
                LogLine("[BLOCKED-SELFDESTRUCT] NtCreateFile(disp=%lu) blocked on self '%s'", CreateDisp, path.c_str());
                if (FileHandle) *FileHandle = nullptr;
                return (NTSTATUS)0xC0000022L;
            }
        }
    }
    NTSTATUS st = o_NtCreateFile(FileHandle, DesiredAccess, ObjAttr, IoStatus, AllocSize, FileAttr, ShareAccess, CreateDisp, CreateOpt, EaBuf, EaLen);
    if (isDisk) {
        if (st == 0 && FileHandle && *FileHandle) TrackDiskHandle(*FileHandle);
        LogLine("[DISK-READ] NtCreateFile path='%s' access=0x%08lX st=0x%08lX handle=0x%p",
                path.c_str(), (unsigned long)DesiredAccess, (unsigned long)st, (FileHandle ? *FileHandle : nullptr));
    }
    return st;
}

HANDLE WINAPI hk_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                             LPSECURITY_ATTRIBUTES lpSec, DWORD dwCreationDisp, DWORD dwFlags, HANDLE hTemplate) {
    bool isDisk = false;
    std::string path;
    if (lpFileName) {
        path = WideToUtf8(lpFileName);
        isDisk = IsDangerousDiskPath(path);
        if (isDisk && HasWriteAccess(dwDesiredAccess)) {
            LogLine("[BLOCKED-WIPER] CreateFileW WRITE blocked: path='%s' access=0x%08lX", path.c_str(), dwDesiredAccess);
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    // Block self-truncation via CREATE_ALWAYS (2) or TRUNCATE_EXISTING (5) on .exe/.dll
    if (!isDisk && (dwCreationDisp == CREATE_ALWAYS || dwCreationDisp == TRUNCATE_EXISTING) &&
        (ContainsI(path, ".exe") || ContainsI(path, ".dll"))) {
        wchar_t selfPath[512] = {};
        GetModuleFileNameW(nullptr, selfPath, 511);
        if (ToLowerA(path) == ToLowerA(WideToUtf8(selfPath))) {
            LogLine("[BLOCKED-SELFDESTRUCT] CreateFileW(disp=%lu) blocked on self '%s'", dwCreationDisp, path.c_str());
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    HANDLE h = o_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisp, dwFlags, hTemplate);
    if (isDisk) {
        if (h != INVALID_HANDLE_VALUE) TrackDiskHandle(h);
        LogLine("[DISK-READ] CreateFileW path='%s' access=0x%08lX handle=0x%p err=%lu",
                path.c_str(), dwDesiredAccess, h, (h == INVALID_HANDLE_VALUE ? GetLastError() : 0));
    }
    return h;
}

HANDLE WINAPI hk_CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                             LPSECURITY_ATTRIBUTES lpSec, DWORD dwCreationDisp, DWORD dwFlags, HANDLE hTemplate) {
    bool isDisk = false;
    if (lpFileName) {
        isDisk = IsDangerousDiskPath(lpFileName);
        if (isDisk && HasWriteAccess(dwDesiredAccess)) {
            LogLine("[BLOCKED-WIPER] CreateFileA WRITE blocked: path='%s' access=0x%08lX", lpFileName, dwDesiredAccess);
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    HANDLE h = o_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSec, dwCreationDisp, dwFlags, hTemplate);
    if (isDisk) {
        if (h != INVALID_HANDLE_VALUE) TrackDiskHandle(h);
        LogLine("[DISK-READ] CreateFileA path='%s' access=0x%08lX handle=0x%p err=%lu",
                lpFileName, dwDesiredAccess, h, (h == INVALID_HANDLE_VALUE ? GetLastError() : 0));
    }
    return h;
}

NTSTATUS NTAPI hk_NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcCtx,
                              PIO_STATUS_BLOCK IoStatus, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key) {
    if (IsTrackedDiskHandle(FileHandle)) {
        LogLine("[BLOCKED-WIPER] NtWriteFile blocked on raw disk handle=0x%p len=%lu!", FileHandle, Length);
        if (IoStatus) { IoStatus->Status = (NTSTATUS)0xC0000022L; IoStatus->Information = 0; }
        return (NTSTATUS)0xC0000022L;
    }
    return o_NtWriteFile(FileHandle, Event, ApcRoutine, ApcCtx, IoStatus, Buffer, Length, ByteOffset, Key);
}

NTSTATUS NTAPI hk_NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcCtx,
                                        PIO_STATUS_BLOCK IoStatus, ULONG IoControlCode, PVOID InBuf, ULONG InLen,
                                        PVOID OutBuf, ULONG OutLen) {
    if (IsTrackedDiskHandle(FileHandle) && IsDestructiveDiskIoctl(IoControlCode)) {
        LogLine("[BLOCKED-WIPER] NtDeviceIoControlFile destructive IOCTL=0x%08lX blocked on raw disk handle=0x%p!",
                IoControlCode, FileHandle);
        if (IoStatus) { IoStatus->Status = (NTSTATUS)0xC0000022L; IoStatus->Information = 0; }
        return (NTSTATUS)0xC0000022L;
    }
    return o_NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcCtx, IoStatus, IoControlCode, InBuf, InLen, OutBuf, OutLen);
}

NTSTATUS NTAPI hk_NtShutdownSystem(ULONG Action) {
    LogLine("[BLOCKED-SHUTDOWN] NtShutdownSystem(action=%lu) intercepted and neutralized!", Action);
    return (NTSTATUS)0xC0000061L;
}

NTSTATUS NTAPI hk_NtRaiseHardError(NTSTATUS ErrorStatus, ULONG NumParams, ULONG UnicodeMask,
                                   PULONG_PTR Params, ULONG ValidRespOpt, PULONG Response) {
    if (ValidRespOpt == 6 /* OptionShutdownSystem */) {
        LogLine("[BLOCKED-BSOD] NtRaiseHardError(status=0x%08lX, OptionShutdownSystem) neutralized!", (unsigned long)ErrorStatus);
        if (Response) *Response = 0;
        return 0;
    }
    return o_NtRaiseHardError(ErrorStatus, NumParams, UnicodeMask, Params, ValidRespOpt, Response);
}

BOOL WINAPI hk_ExitWindowsEx(UINT uFlags, DWORD dwReason) {
    LogLine("[BLOCKED-SHUTDOWN] ExitWindowsEx(flags=0x%X, reason=0x%lX) intercepted and neutralized!", uFlags, dwReason);
    return TRUE;
}

BOOL WINAPI hk_InitiateSystemShutdownExW(LPWSTR lpMachine, LPWSTR lpMsg, DWORD dwTimeout, BOOL bForce, BOOL bReboot, DWORD dwReason) {
    LogLine("[BLOCKED-SHUTDOWN] InitiateSystemShutdownExW(timeout=%lu, reboot=%d) neutralized!", dwTimeout, bReboot);
    return TRUE;
}

BOOL WINAPI hk_InitiateSystemShutdownExA(LPSTR lpMachine, LPSTR lpMsg, DWORD dwTimeout, BOOL bForce, BOOL bReboot, DWORD dwReason) {
    LogLine("[BLOCKED-SHUTDOWN] InitiateSystemShutdownExA(timeout=%lu, reboot=%d) neutralized!", dwTimeout, bReboot);
    return TRUE;
}

NTSTATUS NTAPI hk_NtSetInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatus, PVOID FileInfo, ULONG Len, ULONG FileInfoClass) {
    // 19 = FileAllocationInformation, 20 = FileEndOfFileInformation, 13 = FileDispositionInformation, 64 = FileDispositionInformationEx
    if ((FileInfoClass == 19 || FileInfoClass == 20) && FileInfo && Len >= sizeof(LARGE_INTEGER)) {
        LONGLONG eof = ((PLARGE_INTEGER)FileInfo)->QuadPart;
        if (eof == 0) {
            wchar_t pathBuf[512] = {};
            DWORD n = GetFinalPathNameByHandleW(FileHandle, pathBuf, 511, FILE_NAME_NORMALIZED);
            std::string p = (n > 0) ? WideToUtf8(pathBuf) : "<unknown>";
            if (ContainsI(p, ".exe") || ContainsI(p, ".dll") || p == "<unknown>") {
                LogLine("[BLOCKED-SELFDESTRUCT] NtSetInformationFile(class=%lu, size=0) blocked on '%s'", FileInfoClass, p.c_str());
                if (IoStatus) { IoStatus->Status = 0; IoStatus->Information = 0; }
                return 0;
            }
        }
    } else if ((FileInfoClass == 13 || FileInfoClass == 64) && FileInfo) {
        wchar_t pathBuf[512] = {};
        DWORD n = GetFinalPathNameByHandleW(FileHandle, pathBuf, 511, FILE_NAME_NORMALIZED);
        std::string p = (n > 0) ? WideToUtf8(pathBuf) : "<unknown>";
        if (ContainsI(p, "b6l") || ContainsI(p, ".exe")) {
            LogLine("[BLOCKED-SELFDESTRUCT] NtSetInformationFile(Disposition=%lu) blocked on '%s'", FileInfoClass, p.c_str());
            if (IoStatus) { IoStatus->Status = 0; IoStatus->Information = 0; }
            return 0;
        }
    }
    return o_NtSetInformationFile(FileHandle, IoStatus, FileInfo, Len, FileInfoClass);
}

BOOL WINAPI hk_CreateProcessInternalW(HANDLE hUserToken, LPCWSTR lpAppName, LPWSTR lpCmdLine,
                                      LPSECURITY_ATTRIBUTES lpProcAttr, LPSECURITY_ATTRIBUTES lpThrAttr,
                                      BOOL bInherit, DWORD dwFlags, LPVOID lpEnv, LPCWSTR lpCurDir,
                                      LPSTARTUPINFOW lpSI, LPPROCESS_INFORMATION lpPI, PHANDLE phNewToken) {
    std::string app = lpAppName ? WideToUtf8(lpAppName) : "";
    std::string cmd = lpCmdLine ? WideToUtf8(lpCmdLine) : "";
    std::string full = app + " " + cmd;
    if (IsDangerousCommand(full)) {
        LogLine("[BLOCKED-CMD] CreateProcess blocked: app='%s' cmd='%s'", app.c_str(), cmd.c_str());
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    LogLine("[PROC-SPAWN] app='%s' cmd='%s'", app.c_str(), cmd.c_str());
    return o_CreateProcessInternalW(hUserToken, lpAppName, lpCmdLine, lpProcAttr, lpThrAttr,
                                    bInherit, dwFlags, lpEnv, lpCurDir, lpSI, lpPI, phNewToken);
}

// ---------- Anti-Anti-Debug Stealth Detours ----------
NTSTATUS NTAPI hk_NtSetInformationThread(HANDLE ThreadHandle, ULONG ThreadInfoClass, PVOID ThreadInfo, ULONG Len) {
    if (g_stealth && ThreadInfoClass == 0x11) {
        LogLine("[STEALTH] Neutralized NtSetInformationThread(ThreadHideFromDebugger)");
        return 0;
    }
    return o_NtSetInformationThread(ThreadHandle, ThreadInfoClass, ThreadInfo, Len);
}

NTSTATUS NTAPI hk_NtQueryInformationProcess(HANDLE Proc, ULONG InfoClass, PVOID Info, ULONG Len, PULONG RetLen) {
    NTSTATUS st = o_NtQueryInformationProcess(Proc, InfoClass, Info, Len, RetLen);
    if (g_stealth && st == 0 && Info) {
        if (InfoClass == 7 && Len >= sizeof(ULONG_PTR)) {
            *(ULONG_PTR*)Info = 0;
        } else if (InfoClass == 30 && Len >= sizeof(HANDLE)) {
            *(HANDLE*)Info = nullptr;
            return (NTSTATUS)0xC0000353L;
        } else if (InfoClass == 31 && Len >= sizeof(ULONG)) {
            *(ULONG*)Info = 1;
        }
    }
    return st;
}

NTSTATUS NTAPI hk_NtQuerySystemInformation(ULONG InfoClass, PVOID Info, ULONG Len, PULONG RetLen) {
    NTSTATUS st = o_NtQuerySystemInformation(InfoClass, Info, Len, RetLen);
    if (g_stealth && st == 0 && InfoClass == 35 && Info && Len >= 2) {
        BYTE* b = (BYTE*)Info;
        b[0] = 0;
        b[1] = 1;
    }
    return st;
}

int WINAPI hk_GetWindowTextW(HWND hWnd, LPWSTR lpString, int nMaxCount) {
    int r = o_GetWindowTextW(hWnd, lpString, nMaxCount);
    if (g_stealth && r > 0 && lpString && nMaxCount > 8) {
        if (IsBlacklistedTitle(WideToUtf8(lpString, r))) {
            wcscpy_s(lpString, nMaxCount, L"Notepad");
            return 7;
        }
    }
    return r;
}

int WINAPI hk_GetWindowTextA(HWND hWnd, LPSTR lpString, int nMaxCount) {
    int r = o_GetWindowTextA(hWnd, lpString, nMaxCount);
    if (g_stealth && r > 0 && lpString && nMaxCount > 8) {
        if (IsBlacklistedTitle(std::string(lpString, r))) {
            strcpy_s(lpString, nMaxCount, "Notepad");
            return 7;
        }
    }
    return r;
}

void ScrubPebDebugArtifacts() {
    BYTE* peb = (BYTE*)__readgsqword(0x60);
    if (!peb) return;
    peb[0x02] = 0; // BeingDebugged = FALSE
    *(ULONG*)(peb + 0xBC) &= ~0x70UL; // Clear NtGlobalFlag debug heap bits
    BYTE* heap = *(BYTE**)(peb + 0x30);
    if (heap) {
        *(ULONG*)(heap + 0x70) &= ~0x50000060UL;
        *(ULONG*)(heap + 0x74) = 0; // ForceFlags = 0
    }
}

NTSTATUS NTAPI hk_NtGetContextThread(HANDLE ThreadHandle, PCONTEXT Context) {
    NTSTATUS st = o_NtGetContextThread(ThreadHandle, Context);
    if (g_stealth && st == 0 && Context && (Context->ContextFlags & CONTEXT_DEBUG_REGISTERS)) {
        if (Context->Dr0 || Context->Dr1 || Context->Dr2 || Context->Dr3 || Context->Dr7) {
            LogLine("[STEALTH] Masked DR0-DR7 hardware breakpoints in NtGetContextThread");
        }
        Context->Dr0 = 0; Context->Dr1 = 0; Context->Dr2 = 0; Context->Dr3 = 0;
        Context->Dr6 = 0; Context->Dr7 = 0;
    }
    return st;
}

ULONGLONG WINAPI hk_GetTickCount64() {
    ULONGLONG now = o_GetTickCount64();
    if (!g_freezeTime) return now;
    EnterCriticalSection(&g_timeCs);
    if (g_lastRealTick == 0) { g_lastRealTick = now; g_virtTick = now; }
    else {
        ULONGLONG delta = (now >= g_lastRealTick) ? (now - g_lastRealTick) : 0;
        if (delta > 250) delta = 15; // Clamp debugger pause delta so clock-jump never trips
        g_virtTick += delta;
        g_lastRealTick = now;
    }
    ULONGLONG res = g_virtTick;
    LeaveCriticalSection(&g_timeCs);
    return res;
}

BOOL NTAPI hk_RtlQueryPerformanceCounter(PLARGE_INTEGER lpPerfCount) {
    BOOL ok = o_RtlQueryPerformanceCounter(lpPerfCount);
    if (!g_freezeTime || !ok || !lpPerfCount) return ok;
    LONGLONG now = lpPerfCount->QuadPart;
    EnterCriticalSection(&g_timeCs);
    if (g_lastRealQpc == 0) { g_lastRealQpc = now; g_virtQpc = now; }
    else {
        LONGLONG delta = (now >= g_lastRealQpc) ? (now - g_lastRealQpc) : 0;
        LONGLONG maxDelta = g_qpcFreq / 4; // 250ms threshold
        if (delta > maxDelta) delta = g_qpcFreq / 66; // Clamp pause jump to ~15ms
        g_virtQpc += delta;
        g_lastRealQpc = now;
    }
    lpPerfCount->QuadPart = g_virtQpc;
    LeaveCriticalSection(&g_timeCs);
    return ok;
}

// ---------- Schannel / libcurl Plaintext TLS Interceptor ----------
SECURITY_STATUS SEC_ENTRY hk_EncryptMessage(PCtxtHandle phContext, unsigned long fQOP,
                                            PSecBufferDesc pMessage, unsigned long MessageSeqNo) {
    if (pMessage && pMessage->pBuffers) {
        for (ULONG i = 0; i < pMessage->cBuffers; i++) {
            SecBuffer& sb = pMessage->pBuffers[i];
            if (sb.BufferType == SECBUFFER_DATA && sb.pvBuffer && sb.cbBuffer > 0) {
                std::string chunk((const char*)sb.pvBuffer, sb.cbBuffer < 2048 ? sb.cbBuffer : 2048);
                if (IsExfilPlaintextHttp(chunk)) {
                    LogLine("[BLOCKED-EXFIL-TLS] Schannel EncryptMessage blocked! len=%lu preview='%s'",
                            sb.cbBuffer, PreviewText(sb.pvBuffer, sb.cbBuffer, 320).c_str());
                    SaveCapture("blocked_tls_tx", sb.pvBuffer, sb.cbBuffer);
                    return SEC_E_INTERNAL_ERROR;
                }
                if (sb.cbBuffer >= 8 && (chunk.rfind("GET ", 0) == 0 || chunk.rfind("POST ", 0) == 0 ||
                                         chunk.rfind("PUT ", 0) == 0 || chunk.rfind("HEAD ", 0) == 0 ||
                                         ContainsI(chunk, "invisiblefolder") || ContainsI(chunk, "systemlocker") ||
                                         ContainsI(chunk, "geekfiles") || ContainsI(chunk, "ipify") ||
                                         ContainsI(chunk, "password"))) {
                    LogLine("[TLS-TX] len=%lu preview='%s'", sb.cbBuffer, PreviewText(sb.pvBuffer, sb.cbBuffer, 380).c_str());
                    SaveCapture("tls_tx", sb.pvBuffer, sb.cbBuffer);
                }
            }
        }
    }
    return o_EncryptMessage(phContext, fQOP, pMessage, MessageSeqNo);
}

SECURITY_STATUS SEC_ENTRY hk_DecryptMessage(PCtxtHandle phContext, PSecBufferDesc pMessage,
                                            unsigned long MessageSeqNo, unsigned long* pfQOP) {
    SECURITY_STATUS st = o_DecryptMessage(phContext, pMessage, MessageSeqNo, pfQOP);
    if (st == SEC_E_OK && pMessage && pMessage->pBuffers) {
        for (ULONG i = 0; i < pMessage->cBuffers; i++) {
            SecBuffer& sb = pMessage->pBuffers[i];
            if (sb.BufferType == SECBUFFER_DATA && sb.pvBuffer && sb.cbBuffer > 0) {
                LogLine("[TLS-RX] len=%lu preview='%s'", sb.cbBuffer, PreviewText(sb.pvBuffer, sb.cbBuffer, 380).c_str());
                SaveCapture("tls_rx", sb.pvBuffer, sb.cbBuffer);
            }
        }
    }
    return st;
}

// ---------- WinHTTP Telemetry & Anti-Exfil Hooks ----------
HINTERNET WINAPI hk_WinHttpConnect(HINTERNET hSess, LPCWSTR pswzServerName, INTERNET_PORT nPort, DWORD dwReserved) {
    HINTERNET h = o_WinHttpConnect(hSess, pswzServerName, nPort, dwReserved);
    std::string host = pswzServerName ? WideToUtf8(pswzServerName) : "";
    LogLine("[WINHTTP-CONNECT] host='%s' port=%u handle=0x%p", host.c_str(), (unsigned)nPort, h);
    if (h) {
        EnterCriticalSection(&g_netCs);
        NetCtx ctx; ctx.host = host; ctx.port = nPort;
        g_netMap[h] = ctx;
        LeaveCriticalSection(&g_netCs);
    }
    return h;
}

HINTERNET WINAPI hk_WinHttpOpenRequest(HINTERNET hConn, LPCWSTR pwszVerb, LPCWSTR pwszObj, LPCWSTR pwszVer,
                                       LPCWSTR pwszRef, LPCWSTR* ppwszAccept, DWORD dwFlags) {
    HINTERNET h = o_WinHttpOpenRequest(hConn, pwszVerb, pwszObj, pwszVer, pwszRef, ppwszAccept, dwFlags);
    std::string verb = pwszVerb ? WideToUtf8(pwszVerb) : "GET";
    std::string path = pwszObj ? WideToUtf8(pwszObj) : "/";
    std::string host;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hConn);
    if (it != g_netMap.end()) host = it->second.host;
    if (h) { NetCtx ctx; ctx.host = host; ctx.verb = verb; ctx.path = path; g_netMap[h] = ctx; }
    LeaveCriticalSection(&g_netCs);
    LogLine("[WINHTTP-OPEN] %s https://%s%s (handle=0x%p)", verb.c_str(), host.c_str(), path.c_str(), h);
    return h;
}

BOOL WINAPI hk_WinHttpSendRequest(HINTERNET hReq, LPCWSTR lpszHeaders, DWORD dwHeadersLen,
                                  LPVOID lpOptional, DWORD dwOptionalLen, DWORD dwTotalLen, DWORD_PTR dwCtx) {
    std::string host, verb, path;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hReq);
    if (it != g_netMap.end()) { host = it->second.host; verb = it->second.verb; path = it->second.path; }
    LeaveCriticalSection(&g_netCs);

    std::string hdrs = lpszHeaders ? WideToUtf8(lpszHeaders, (dwHeadersLen == (DWORD)-1) ? -1 : (int)dwHeadersLen) : "";
    std::string bodyPrev = PreviewText(lpOptional, dwOptionalLen, 360);
    if (IsExfilTarget(host, path)) {
        LogLine("[BLOCKED-EXFIL] WinHttpSendRequest blocked: %s %s%s body='%s'", verb.c_str(), host.c_str(), path.c_str(), bodyPrev.c_str());
        if (lpOptional && dwOptionalLen > 0) SaveCapture("blocked_winhttp_" + host, lpOptional, dwOptionalLen);
        SetLastError(ERROR_WINHTTP_CANNOT_CONNECT);
        return FALSE;
    }
    LogLine("[WINHTTP-SEND] %s %s%s hdrs='%s' bodyLen=%lu body='%s'",
            verb.c_str(), host.c_str(), path.c_str(), PreviewText(hdrs.c_str(), hdrs.size(), 200).c_str(),
            dwOptionalLen, bodyPrev.c_str());
    if (lpOptional && dwOptionalLen > 0) SaveCapture("req_winhttp_" + host + path, lpOptional, dwOptionalLen);
    return o_WinHttpSendRequest(hReq, lpszHeaders, dwHeadersLen, lpOptional, dwOptionalLen, dwTotalLen, dwCtx);
}

BOOL WINAPI hk_WinHttpWriteData(HINTERNET hReq, LPCVOID lpBuf, DWORD dwNumToWrite, LPDWORD lpdwNumWritten) {
    std::string host, path;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hReq);
    if (it != g_netMap.end()) { host = it->second.host; path = it->second.path; }
    LeaveCriticalSection(&g_netCs);
    if (lpBuf && dwNumToWrite > 0) {
        LogLine("[WINHTTP-WRITE] %s%s len=%lu body='%s'", host.c_str(), path.c_str(), dwNumToWrite, PreviewText(lpBuf, dwNumToWrite, 360).c_str());
        SaveCapture("write_winhttp_" + host + path, lpBuf, dwNumToWrite);
    }
    return o_WinHttpWriteData(hReq, lpBuf, dwNumToWrite, lpdwNumWritten);
}

BOOL WINAPI hk_WinHttpReadData(HINTERNET hReq, LPVOID lpBuf, DWORD dwNumToRead, LPDWORD lpdwNumRead) {
    BOOL ok = o_WinHttpReadData(hReq, lpBuf, dwNumToRead, lpdwNumRead);
    if (ok && lpdwNumRead && *lpdwNumRead > 0 && lpBuf) {
        std::string host, path;
        EnterCriticalSection(&g_netCs);
        auto it = g_netMap.find(hReq);
        if (it != g_netMap.end()) { host = it->second.host; path = it->second.path; }
        LeaveCriticalSection(&g_netCs);
        LogLine("[WINHTTP-RECV] %s%s bytes=%lu preview='%s'",
                host.c_str(), path.c_str(), *lpdwNumRead, PreviewText(lpBuf, *lpdwNumRead, 360).c_str());
        SaveCapture("resp_winhttp_" + host + path, lpBuf, *lpdwNumRead);
    }
    return ok;
}

// ---------- WinINet Telemetry & Anti-Exfil Hooks ----------
HINTERNET WINAPI hk_InternetConnectW(HINTERNET hNet, LPCWSTR lpszServer, INTERNET_PORT nPort,
                                     LPCWSTR lpszUser, LPCWSTR lpszPass, DWORD dwSvc, DWORD dwFlags, DWORD_PTR dwCtx) {
    HINTERNET h = o_InternetConnectW(hNet, lpszServer, nPort, lpszUser, lpszPass, dwSvc, dwFlags, dwCtx);
    std::string host = lpszServer ? WideToUtf8(lpszServer) : "";
    LogLine("[WININET-CONNECTW] host='%s' port=%u handle=0x%p", host.c_str(), (unsigned)nPort, h);
    if (h) { EnterCriticalSection(&g_netCs); NetCtx ctx; ctx.host = host; ctx.port = nPort; g_netMap[h] = ctx; LeaveCriticalSection(&g_netCs); }
    return h;
}

HINTERNET WINAPI hk_InternetConnectA(HINTERNET hNet, LPCSTR lpszServer, INTERNET_PORT nPort,
                                     LPCSTR lpszUser, LPCSTR lpszPass, DWORD dwSvc, DWORD dwFlags, DWORD_PTR dwCtx) {
    HINTERNET h = o_InternetConnectA(hNet, lpszServer, nPort, lpszUser, lpszPass, dwSvc, dwFlags, dwCtx);
    std::string host = lpszServer ? lpszServer : "";
    LogLine("[WININET-CONNECTA] host='%s' port=%u handle=0x%p", host.c_str(), (unsigned)nPort, h);
    if (h) { EnterCriticalSection(&g_netCs); NetCtx ctx; ctx.host = host; ctx.port = nPort; g_netMap[h] = ctx; LeaveCriticalSection(&g_netCs); }
    return h;
}

HINTERNET WINAPI hk_HttpOpenRequestW(HINTERNET hConn, LPCWSTR lpszVerb, LPCWSTR lpszObj, LPCWSTR lpszVer,
                                     LPCWSTR lpszRef, LPCWSTR* lplpszAccept, DWORD dwFlags, DWORD_PTR dwCtx) {
    HINTERNET h = o_HttpOpenRequestW(hConn, lpszVerb, lpszObj, lpszVer, lpszRef, lplpszAccept, dwFlags, dwCtx);
    std::string verb = lpszVerb ? WideToUtf8(lpszVerb) : "GET";
    std::string path = lpszObj ? WideToUtf8(lpszObj) : "/";
    std::string host;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hConn);
    if (it != g_netMap.end()) host = it->second.host;
    if (h) { NetCtx ctx; ctx.host = host; ctx.verb = verb; ctx.path = path; g_netMap[h] = ctx; }
    LeaveCriticalSection(&g_netCs);
    LogLine("[WININET-OPENW] %s https://%s%s (handle=0x%p)", verb.c_str(), host.c_str(), path.c_str(), h);
    return h;
}

HINTERNET WINAPI hk_HttpOpenRequestA(HINTERNET hConn, LPCSTR lpszVerb, LPCSTR lpszObj, LPCSTR lpszVer,
                                     LPCSTR lpszRef, LPCSTR* lplpszAccept, DWORD dwFlags, DWORD_PTR dwCtx) {
    HINTERNET h = o_HttpOpenRequestA(hConn, lpszVerb, lpszObj, lpszVer, lpszRef, lplpszAccept, dwFlags, dwCtx);
    std::string verb = lpszVerb ? lpszVerb : "GET";
    std::string path = lpszObj ? lpszObj : "/";
    std::string host;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hConn);
    if (it != g_netMap.end()) host = it->second.host;
    if (h) { NetCtx ctx; ctx.host = host; ctx.verb = verb; ctx.path = path; g_netMap[h] = ctx; }
    LeaveCriticalSection(&g_netCs);
    LogLine("[WININET-OPENA] %s https://%s%s (handle=0x%p)", verb.c_str(), host.c_str(), path.c_str(), h);
    return h;
}

BOOL WINAPI hk_HttpSendRequestW(HINTERNET hReq, LPCWSTR lpszHeaders, DWORD dwHeadersLen, LPVOID lpOpt, DWORD dwOptLen) {
    std::string host, verb, path;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hReq);
    if (it != g_netMap.end()) { host = it->second.host; verb = it->second.verb; path = it->second.path; }
    LeaveCriticalSection(&g_netCs);
    std::string bodyPrev = PreviewText(lpOpt, dwOptLen, 360);
    if (IsExfilTarget(host, path)) {
        LogLine("[BLOCKED-EXFIL] HttpSendRequestW blocked: %s %s%s body='%s'", verb.c_str(), host.c_str(), path.c_str(), bodyPrev.c_str());
        SetLastError(ERROR_INTERNET_CANNOT_CONNECT);
        return FALSE;
    }
    LogLine("[WININET-SENDW] %s %s%s bodyLen=%lu body='%s'", verb.c_str(), host.c_str(), path.c_str(), dwOptLen, bodyPrev.c_str());
    if (lpOpt && dwOptLen > 0) SaveCapture("req_wininet_" + host + path, lpOpt, dwOptLen);
    return o_HttpSendRequestW(hReq, lpszHeaders, dwHeadersLen, lpOpt, dwOptLen);
}

BOOL WINAPI hk_HttpSendRequestA(HINTERNET hReq, LPCSTR lpszHeaders, DWORD dwHeadersLen, LPVOID lpOpt, DWORD dwOptLen) {
    std::string host, verb, path;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hReq);
    if (it != g_netMap.end()) { host = it->second.host; verb = it->second.verb; path = it->second.path; }
    LeaveCriticalSection(&g_netCs);
    std::string bodyPrev = PreviewText(lpOpt, dwOptLen, 360);
    if (IsExfilTarget(host, path)) {
        LogLine("[BLOCKED-EXFIL] HttpSendRequestA blocked: %s %s%s body='%s'", verb.c_str(), host.c_str(), path.c_str(), bodyPrev.c_str());
        SetLastError(ERROR_INTERNET_CANNOT_CONNECT);
        return FALSE;
    }
    LogLine("[WININET-SENDA] %s %s%s bodyLen=%lu body='%s'", verb.c_str(), host.c_str(), path.c_str(), dwOptLen, bodyPrev.c_str());
    if (lpOpt && dwOptLen > 0) SaveCapture("req_wininet_" + host + path, lpOpt, dwOptLen);
    return o_HttpSendRequestA(hReq, lpszHeaders, dwHeadersLen, lpOpt, dwOptLen);
}

BOOL WINAPI hk_InternetWriteFile(HINTERNET hFile, LPCVOID lpBuf, DWORD dwNumToWrite, LPDWORD lpdwNumWritten) {
    std::string host, path;
    EnterCriticalSection(&g_netCs);
    auto it = g_netMap.find(hFile);
    if (it != g_netMap.end()) { host = it->second.host; path = it->second.path; }
    LeaveCriticalSection(&g_netCs);
    if (lpBuf && dwNumToWrite > 0) {
        LogLine("[WININET-WRITE] %s%s len=%lu body='%s'", host.c_str(), path.c_str(), dwNumToWrite, PreviewText(lpBuf, dwNumToWrite, 360).c_str());
        SaveCapture("write_wininet_" + host + path, lpBuf, dwNumToWrite);
    }
    return o_InternetWriteFile(hFile, lpBuf, dwNumToWrite, lpdwNumWritten);
}

HINTERNET WINAPI hk_InternetOpenUrlW(HINTERNET hNet, LPCWSTR lpszUrl, LPCWSTR lpszHdrs, DWORD dwHdrsLen, DWORD dwFlags, DWORD_PTR dwCtx) {
    std::string url = lpszUrl ? WideToUtf8(lpszUrl) : "";
    if (IsExfilTarget(url, url)) {
        LogLine("[BLOCKED-EXFIL] InternetOpenUrlW blocked: %s", url.c_str());
        SetLastError(ERROR_INTERNET_CANNOT_CONNECT);
        return nullptr;
    }
    HINTERNET h = o_InternetOpenUrlW(hNet, lpszUrl, lpszHdrs, dwHdrsLen, dwFlags, dwCtx);
    LogLine("[WININET-URLW] %s (handle=0x%p)", url.c_str(), h);
    if (h) { EnterCriticalSection(&g_netCs); NetCtx ctx; ctx.host = url; g_netMap[h] = ctx; LeaveCriticalSection(&g_netCs); }
    return h;
}

HINTERNET WINAPI hk_InternetOpenUrlA(HINTERNET hNet, LPCSTR lpszUrl, LPCSTR lpszHdrs, DWORD dwHdrsLen, DWORD dwFlags, DWORD_PTR dwCtx) {
    std::string url = lpszUrl ? lpszUrl : "";
    if (IsExfilTarget(url, url)) {
        LogLine("[BLOCKED-EXFIL] InternetOpenUrlA blocked: %s", url.c_str());
        SetLastError(ERROR_INTERNET_CANNOT_CONNECT);
        return nullptr;
    }
    HINTERNET h = o_InternetOpenUrlA(hNet, lpszUrl, lpszHdrs, dwHdrsLen, dwFlags, dwCtx);
    LogLine("[WININET-URLA] %s (handle=0x%p)", url.c_str(), h);
    if (h) { EnterCriticalSection(&g_netCs); NetCtx ctx; ctx.host = url; g_netMap[h] = ctx; LeaveCriticalSection(&g_netCs); }
    return h;
}

BOOL WINAPI hk_InternetReadFile(HINTERNET hFile, LPVOID lpBuf, DWORD dwNumToRead, LPDWORD lpdwNumRead) {
    BOOL ok = o_InternetReadFile(hFile, lpBuf, dwNumToRead, lpdwNumRead);
    if (ok && lpdwNumRead && *lpdwNumRead > 0 && lpBuf) {
        std::string host, path;
        EnterCriticalSection(&g_netCs);
        auto it = g_netMap.find(hFile);
        if (it != g_netMap.end()) { host = it->second.host; path = it->second.path; }
        LeaveCriticalSection(&g_netCs);
        LogLine("[WININET-RECV] %s%s bytes=%lu preview='%s'",
                host.c_str(), path.c_str(), *lpdwNumRead, PreviewText(lpBuf, *lpdwNumRead, 360).c_str());
        SaveCapture("resp_wininet_" + host + path, lpBuf, *lpdwNumRead);
    }
    return ok;
}

// ---------- IPC, Section, Mutant, DebugString & DLL-Load Tracing (AVY_TRACE_IPC=1) ----------
std::string GetObjAttrName(POBJECT_ATTRIBUTES oa) {
    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer || oa->ObjectName->Length == 0) return "";
    return WideToUtf8(oa->ObjectName->Buffer, oa->ObjectName->Length / 2);
}

NTSTATUS NTAPI hk_NtOpenSection(PHANDLE hSec, ACCESS_MASK access, POBJECT_ATTRIBUTES oa) {
    NTSTATUS st = o_NtOpenSection(hSec, access, oa);
    std::string name = GetObjAttrName(oa);
    if (!name.empty() && !ContainsI(name, "\\KnownDlls\\") && !ContainsI(name, "DBWIN_BUFFER")) {
        LogLine("[IPC-SECTION-OPEN] name='%s' access=0x%08lX st=0x%08lX", name.c_str(), (unsigned long)access, (unsigned long)st);
    }
    return st;
}

NTSTATUS NTAPI hk_NtCreateSection(PHANDLE hSec, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
                                  PLARGE_INTEGER maxSz, ULONG prot, ULONG allocAttr, HANDLE hFile) {
    NTSTATUS st = o_NtCreateSection(hSec, access, oa, maxSz, prot, allocAttr, hFile);
    std::string name = GetObjAttrName(oa);
    if (!name.empty()) {
        LogLine("[IPC-SECTION-CREATE] name='%s' access=0x%08lX st=0x%08lX", name.c_str(), (unsigned long)access, (unsigned long)st);
    }
    return st;
}

NTSTATUS NTAPI hk_NtOpenMutant(PHANDLE hMut, ACCESS_MASK access, POBJECT_ATTRIBUTES oa) {
    NTSTATUS st = o_NtOpenMutant(hMut, access, oa);
    std::string name = GetObjAttrName(oa);
    if (!name.empty()) {
        LogLine("[IPC-MUTEX-OPEN] name='%s' st=0x%08lX", name.c_str(), (unsigned long)st);
    }
    return st;
}

NTSTATUS NTAPI hk_NtCreateMutant(PHANDLE hMut, ACCESS_MASK access, POBJECT_ATTRIBUTES oa, BOOLEAN initOwner) {
    NTSTATUS st = o_NtCreateMutant(hMut, access, oa, initOwner);
    std::string name = GetObjAttrName(oa);
    if (!name.empty()) {
        LogLine("[IPC-MUTEX-CREATE] name='%s' st=0x%08lX", name.c_str(), (unsigned long)st);
    }
    return st;
}

VOID WINAPI hk_OutputDebugStringA(LPCSTR lpStr) {
    if (lpStr && lpStr[0]) {
        LogLine("[DBGSTR-A] %s", PreviewText(lpStr, strlen(lpStr), 400).c_str());
    }
    o_OutputDebugStringA(lpStr);
}

VOID WINAPI hk_OutputDebugStringW(LPCWSTR lpStr) {
    if (lpStr && lpStr[0]) {
        std::string s = WideToUtf8(lpStr);
        LogLine("[DBGSTR-W] %s", PreviewText(s.c_str(), s.size(), 400).c_str());
    }
    o_OutputDebugStringW(lpStr);
}

HMODULE WINAPI hk_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE m = o_LoadLibraryExW(lpLibFileName, hFile, dwFlags);
    if (lpLibFileName) {
        std::string s = WideToUtf8(lpLibFileName);
        if (!ContainsI(s, "\\Windows\\") && !ContainsI(s, "api-ms-win-")) {
            LogLine("[DLL-LOAD] '%s' flags=0x%lX -> base=0x%p", s.c_str(), dwFlags, m);
        }
    }
    return m;
}

void InstallAllHooks() {
    wchar_t envBuf[512] = {};
    std::wstring logPath = L"C:\\Users\\Alex\\Desktop\\ai work\\wiper_shield.log";
    if (GetEnvironmentVariableW(L"AVY_SHIELD_LOG", envBuf, 511) > 0) logPath = envBuf;
    if (GetEnvironmentVariableW(L"AVY_SHIELD_CAPDIR", envBuf, 511) > 0) g_capDir = envBuf;
    if (GetEnvironmentVariableW(L"AVY_STEALTH", envBuf, 32) > 0 && envBuf[0] == L'1') g_stealth = true;
    if (GetEnvironmentVariableW(L"AVY_TRACE_IPC", envBuf, 32) > 0 && envBuf[0] == L'1') g_traceIpc = true;
    if (GetEnvironmentVariableW(L"AVY_FREEZE_TIME", envBuf, 32) > 0 && envBuf[0] == L'1') g_freezeTime = true;

    LARGE_INTEGER freq = {};
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0) g_qpcFreq = freq.QuadPart;

    g_logFile = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    wchar_t exePath[512] = {};
    GetModuleFileNameW(nullptr, exePath, 511);
    LogLine("=== AvyWiperShield v2.4 LOADED into '%s' (stealth=%d, traceIpc=%d, freezeTime=%d) ===",
            WideToUtf8(exePath).c_str(), g_stealth ? 1 : 0, g_traceIpc ? 1 : 0, g_freezeTime ? 1 : 0);

    if (g_stealth) {
        ScrubPebDebugArtifacts();
        LogLine("[STEALTH] Scrubbed PEB->BeingDebugged, NtGlobalFlag, and ProcessHeap debug flags.");
    }

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE hKb    = GetModuleHandleW(L"kernelbase.dll");
    HMODULE hU32   = LoadLibraryW(L"user32.dll");
    HMODULE hAdv   = LoadLibraryW(L"advapi32.dll");
    HMODULE hWHttp = LoadLibraryW(L"winhttp.dll");
    HMODULE hWInet = LoadLibraryW(L"wininet.dll");
    HMODULE hSspi  = LoadLibraryW(L"sspicli.dll");

    int okCnt = 0;
    if (hNtdll) {
        if (HookNtSyscall(hNtdll, "NtCreateFile", (void*)hk_NtCreateFile, (void**)&o_NtCreateFile)) okCnt++;
        if (HookNtSyscall(hNtdll, "NtWriteFile", (void*)hk_NtWriteFile, (void**)&o_NtWriteFile)) okCnt++;
        if (HookNtSyscall(hNtdll, "NtDeviceIoControlFile", (void*)hk_NtDeviceIoControlFile, (void**)&o_NtDeviceIoControlFile)) okCnt++;
        if (HookNtSyscall(hNtdll, "NtShutdownSystem", (void*)hk_NtShutdownSystem, (void**)&o_NtShutdownSystem)) okCnt++;
        if (HookNtSyscall(hNtdll, "NtRaiseHardError", (void*)hk_NtRaiseHardError, (void**)&o_NtRaiseHardError)) okCnt++;
        if (HookNtSyscall(hNtdll, "NtSetInformationFile", (void*)hk_NtSetInformationFile, (void**)&o_NtSetInformationFile)) okCnt++;
        if (g_stealth) {
            if (HookNtSyscall(hNtdll, "NtSetInformationThread", (void*)hk_NtSetInformationThread, (void**)&o_NtSetInformationThread)) okCnt++;
            if (HookNtSyscall(hNtdll, "NtQueryInformationProcess", (void*)hk_NtQueryInformationProcess, (void**)&o_NtQueryInformationProcess)) okCnt++;
            if (HookNtSyscall(hNtdll, "NtQuerySystemInformation", (void*)hk_NtQuerySystemInformation, (void**)&o_NtQuerySystemInformation)) okCnt++;
            if (HookNtSyscall(hNtdll, "NtGetContextThread", (void*)hk_NtGetContextThread, (void**)&o_NtGetContextThread)) okCnt++;
        }
        if (g_freezeTime) {
            if (InstallHookExact(GetProcAddress(hNtdll, "RtlQueryPerformanceCounter"), (void*)hk_RtlQueryPerformanceCounter, 18, (void**)&o_RtlQueryPerformanceCounter, "RtlQueryPerformanceCounter")) okCnt++;
        }
        if (g_traceIpc) {
            if (HookNtSyscall(hNtdll, "NtOpenSection", (void*)hk_NtOpenSection, (void**)&o_NtOpenSection)) okCnt++;
            if (HookNtSyscall(hNtdll, "NtCreateSection", (void*)hk_NtCreateSection, (void**)&o_NtCreateSection)) okCnt++;
            if (HookNtSyscall(hNtdll, "NtOpenMutant", (void*)hk_NtOpenMutant, (void**)&o_NtOpenMutant)) okCnt++;
            if (HookNtSyscall(hNtdll, "NtCreateMutant", (void*)hk_NtCreateMutant, (void**)&o_NtCreateMutant)) okCnt++;
        }
    }
    if (hKb) {
        if (InstallHookExact(GetProcAddress(hKb, "CreateFileW"), (void*)hk_CreateFileW, 15, (void**)&o_CreateFileW, "CreateFileW")) okCnt++;
        if (InstallHookExact(GetProcAddress(hKb, "CreateFileA"), (void*)hk_CreateFileA, 15, (void**)&o_CreateFileA, "CreateFileA")) okCnt++;
        if (InstallHookExact(GetProcAddress(hKb, "CreateProcessInternalW"), (void*)hk_CreateProcessInternalW, 17, (void**)&o_CreateProcessInternalW, "CreateProcessInternalW")) okCnt++;
        if (g_freezeTime) {
            if (InstallHookExact(GetProcAddress(hKb, "GetTickCount64"), (void*)hk_GetTickCount64, 16, (void**)&o_GetTickCount64, "GetTickCount64")) okCnt++;
        }
        if (g_traceIpc) {
            if (InstallHookExact(GetProcAddress(hKb, "OutputDebugStringA"), (void*)hk_OutputDebugStringA, 15, (void**)&o_OutputDebugStringA, "OutputDebugStringA")) okCnt++;
            if (InstallHookExact(GetProcAddress(hKb, "OutputDebugStringW"), (void*)hk_OutputDebugStringW, 16, (void**)&o_OutputDebugStringW, "OutputDebugStringW")) okCnt++;
            if (InstallHookExact(GetProcAddress(hKb, "LoadLibraryExW"), (void*)hk_LoadLibraryExW, 14, (void**)&o_LoadLibraryExW, "LoadLibraryExW")) okCnt++;
        }
        if (g_stealth) {
            BYTE* pIdp = (BYTE*)GetProcAddress(hKb, "IsDebuggerPresent");
            if (pIdp) {
                DWORD oldP = 0;
                if (VirtualProtect(pIdp, 4, PAGE_EXECUTE_READWRITE, &oldP)) {
                    pIdp[0] = 0x31; pIdp[1] = 0xC0; pIdp[2] = 0xC3;
                    VirtualProtect(pIdp, 4, oldP, &oldP);
                    FlushInstructionCache(GetCurrentProcess(), pIdp, 4);
                    okCnt++;
                }
            }
        }
    }
    if (hU32) {
        if (InstallHookExact(GetProcAddress(hU32, "ExitWindowsEx"), (void*)hk_ExitWindowsEx, 14, (void**)&o_ExitWindowsEx, "ExitWindowsEx")) okCnt++;
        if (g_stealth) {
            if (InstallHookExact(GetProcAddress(hU32, "GetWindowTextW"), (void*)hk_GetWindowTextW, 17, (void**)&o_GetWindowTextW, "GetWindowTextW")) okCnt++;
            if (InstallHookExact(GetProcAddress(hU32, "GetWindowTextA"), (void*)hk_GetWindowTextA, 15, (void**)&o_GetWindowTextA, "GetWindowTextA")) okCnt++;
        }
    }
    if (hAdv) {
        if (InstallHookExact(GetProcAddress(hAdv, "InitiateSystemShutdownExW"), (void*)hk_InitiateSystemShutdownExW, 16, (void**)&o_InitiateSystemShutdownExW, "InitiateSystemShutdownExW")) okCnt++;
        if (InstallHookExact(GetProcAddress(hAdv, "InitiateSystemShutdownExA"), (void*)hk_InitiateSystemShutdownExA, 15, (void**)&o_InitiateSystemShutdownExA, "InitiateSystemShutdownExA")) okCnt++;
    }
    if (hWHttp) {
        if (InstallHookExact(GetProcAddress(hWHttp, "WinHttpConnect"), (void*)hk_WinHttpConnect, 16, (void**)&o_WinHttpConnect, "WinHttpConnect")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWHttp, "WinHttpOpenRequest"), (void*)hk_WinHttpOpenRequest, 18, (void**)&o_WinHttpOpenRequest, "WinHttpOpenRequest")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWHttp, "WinHttpSendRequest"), (void*)hk_WinHttpSendRequest, 18, (void**)&o_WinHttpSendRequest, "WinHttpSendRequest")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWHttp, "WinHttpWriteData"), (void*)hk_WinHttpWriteData, 18, (void**)&o_WinHttpWriteData, "WinHttpWriteData")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWHttp, "WinHttpReadData"), (void*)hk_WinHttpReadData, 18, (void**)&o_WinHttpReadData, "WinHttpReadData")) okCnt++;
    }
    if (hWInet) {
        if (InstallHookExact(GetProcAddress(hWInet, "InternetConnectW"), (void*)hk_InternetConnectW, 16, (void**)&o_InternetConnectW, "InternetConnectW")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "InternetConnectA"), (void*)hk_InternetConnectA, 15, (void**)&o_InternetConnectA, "InternetConnectA")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "HttpOpenRequestW"), (void*)hk_HttpOpenRequestW, 15, (void**)&o_HttpOpenRequestW, "HttpOpenRequestW")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "HttpOpenRequestA"), (void*)hk_HttpOpenRequestA, 15, (void**)&o_HttpOpenRequestA, "HttpOpenRequestA")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "HttpSendRequestW"), (void*)hk_HttpSendRequestW, 15, (void**)&o_HttpSendRequestW, "HttpSendRequestW")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "HttpSendRequestA"), (void*)hk_HttpSendRequestA, 15, (void**)&o_HttpSendRequestA, "HttpSendRequestA")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "InternetWriteFile"), (void*)hk_InternetWriteFile, 15, (void**)&o_InternetWriteFile, "InternetWriteFile")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "InternetOpenUrlW"), (void*)hk_InternetOpenUrlW, 15, (void**)&o_InternetOpenUrlW, "InternetOpenUrlW")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "InternetOpenUrlA"), (void*)hk_InternetOpenUrlA, 15, (void**)&o_InternetOpenUrlA, "InternetOpenUrlA")) okCnt++;
        if (InstallHookExact(GetProcAddress(hWInet, "InternetReadFile"), (void*)hk_InternetReadFile, 15, (void**)&o_InternetReadFile, "InternetReadFile")) okCnt++;
    }
    if (hSspi) {
        if (InstallSspiHook(GetProcAddress(hSspi, "EncryptMessage"), (void*)hk_EncryptMessage, (void**)&o_EncryptMessage, "EncryptMessage")) okCnt++;
        if (InstallSspiHook(GetProcAddress(hSspi, "DecryptMessage"), (void*)hk_DecryptMessage, (void**)&o_DecryptMessage, "DecryptMessage")) okCnt++;
    }
    LogLine("[READY] Installed %d system-DLL defensive hooks (ZERO target image bytes modified -> VMP-CRC safe).", okCnt);
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        InitializeCriticalSection(&g_logCs);
        InitializeCriticalSection(&g_netCs);
        InitializeCriticalSection(&g_diskCs);
        InitializeCriticalSection(&g_timeCs);
        InstallAllHooks();
    } else if (reason == DLL_PROCESS_DETACH) {
        LogLine("=== AvyWiperShield v2.4 UNLOADING ===");
        if (g_logFile != INVALID_HANDLE_VALUE) {
            CloseHandle(g_logFile);
            g_logFile = INVALID_HANDLE_VALUE;
        }
    }
    return TRUE;
}
