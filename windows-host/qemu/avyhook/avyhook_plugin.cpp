#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>

#include "_plugins.h"
#include "bridgemain.h"

namespace {

int g_pluginHandle = -1;
HWND g_hwndDlg = nullptr;
DWORD g_selfPid = 0;
HANDLE g_guardThread = nullptr;
std::atomic<bool> g_stop{false};

bool containsTokenCI(const std::wstring& hay, const wchar_t* needle) {
    if (!needle || !*needle) return false;
    std::wstring low = hay;
    for (wchar_t& ch : low) ch = static_cast<wchar_t>(towlower(ch));
    std::wstring n(needle);
    for (wchar_t& ch : n) ch = static_cast<wchar_t>(towlower(ch));
    return low.find(n) != std::wstring::npos;
}

BOOL CALLBACK enumScrubProc(HWND hwnd, LPARAM) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != g_selfPid) return TRUE;

    wchar_t title[512]{};
    int len = GetWindowTextW(hwnd, title, 511);
    if (len <= 0) return TRUE;
    std::wstring w(title, static_cast<size_t>(len));

    if (hwnd == g_hwndDlg ||
        containsTokenCI(w, L"x64dbg") ||
        containsTokenCI(w, L"x32dbg") ||
        containsTokenCI(w, L"debugger") ||
        containsTokenCI(w, L"administrator") ||
        containsTokenCI(w, L"elevated")) {
        if (w != L"AVYHOOK") {
            SetWindowTextW(hwnd, L"AVYHOOK");
        }
    }
    return TRUE;
}

void scrubOwnWindows() {
    if (g_selfPid == 0) g_selfPid = GetCurrentProcessId();
    if (g_hwndDlg && IsWindow(g_hwndDlg)) {
        wchar_t buf[64]{};
        GetWindowTextW(g_hwndDlg, buf, 63);
        if (std::wcscmp(buf, L"AVYHOOK") != 0) {
            SetWindowTextW(g_hwndDlg, L"AVYHOOK");
        }
    }
    EnumWindows(enumScrubProc, 0);
}

void scrubDebuggeePeb() {
    DWORD pid = DbgGetProcessId();
    if (pid == 0) return;
    duint peb = DbgGetPebAddress(pid);
    if (peb == 0) return;

    // 1. PEB.BeingDebugged (+0x02) = 0
    uint8_t zeroByte = 0;
    DbgMemWrite(peb + 0x02, &zeroByte, sizeof(zeroByte));

#ifdef _WIN64
    // 2. PEB.NtGlobalFlag (+0xBC) clear 0x70
    uint32_t ntGlobal = 0;
    if (DbgMemRead(peb + 0xBC, &ntGlobal, sizeof(ntGlobal))) {
        uint32_t clean = ntGlobal & ~0x70u;
        if (clean != ntGlobal) {
            DbgMemWrite(peb + 0xBC, &clean, sizeof(clean));
        }
    }
    // 3. PEB->ProcessHeap (+0x30) -> Flags (+0x70), ForceFlags (+0x74)
    uint64_t heap = 0;
    if (DbgMemRead(peb + 0x30, &heap, sizeof(heap)) && heap != 0) {
        uint32_t flags = 0;
        if (DbgMemRead(static_cast<duint>(heap + 0x70), &flags, sizeof(flags))) {
            uint32_t cleanFlags = (flags & ~0x50000060u) | 0x2u;
            if (cleanFlags != flags) {
                DbgMemWrite(static_cast<duint>(heap + 0x70), &cleanFlags, sizeof(cleanFlags));
            }
        }
        uint32_t zeroForce = 0;
        DbgMemWrite(static_cast<duint>(heap + 0x74), &zeroForce, sizeof(zeroForce));
    }
#else
    // 2. PEB.NtGlobalFlag (+0x68) clear 0x70
    uint32_t ntGlobal = 0;
    if (DbgMemRead(peb + 0x68, &ntGlobal, sizeof(ntGlobal))) {
        uint32_t clean = ntGlobal & ~0x70u;
        if (clean != ntGlobal) {
            DbgMemWrite(peb + 0x68, &clean, sizeof(clean));
        }
    }
    // 3. PEB->ProcessHeap (+0x18) -> Flags (+0x40), ForceFlags (+0x44)
    uint32_t heap = 0;
    if (DbgMemRead(peb + 0x18, &heap, sizeof(heap)) && heap != 0) {
        uint32_t flags = 0;
        if (DbgMemRead(static_cast<duint>(heap + 0x40), &flags, sizeof(flags))) {
            uint32_t cleanFlags = (flags & ~0x50000060u) | 0x2u;
            if (cleanFlags != flags) {
                DbgMemWrite(static_cast<duint>(heap + 0x40), &cleanFlags, sizeof(cleanFlags));
            }
        }
        uint32_t zeroForce = 0;
        DbgMemWrite(static_cast<duint>(heap + 0x44), &zeroForce, sizeof(zeroForce));
    }
#endif
}

void cbInitDebug(CBTYPE, void*) {
    scrubOwnWindows();
}

void cbCreateProcess(CBTYPE, void*) {
    scrubDebuggeePeb();
}

void cbSystemBreakpoint(CBTYPE, void*) {
    scrubDebuggeePeb();
    scrubOwnWindows();
}

void cbStopDebug(CBTYPE, void*) {
    scrubOwnWindows();
}

DWORD WINAPI guardThreadProc(LPVOID) {
    while (!g_stop.load()) {
        scrubOwnWindows();
        Sleep(250);
    }
    return 0;
}

}  // namespace

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct) {
    g_pluginHandle = initStruct->pluginHandle;
    g_selfPid = GetCurrentProcessId();
    initStruct->pluginVersion = 1;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    strcpy_s(initStruct->pluginName, "AVYHOOK");

    _plugin_registercallback(g_pluginHandle, CB_INITDEBUG, cbInitDebug);
    _plugin_registercallback(g_pluginHandle, CB_CREATEPROCESS, cbCreateProcess);
    _plugin_registercallback(g_pluginHandle, CB_SYSTEMBREAKPOINT, cbSystemBreakpoint);
    _plugin_registercallback(g_pluginHandle, CB_STOPDEBUG, cbStopDebug);
    return true;
}

extern "C" __declspec(dllexport) bool plugstop() {
    g_stop.store(true);
    if (g_guardThread) {
        WaitForSingleObject(g_guardThread, 1500);
        CloseHandle(g_guardThread);
        g_guardThread = nullptr;
    }
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct) {
    if (setupStruct) {
        g_hwndDlg = setupStruct->hwndDlg;
    }
    scrubOwnWindows();
    g_stop.store(false);
    g_guardThread = CreateThread(nullptr, 0, guardThreadProc, nullptr, 0, nullptr);
}
