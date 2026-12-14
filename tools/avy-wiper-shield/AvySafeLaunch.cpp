// AvySafeLaunch.exe - Launches wiper-protected malware safely in Medium-IL (stripped privileges)
// with AvyWiperShield.dll pre-injected BEFORE entry point, optional pause for x64dbg/WinDbg attach.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsafer.h>
#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

int wmain(int argc, wchar_t** argv) {
    bool useAdmin = false;
    bool stealth = true;
    bool traceIpc = false;
    bool freezeTime = false;
    bool pauseAttach = false;
    int timeoutSec = 0;
    std::wstring target;
    std::wstring extraArgs;
    std::wstring dllPath;

    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--admin") { useAdmin = true; }
        else if (a == L"--no-stealth") { stealth = false; }
        else if (a == L"--stealth") { stealth = true; }
        else if (a == L"--trace-ipc") { traceIpc = true; }
        else if (a == L"--freeze-time") { freezeTime = true; }
        else if (a == L"--pause") { pauseAttach = true; }
        else if (a == L"--timeout" && i + 1 < argc) { timeoutSec = _wtoi(argv[++i]); }
        else if (a == L"--dll" && i + 1 < argc) { dllPath = argv[++i]; }
        else if (target.empty()) { target = a; }
        else {
            if (!extraArgs.empty()) extraArgs += L" ";
            extraArgs += L"\"" + a + L"\"";
        }
    }

    if (target.empty()) {
        wprintf(L"Usage: AvySafeLaunch.exe [--admin] [--stealth|--no-stealth] [--trace-ipc] [--freeze-time] [--pause] [--timeout <sec>] [--dll <path>] <target.exe> [args...]\n");
        return 1;
    }

    if (dllPath.empty()) {
        wchar_t selfDir[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, selfDir, MAX_PATH);
        std::wstring s(selfDir);
        size_t pos = s.find_last_of(L"\\/");
        dllPath = (pos != std::wstring::npos ? s.substr(0, pos + 1) : L"") + L"AvyWiperShield.dll";
    }

    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[ERROR] Shield DLL not found: %s\n", dllPath.c_str());
        return 2;
    }

    SetEnvironmentVariableW(L"AVY_STEALTH", stealth ? L"1" : L"0");
    SetEnvironmentVariableW(L"AVY_TRACE_IPC", traceIpc ? L"1" : L"0");
    SetEnvironmentVariableW(L"AVY_FREEZE_TIME", freezeTime ? L"1" : L"0");
    if (!useAdmin) {
        SetEnvironmentVariableW(L"__COMPAT_LAYER", L"RunAsInvoker");
    }

    std::wstring cmdLine = L"\"" + target + L"\"";
    if (!extraArgs.empty()) cmdLine += L" " + extraArgs;
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    // Working directory = target's folder
    std::wstring workDir = target;
    size_t sl = workDir.find_last_of(L"\\/");
    workDir = (sl != std::wstring::npos) ? workDir.substr(0, sl) : L".";

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    BOOL ok = FALSE;

    if (!useAdmin) {
        SAFER_LEVEL_HANDLE hLevel = nullptr;
        HANDLE hToken = nullptr;
        if (SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &hLevel, nullptr)) {
            if (SaferComputeTokenFromLevel(hLevel, nullptr, &hToken, 0, nullptr)) {
                // Remove ONLY SeShutdownPrivilege (preserve SeChangeNotifyPrivilege so DLL loading works!)
                LUID luid = {};
                if (LookupPrivilegeValueW(nullptr, L"SeShutdownPrivilege", &luid)) {
                    TOKEN_PRIVILEGES tp = {};
                    tp.PrivilegeCount = 1;
                    tp.Privileges[0].Luid = luid;
                    tp.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
                    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
                }
                wprintf(L"[SHIELD] Token stripped: Medium-IL (SAFER_LEVELID_NORMALUSER) + SeShutdownPrivilege REMOVED\n");
                ok = CreateProcessAsUserW(hToken, target.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                                          CREATE_SUSPENDED, nullptr, workDir.c_str(), &si, &pi);
                if (!ok && GetLastError() == 1314) {
                    wprintf(L"[SHIELD] CreateProcessAsUserW err=1314; falling back to RunAsInvoker CreateProcessW + Shield DLL.\n");
                    ok = CreateProcessW(target.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                                        CREATE_SUSPENDED, nullptr, workDir.c_str(), &si, &pi);
                }
                CloseHandle(hToken);
            }
            SaferCloseLevel(hLevel);
        }
    } else {
        wprintf(L"[SHIELD] --admin specified: stripping dangerous privileges (Shutdown/LoadDriver/Backup/Restore/ManageVolume/TakeOwnership) from child token!\n");
        HANDLE hCurTok = nullptr, hDupTok = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &hCurTok)) {
            if (DuplicateTokenEx(hCurTok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hDupTok)) {
                const wchar_t* kStrip[] = {
                    L"SeShutdownPrivilege", L"SeLoadDriverPrivilege",
                    L"SeBackupPrivilege", L"SeRestorePrivilege",
                    L"SeManageVolumePrivilege", L"SeTakeOwnershipPrivilege"
                };
                for (const wchar_t* pn : kStrip) {
                    LUID luid = {};
                    if (LookupPrivilegeValueW(nullptr, pn, &luid)) {
                        TOKEN_PRIVILEGES tp = {};
                        tp.PrivilegeCount = 1;
                        tp.Privileges[0].Luid = luid;
                        tp.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
                        AdjustTokenPrivileges(hDupTok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
                    }
                }
                ok = CreateProcessAsUserW(hDupTok, target.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                                          CREATE_SUSPENDED, nullptr, workDir.c_str(), &si, &pi);
                if (!ok) {
                    wprintf(L"[SHIELD] CreateProcessAsUserW(--admin stripped) err=%lu; falling back to CreateProcessW + Shield DLL.\n", GetLastError());
                    ok = CreateProcessW(target.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                                        CREATE_SUSPENDED, nullptr, workDir.c_str(), &si, &pi);
                }
                CloseHandle(hDupTok);
            }
            CloseHandle(hCurTok);
        }
        if (!ok) {
            ok = CreateProcessW(target.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                                CREATE_SUSPENDED, nullptr, workDir.c_str(), &si, &pi);
        }
    }

    if (!ok) {
        wprintf(L"[ERROR] Failed to launch target (err=%lu)\n", GetLastError());
        return 3;
    }

    wprintf(L"[SHIELD] Target created SUSPENDED: PID=%lu TID=%lu\n", pi.dwProcessId, pi.dwThreadId);

    // Queue LoadLibraryW(AvyWiperShield.dll) as an Early-Bird APC on the main suspended thread!
    // Runs right after LdrInitializeThunk (NtTestAlert) and BEFORE target entry point / VMP!
    size_t pathBytes = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID remoteMem = VirtualAllocEx(pi.hProcess, nullptr, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteMem || !WriteProcessMemory(pi.hProcess, remoteMem, dllPath.c_str(), pathBytes, nullptr)) {
        wprintf(L"[ERROR] Failed to write DLL path into target (err=%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 4;
    }
    PAPCFUNC pLoadLibW = (PAPCFUNC)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!QueueUserAPC(pLoadLibW, pi.hThread, (ULONG_PTR)remoteMem)) {
        wprintf(L"[ERROR] QueueUserAPC(LoadLibraryW) failed (err=%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        return 5;
    }
    wprintf(L"[SHIELD] Queued Early-Bird APC: LoadLibraryW('%s') BEFORE entry point\n", dllPath.c_str());

    if (pauseAttach) {
        wprintf(L"\n[PAUSE] Attach AvyHook (x64dbg) or WinDbg to PID %lu NOW.\n", pi.dwProcessId);
        wprintf(L"        TIP: Use Hardware Breakpoints (DR0-DR3) or System-DLL Breakpoints (NEVER INT3 inside VMP image!).\n");
        wprintf(L"        Press ENTER here to resume main thread...\n");
        getchar();
    }

    ResumeThread(pi.hThread);
    wprintf(L"[SHIELD] Target resumed (PID=%lu). Watching...\n", pi.dwProcessId);

    if (timeoutSec > 0) {
        DWORD wr = WaitForSingleObject(pi.hProcess, (DWORD)(timeoutSec * 1000));
        if (wr == WAIT_TIMEOUT) {
            wprintf(L"[SHIELD] Timeout (%ds) reached — cleanly terminating PID %lu.\n", timeoutSec, pi.dwProcessId);
            TerminateProcess(pi.hProcess, 0);
        } else {
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            wprintf(L"[SHIELD] Target exited cleanly with code 0x%lX.\n", ec);
        }
    } else {
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        wprintf(L"[SHIELD] Target exited with code 0x%lX.\n", ec);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
