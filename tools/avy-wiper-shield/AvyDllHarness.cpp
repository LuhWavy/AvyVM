// AvyDllHarness.cpp - Safe Defensive Dynamic-Analysis Host Process for DX12 / Native x64 DLLs
// Can be named cod.exe (or any target host) inside an isolated lab folder to inspect DLL behavior
// under AvyWiperShield + AvyHook (x64dbg) / WinDbg without modifying or cracking the target DLL.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <cstdio>
#include <cstdint>
#include <string>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "d3d12.lib")
#pragma comment(lib, "dxgi.lib")

struct Dx12Ctx {
    HWND hwnd = nullptr;
    IDXGIFactory4* factory = nullptr;
    ID3D12Device* device = nullptr;
    ID3D12CommandQueue* queue = nullptr;
    IDXGISwapChain3* swapChain = nullptr;
};

static LRESULT CALLBACK DummyWndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static bool InitDummyDx12(Dx12Ctx& ctx, const wchar_t* title) {
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DummyWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"CoD";
    RegisterClassExW(&wc);

    ctx.hwnd = CreateWindowExW(0, L"CoD", title, WS_OVERLAPPEDWINDOW,
                               CW_USEDEFAULT, CW_USEDEFAULT, 640, 360,
                               nullptr, nullptr, wc.hInstance, nullptr);
    if (!ctx.hwnd) return false;
    ShowWindow(ctx.hwnd, SW_SHOWMINNOACTIVE);

    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&ctx.factory)))) return false;

    // Try hardware adapter first; fall back to WARP software adapter (works reliably inside QEMU VMs!)
    IDXGIAdapter* adapter = nullptr;
    if (FAILED(D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&ctx.device)))) {
        if (SUCCEEDED(ctx.factory->EnumWarpAdapter(IID_PPV_ARGS(&adapter)))) {
            D3D12CreateDevice(adapter, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&ctx.device));
            adapter->Release();
        }
    }
    if (!ctx.device) return false;

    D3D12_COMMAND_QUEUE_DESC qd = {};
    qd.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    if (FAILED(ctx.device->CreateCommandQueue(&qd, IID_PPV_ARGS(&ctx.queue)))) return false;

    DXGI_SWAP_CHAIN_DESC1 scd = {};
    scd.BufferCount = 2;
    scd.Width = 640;
    scd.Height = 360;
    scd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    scd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    scd.SampleDesc.Count = 1;

    IDXGISwapChain1* sc1 = nullptr;
    if (FAILED(ctx.factory->CreateSwapChainForHwnd(ctx.queue, ctx.hwnd, &scd, nullptr, nullptr, &sc1))) {
        return false;
    }
    sc1->QueryInterface(IID_PPV_ARGS(&ctx.swapChain));
    sc1->Release();
    return ctx.swapChain != nullptr;
}

static void PrintDllInfo(HMODULE mod) {
    if (!mod) return;
    BYTE* base = (BYTE*)mod;
    auto* dos = (IMAGE_DOS_HEADER*)base;
    auto* nt  = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    uint64_t ep = (uint64_t)base + nt->OptionalHeader.AddressOfEntryPoint;
    wprintf(L"[HARNESS] Loaded Base       : 0x%016llX\n", (unsigned long long)base);
    wprintf(L"[HARNESS] DllMain (OEP)     : 0x%016llX (RVA +0x%X)\n",
            (unsigned long long)ep, nt->OptionalHeader.AddressOfEntryPoint);

    auto& expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress && expDir.Size) {
        auto* exp = (IMAGE_EXPORT_DIRECTORY*)(base + expDir.VirtualAddress);
        auto* names = (DWORD*)(base + exp->AddressOfNames);
        auto* ords  = (WORD*)(base + exp->AddressOfNameOrdinals);
        auto* funcs = (DWORD*)(base + exp->AddressOfFunctions);
        wprintf(L"[HARNESS] Exported Symbols  : %lu\n", exp->NumberOfNames);
        for (DWORD i = 0; i < exp->NumberOfNames && i < 16; i++) {
            const char* nm = (const char*)(base + names[i]);
            uint64_t fnVa = (uint64_t)base + funcs[ords[i]];
            wprintf(L"            - %S @ 0x%016llX (RVA +0x%X)\n", nm, (unsigned long long)fnVa, funcs[ords[i]]);
        }
    }
}

int wmain(int argc, wchar_t** argv) {
    bool useDx12 = false;
    bool pauseBeforeLoad = false;
    bool pauseAfterLoad = false;
    int keepAliveSec = 8;
    std::wstring dllPath;

    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--d3d12") useDx12 = true;
        else if (a == L"--pause") pauseBeforeLoad = true;
        else if (a == L"--pause-after") pauseAfterLoad = true;
        else if (a == L"--keep-alive" && i + 1 < argc) keepAliveSec = _wtoi(argv[++i]);
        else if (dllPath.empty()) dllPath = a;
    }

    if (dllPath.empty()) {
        wprintf(L"Usage: AvyDllHarness.exe [--d3d12] [--pause] [--pause-after] [--keep-alive <sec>] <target.dll>\n");
        return 1;
    }

    wchar_t selfName[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, selfName, MAX_PATH);
    wprintf(L"[HARNESS] Host Process : %s (PID=%lu)\n", selfName, GetCurrentProcessId());
    wprintf(L"[HARNESS] Target DLL   : %s\n", dllPath.c_str());

    Dx12Ctx dx;
    if (useDx12) {
        if (InitDummyDx12(dx, L"Call of Duty\x00AE")) {
            void** vtbl = *(void***)dx.swapChain;
            wprintf(L"[HARNESS] DirectX 12   : READY (ID3D12Device=0x%p, SwapChain3=0x%p, Present[8]=0x%p)\n",
                    dx.device, dx.swapChain, vtbl[8]);
        } else {
            wprintf(L"[HARNESS] DirectX 12   : Init failed (continuing without SwapChain)\n");
        }
    }

    if (pauseBeforeLoad) {
        wprintf(L"\n[PAUSE] Attach AvyHook (x64dbg) or WinDbg to PID %lu NOW.\n", GetCurrentProcessId());
        wprintf(L"        TIP: Enable 'Break on DLL Load' or set breakpoints on:\n");
        wprintf(L"             ntdll!NtOpenSection, wininet!HttpOpenRequestW, kernelbase!OutputDebugStringA\n");
        wprintf(L"        Press ENTER to call LoadLibraryW('%s')...\n", dllPath.c_str());
        getchar();
    }

    wprintf(L"[HARNESS] Calling LoadLibraryW...\n");
    HMODULE mod = LoadLibraryW(dllPath.c_str());
    if (!mod) {
        wprintf(L"[HARNESS] LoadLibraryW FAILED (err=%lu)\n", GetLastError());
        return 2;
    }
    PrintDllInfo(mod);

    if (pauseAfterLoad) {
        wprintf(L"\n[PAUSE-AFTER] DLL loaded at 0x%p. Inspect in debugger, then press ENTER to continue...\n", mod);
        getchar();
    }

    wprintf(L"[HARNESS] Running message + DX12 Present loop for %d seconds...\n", keepAliveSec);
    ULONGLONG endTick = GetTickCount64() + (ULONGLONG)keepAliveSec * 1000ULL;
    int frames = 0;
    while (GetTickCount64() < endTick) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (dx.swapChain) {
            dx.swapChain->Present(0, 0);
            frames++;
        }
        Sleep(33);
    }
    wprintf(L"[HARNESS] Finished (%d DX12 frames rendered). Exiting cleanly.\n", frames);

    if (dx.swapChain) dx.swapChain->Release();
    if (dx.queue) dx.queue->Release();
    if (dx.device) dx.device->Release();
    if (dx.factory) dx.factory->Release();
    if (dx.hwnd) DestroyWindow(dx.hwnd);
    return 0;
}
