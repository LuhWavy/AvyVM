#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <imagehlp.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

void padDword(std::vector<uint8_t>& buf) {
    while ((buf.size() & 3u) != 0) buf.push_back(0);
}

void pushU16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void pushWStr(std::vector<uint8_t>& buf, const std::wstring& s) {
    for (wchar_t c : s) pushU16(buf, static_cast<uint16_t>(c));
    pushU16(buf, 0);
}

size_t beginBlock(std::vector<uint8_t>& buf, uint16_t wValueLength, uint16_t wType, const std::wstring& key) {
    padDword(buf);
    size_t start = buf.size();
    pushU16(buf, 0);             // wLength placeholder
    pushU16(buf, wValueLength);  // wValueLength
    pushU16(buf, wType);         // wType (0=bin, 1=text)
    pushWStr(buf, key);
    padDword(buf);
    return start;
}

void endBlock(std::vector<uint8_t>& buf, size_t start) {
    uint16_t len = static_cast<uint16_t>(buf.size() - start);
    buf[start] = static_cast<uint8_t>(len & 0xFF);
    buf[start + 1] = static_cast<uint8_t>((len >> 8) & 0xFF);
}

void addVersionString(std::vector<uint8_t>& buf, const std::wstring& key, const std::wstring& val) {
    uint16_t valChars = static_cast<uint16_t>(val.size() + 1);
    size_t blk = beginBlock(buf, valChars, 1, key);
    pushWStr(buf, val);
    endBlock(buf, blk);
}

std::vector<uint8_t> buildNeutralVersionResource(const std::wstring& origFilename) {
    std::vector<uint8_t> buf;
    buf.reserve(1024);

    VS_FIXEDFILEINFO ffi{};
    ffi.dwSignature = 0xFEEF04BDU;
    ffi.dwStrucVersion = 0x00010000U;
    ffi.dwFileVersionMS = 0x00010000U;
    ffi.dwFileVersionLS = 0x00000000U;
    ffi.dwProductVersionMS = 0x00010000U;
    ffi.dwProductVersionLS = 0x00000000U;
    ffi.dwFileFlagsMask = VS_FFI_FILEFLAGSMASK;
    ffi.dwFileFlags = 0;
    ffi.dwFileOS = VOS_NT_WINDOWS32;
    ffi.dwFileType = VFT_APP;
    ffi.dwFileSubtype = 0;

    size_t root = beginBlock(buf, static_cast<uint16_t>(sizeof(VS_FIXEDFILEINFO)), 0, L"VS_VERSION_INFO");
    const auto* rawFfi = reinterpret_cast<const uint8_t*>(&ffi);
    buf.insert(buf.end(), rawFfi, rawFfi + sizeof(VS_FIXEDFILEINFO));

    size_t sfi = beginBlock(buf, 0, 1, L"StringFileInfo");
    size_t st = beginBlock(buf, 0, 1, L"040904B0");
    addVersionString(buf, L"CompanyName", L"AvyVM");
    addVersionString(buf, L"FileDescription", L"AVYHOOK Runtime");
    addVersionString(buf, L"FileVersion", L"1.0.0.0");
    addVersionString(buf, L"InternalName", origFilename);
    addVersionString(buf, L"LegalCopyright", L"AvyVM");
    addVersionString(buf, L"OriginalFilename", origFilename);
    addVersionString(buf, L"ProductName", L"AVYHOOK");
    addVersionString(buf, L"ProductVersion", L"1.0.0.0");
    endBlock(buf, st);
    endBlock(buf, sfi);

    size_t vfi = beginBlock(buf, 0, 1, L"VarFileInfo");
    size_t tr = beginBlock(buf, 4, 0, L"Translation");
    pushU16(buf, 0x0409);
    pushU16(buf, 0x04B0);
    endBlock(buf, tr);
    endBlock(buf, vfi);

    endBlock(buf, root);
    return buf;
}

BOOL CALLBACK enumLangProc(HMODULE, LPCWSTR, LPCWSTR, WORD wLanguage, LONG_PTR lParam) {
    auto* langs = reinterpret_cast<std::vector<WORD>*>(lParam);
    langs->push_back(wLanguage);
    return TRUE;
}

bool stripSecurityDirectoryAndFixChecksum(const std::wstring& path) {
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READWRITE, 0, 0, nullptr);
    if (!hMap) {
        CloseHandle(hFile);
        return false;
    }
    auto* base = static_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 0));
    if (!base) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        return false;
    }

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        auto* nt32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
        if (nt32->Signature == IMAGE_NT_SIGNATURE) {
            if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                auto* nt64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(nt32);
                if (nt64->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
                    nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
                    nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;
                }
            } else if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                if (nt32->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
                    nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
                    nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;
                }
            }
        }
    }

    FlushViewOfFile(base, 0);
    UnmapViewOfFile(base);
    CloseHandle(hMap);
    CloseHandle(hFile);

    DWORD oldSum = 0, newSum = 0;
    if (MapFileAndCheckSumW(path.c_str(), &oldSum, &newSum) == CHECKSUM_SUCCESS) {
        // MapFileAndCheckSumW only computes; write CheckSum back
        HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE hm = CreateFileMappingW(hf, nullptr, PAGE_READWRITE, 0, 0, nullptr);
            if (hm) {
                auto* b = static_cast<uint8_t*>(MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 0));
                if (b) {
                    auto* d = reinterpret_cast<IMAGE_DOS_HEADER*>(b);
                    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(b + d->e_lfanew);
                    nt->OptionalHeader.CheckSum = newSum;
                    FlushViewOfFile(b, 0);
                    UnmapViewOfFile(b);
                }
                CloseHandle(hm);
            }
            CloseHandle(hf);
        }
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 4) {
        std::fwprintf(stderr, L"Usage: avyhook_scrub.exe <src.exe> <dst.exe> <OriginalFilename>\n");
        return 1;
    }

    std::wstring src = argv[1];
    std::wstring dst = argv[2];
    std::wstring origName = argv[3];

    if (_wcsicmp(src.c_str(), dst.c_str()) != 0) {
        if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
            std::fwprintf(stderr, L"CopyFileW failed (%lu)\n", GetLastError());
            return 2;
        }
    }

    // Read existing RT_VERSION language IDs so we remove all old VERSIONINFO entries
    std::vector<WORD> existingLangs;
    HMODULE hMod = LoadLibraryExW(dst.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE);
    if (hMod) {
        EnumResourceLanguagesW(hMod, RT_VERSION, MAKEINTRESOURCEW(1), enumLangProc, reinterpret_cast<LONG_PTR>(&existingLangs));
        FreeLibrary(hMod);
    }

    std::vector<uint8_t> verBlob = buildNeutralVersionResource(origName);
    HANDLE hUpd = BeginUpdateResourceW(dst.c_str(), FALSE);
    if (!hUpd) {
        std::fwprintf(stderr, L"BeginUpdateResourceW failed (%lu)\n", GetLastError());
        return 3;
    }

    for (WORD lang : existingLangs) {
        UpdateResourceW(hUpd, RT_VERSION, MAKEINTRESOURCEW(1), lang, nullptr, 0);
    }
    WORD enUs = MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
    if (!UpdateResourceW(hUpd, RT_VERSION, MAKEINTRESOURCEW(1), enUs, verBlob.data(), static_cast<DWORD>(verBlob.size()))) {
        EndUpdateResourceW(hUpd, TRUE);
        std::fwprintf(stderr, L"UpdateResourceW failed (%lu)\n", GetLastError());
        return 4;
    }
    if (!EndUpdateResourceW(hUpd, FALSE)) {
        std::fwprintf(stderr, L"EndUpdateResourceW failed (%lu)\n", GetLastError());
        return 5;
    }

    if (!stripSecurityDirectoryAndFixChecksum(dst)) {
        std::fwprintf(stderr, L"stripSecurityDirectory failed\n");
        return 6;
    }
    return 0;
}
