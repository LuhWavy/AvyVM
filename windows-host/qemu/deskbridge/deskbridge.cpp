#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\AlexDeskBridge";
constexpr wchar_t kWndClass[] = L"AlexDeskBridgeMsgWnd";
constexpr wchar_t kTaskRunCmd[] = L"schtasks.exe /Run /TN \\UserDeskBridge";
constexpr UINT WM_APP_SET_TEXT = WM_APP + 1;
constexpr UINT WM_APP_SET_FILES = WM_APP + 2;
constexpr UINT_PTR kTimerCaptionGuard = 1;
constexpr size_t kMaxClipTextBytes = 2u * 1024u * 1024u;
constexpr size_t kMaxLineBytes = 8u * 1024u * 1024u;

struct PipeClient {
    HANDLE handle = INVALID_HANDLE_VALUE;
    HANDLE uploadHandle = INVALID_HANDLE_VALUE;
    std::wstring uploadPath;
    uint64_t uploadBytes = 0;
    std::mutex write_mtx;
    std::atomic<bool> subscribed{false};
    std::atomic<bool> alive{true};
};

struct SetTextReq {
    std::wstring text;
    bool ok = false;
    std::string err;
};

struct SetFilesReq {
    std::vector<std::wstring> paths;
    bool ok = false;
    std::string err;
};

HWND g_hwnd = nullptr;
DWORD g_lastSetSeq = 0;
std::mutex g_clients_mtx;
std::vector<std::shared_ptr<PipeClient>> g_clients;

std::string utf16ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

std::wstring utf8ToUtf16(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], needed);
    return out;
}

std::string base64Encode(const uint8_t* data, size_t len) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kTbl[v & 0x3F] : '=');
    }
    return out;
}

std::string base64Decode(const std::string& in) {
    int tbl[256];
    std::memset(tbl, -1, sizeof(tbl));
    const char* alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 64; ++i) tbl[static_cast<uint8_t>(alpha[i])] = i;
    std::string out;
    out.reserve((in.size() * 3) / 4);
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : in) {
        if (c == '=') break;
        int d = tbl[c];
        if (d == -1) continue;
        val = (val << 6) + static_cast<uint32_t>(d);
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

void skipWs(const std::string& s, size_t& pos) {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
        ++pos;
    }
}

bool parseJsonStringAt(const std::string& s, size_t& pos, std::string& out) {
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < s.size()) {
        char c = s[pos++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos >= s.size()) return false;
            char esc = s[pos++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos + 4 > s.size()) return false;
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        char h = s[pos++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp <= 0x7F) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp <= 0x7FF) {
                        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool findJsonKey(const std::string& json, const char* key, size_t& valuePos) {
    size_t pos = 0;
    skipWs(json, pos);
    if (pos >= json.size() || json[pos] != '{') return false;
    ++pos;
    std::string k;
    while (pos < json.size()) {
        skipWs(json, pos);
        if (pos >= json.size() || json[pos] == '}') return false;
        if (json[pos] == ',') { ++pos; continue; }
        if (!parseJsonStringAt(json, pos, k)) return false;
        skipWs(json, pos);
        if (pos >= json.size() || json[pos] != ':') return false;
        ++pos;
        skipWs(json, pos);
        if (k == key) {
            valuePos = pos;
            return true;
        }
        // Skip value
        if (pos >= json.size()) return false;
        if (json[pos] == '"') {
            std::string dummy;
            if (!parseJsonStringAt(json, pos, dummy)) return false;
        } else if (json[pos] == '[' || json[pos] == '{') {
            char openCh = json[pos];
            char closeCh = (openCh == '[') ? ']' : '}';
            int depth = 0;
            bool inStr = false;
            while (pos < json.size()) {
                char ch = json[pos++];
                if (inStr) {
                    if (ch == '\\' && pos < json.size()) ++pos;
                    else if (ch == '"') inStr = false;
                } else {
                    if (ch == '"') inStr = true;
                    else if (ch == openCh) ++depth;
                    else if (ch == closeCh) {
                        --depth;
                        if (depth == 0) break;
                    }
                }
            }
        } else {
            while (pos < json.size() && json[pos] != ',' && json[pos] != '}') ++pos;
        }
    }
    return false;
}

bool getJsonString(const std::string& json, const char* key, std::string& val) {
    size_t pos = 0;
    if (!findJsonKey(json, key, pos)) return false;
    return parseJsonStringAt(json, pos, val);
}

bool getJsonStringArray(const std::string& json, const char* key, std::vector<std::string>& out) {
    size_t pos = 0;
    if (!findJsonKey(json, key, pos)) return false;
    if (pos >= json.size() || json[pos] != '[') return false;
    ++pos;
    out.clear();
    while (pos < json.size()) {
        skipWs(json, pos);
        if (pos >= json.size()) return false;
        if (json[pos] == ']') { ++pos; return true; }
        if (json[pos] == ',') { ++pos; continue; }
        std::string item;
        if (!parseJsonStringAt(json, pos, item)) return false;
        out.push_back(std::move(item));
    }
    return false;
}

bool pipeWriteOverlapped(HANDLE hPipe, const char* data, DWORD len) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(hPipe, data, len, &written, &ov);
    if (!ok) {
        if (GetLastError() == ERROR_IO_PENDING) {
            ok = GetOverlappedResult(hPipe, &ov, &written, TRUE);
        }
    }
    CloseHandle(ov.hEvent);
    return ok && written == len;
}

class PipeLineReader {
public:
    explicit PipeLineReader(HANDLE hPipe) : hPipe_(hPipe) {
        hEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    ~PipeLineReader() {
        if (hEvent_) CloseHandle(hEvent_);
    }
    bool nextLine(std::string& line) {
        line.clear();
        while (true) {
            size_t nl = buf_.find('\n');
            if (nl != std::string::npos) {
                line.assign(buf_, 0, nl);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                buf_.erase(0, nl + 1);
                return true;
            }
            if (buf_.size() > kMaxLineBytes) return false;
            if (!hEvent_) return false;
            ResetEvent(hEvent_);
            char tmp[65536];
            OVERLAPPED ov{};
            ov.hEvent = hEvent_;
            DWORD got = 0;
            BOOL ok = ReadFile(hPipe_, tmp, sizeof(tmp), &got, &ov);
            if (!ok) {
                if (GetLastError() == ERROR_IO_PENDING) {
                    ok = GetOverlappedResult(hPipe_, &ov, &got, TRUE);
                }
            }
            if (!ok || got == 0) {
                if (!buf_.empty()) {
                    line.swap(buf_);
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    return !line.empty();
                }
                return false;
            }
            buf_.append(tmp, got);
        }
    }
private:
    HANDLE hPipe_;
    HANDLE hEvent_ = nullptr;
    std::string buf_;
};

bool pipeReadLineOverlapped(HANDLE hPipe, std::string& line) {
    PipeLineReader reader(hPipe);
    // Used for one-shot single-line replies
    return reader.nextLine(line);
}

void ensureParentDirs(const std::wstring& filePath) {
    size_t pos = 0;
    while ((pos = filePath.find_first_of(L"\\/", pos + 1)) != std::wstring::npos) {
        std::wstring sub = filePath.substr(0, pos);
        if (sub.size() >= 3 && sub.back() != L':') {
            CreateDirectoryW(sub.c_str(), nullptr);
        }
    }
}

bool sendLineToClient(const std::shared_ptr<PipeClient>& c, const std::string& jsonLine) {
    if (!c || !c->alive.load()) return false;
    std::string payload = jsonLine + "\n";
    std::lock_guard<std::mutex> lock(c->write_mtx);
    if (!c->alive.load() || c->handle == INVALID_HANDLE_VALUE) return false;
    if (!pipeWriteOverlapped(c->handle, payload.data(), static_cast<DWORD>(payload.size()))) {
        c->alive.store(false);
        return false;
    }
    return true;
}

void broadcastLine(const std::string& jsonLine) {
    std::vector<std::shared_ptr<PipeClient>> targets;
    {
        std::lock_guard<std::mutex> lock(g_clients_mtx);
        for (const auto& c : g_clients) {
            if (c->alive.load() && c->subscribed.load()) targets.push_back(c);
        }
    }
    for (const auto& c : targets) {
        sendLineToClient(c, jsonLine);
    }
}

bool setClipboardTextImpl(const std::wstring& text, std::string& err) {
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (OpenClipboard(g_hwnd)) {
            if (!EmptyClipboard()) {
                CloseClipboard();
                err = "EmptyClipboard failed";
                return false;
            }
            size_t bytes = (text.size() + 1) * sizeof(wchar_t);
            HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (!hMem) {
                CloseClipboard();
                err = "GlobalAlloc failed";
                return false;
            }
            void* ptr = GlobalLock(hMem);
            if (!ptr) {
                GlobalFree(hMem);
                CloseClipboard();
                err = "GlobalLock failed";
                return false;
            }
            std::memcpy(ptr, text.c_str(), bytes);
            GlobalUnlock(hMem);
            if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
                GlobalFree(hMem);
                CloseClipboard();
                err = "SetClipboardData failed";
                return false;
            }
            CloseClipboard();
            g_lastSetSeq = GetClipboardSequenceNumber();
            return true;
        }
        Sleep(20);
    }
    err = "OpenClipboard failed";
    return false;
}

bool setClipboardFilesImpl(const std::vector<std::wstring>& paths, std::string& err) {
    if (paths.empty()) {
        err = "empty paths";
        return false;
    }
    size_t totalChars = 1; // final double-null
    for (const auto& p : paths) {
        totalChars += p.size() + 1;
    }
    size_t bytes = sizeof(DROPFILES) + totalChars * sizeof(wchar_t);
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (OpenClipboard(g_hwnd)) {
            if (!EmptyClipboard()) {
                CloseClipboard();
                err = "EmptyClipboard failed";
                return false;
            }
            HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
            if (!hMem) {
                CloseClipboard();
                err = "GlobalAlloc failed";
                return false;
            }
            auto* df = static_cast<DROPFILES*>(GlobalLock(hMem));
            if (!df) {
                GlobalFree(hMem);
                CloseClipboard();
                err = "GlobalLock failed";
                return false;
            }
            df->pFiles = sizeof(DROPFILES);
            df->fWide = TRUE;
            wchar_t* dst = reinterpret_cast<wchar_t*>(reinterpret_cast<uint8_t*>(df) + sizeof(DROPFILES));
            for (const auto& p : paths) {
                std::memcpy(dst, p.c_str(), (p.size() + 1) * sizeof(wchar_t));
                dst += p.size() + 1;
            }
            *dst = L'\0';
            GlobalUnlock(hMem);
            if (!SetClipboardData(CF_HDROP, hMem)) {
                GlobalFree(hMem);
                CloseClipboard();
                err = "SetClipboardData(CF_HDROP) failed";
                return false;
            }
            CloseClipboard();
            g_lastSetSeq = GetClipboardSequenceNumber();
            return true;
        }
        Sleep(20);
    }
    err = "OpenClipboard failed";
    return false;
}

bool readClipboardTextUtf8(std::string& outUtf8) {
    outUtf8.clear();
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT)) return false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (OpenClipboard(g_hwnd)) {
            HANDLE hData = GetClipboardData(CF_UNICODETEXT);
            if (!hData) {
                CloseClipboard();
                return false;
            }
            const auto* wptr = static_cast<const wchar_t*>(GlobalLock(hData));
            if (!wptr) {
                CloseClipboard();
                return false;
            }
            std::wstring ws(wptr);
            GlobalUnlock(hData);
            CloseClipboard();
            outUtf8 = utf16ToUtf8(ws);
            if (outUtf8.size() > kMaxClipTextBytes) {
                outUtf8.resize(kMaxClipTextBytes);
            }
            return true;
        }
        Sleep(15);
    }
    return false;
}

bool readClipboardFilesUtf8(std::vector<std::string>& outPaths) {
    outPaths.clear();
    if (!IsClipboardFormatAvailable(CF_HDROP)) return false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (OpenClipboard(g_hwnd)) {
            HDROP hDrop = static_cast<HDROP>(GetClipboardData(CF_HDROP));
            if (!hDrop) {
                CloseClipboard();
                return false;
            }
            UINT count = DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
            for (UINT i = 0; i < count; ++i) {
                UINT len = DragQueryFileW(hDrop, i, nullptr, 0);
                if (len == 0) continue;
                std::wstring buf(len + 1, L'\0');
                if (DragQueryFileW(hDrop, i, &buf[0], len + 1) > 0) {
                    buf.resize(len);
                    outPaths.push_back(utf16ToUtf8(buf));
                }
            }
            CloseClipboard();
            return !outPaths.empty();
        }
        Sleep(15);
    }
    return false;
}

bool containsTokenCI(const std::wstring& hay, const wchar_t* needle) {
    std::wstring low = hay;
    for (wchar_t& ch : low) ch = static_cast<wchar_t>(towlower(ch));
    std::wstring n(needle);
    for (wchar_t& ch : n) ch = static_cast<wchar_t>(towlower(ch));
    return low.find(n) != std::wstring::npos;
}

BOOL CALLBACK enumAvyhookWindowsProc(HWND hwnd, LPARAM) {
    if (!IsWindowVisible(hwnd)) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return TRUE;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return TRUE;
    wchar_t exePath[MAX_PATH]{};
    DWORD sz = MAX_PATH;
    BOOL gotPath = QueryFullProcessImageNameW(hProc, 0, exePath, &sz);
    CloseHandle(hProc);
    if (!gotPath || sz == 0) return TRUE;

    const wchar_t* base = std::wcsrchr(exePath, L'\\');
    base = base ? (base + 1) : exePath;
    if (_wcsnicmp(base, L"AVYHOOK", 7) != 0) return TRUE;

    wchar_t title[512]{};
    int len = GetWindowTextW(hwnd, title, 511);
    if (len <= 0) return TRUE;
    std::wstring w(title, static_cast<size_t>(len));
    if (w == L"AVYHOOK") return TRUE;

    if (containsTokenCI(w, L"process monitor") ||
        containsTokenCI(w, L"process explorer") ||
        containsTokenCI(w, L"sysinternals") ||
        containsTokenCI(w, L"tcpview") ||
        containsTokenCI(w, L"detect it easy") ||
        containsTokenCI(w, L"pe-bear") ||
        containsTokenCI(w, L"x64dbg") ||
        containsTokenCI(w, L"x32dbg") ||
        containsTokenCI(w, L"windbg") ||
        containsTokenCI(w, L"dbgview") ||
        containsTokenCI(w, L"debugger")) {
        SetWindowTextW(hwnd, L"AVYHOOK");
    }
    return TRUE;
}

LRESULT CALLBACK msgWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            g_hwnd = hwnd;
            AddClipboardFormatListener(hwnd);
            SetTimer(hwnd, kTimerCaptionGuard, 500, nullptr);
            return 0;
        case WM_TIMER:
            if (wParam == kTimerCaptionGuard) {
                EnumWindows(enumAvyhookWindowsProc, 0);
            }
            return 0;
        case WM_APP_SET_TEXT: {
            auto* req = reinterpret_cast<SetTextReq*>(lParam);
            if (req) req->ok = setClipboardTextImpl(req->text, req->err);
            return 0;
        }
        case WM_APP_SET_FILES: {
            auto* req = reinterpret_cast<SetFilesReq*>(lParam);
            if (req) req->ok = setClipboardFilesImpl(req->paths, req->err);
            return 0;
        }
        case WM_CLIPBOARDUPDATE: {
            DWORD seq = GetClipboardSequenceNumber();
            if (seq == g_lastSetSeq) return 0;

            std::vector<std::string> files;
            if (readClipboardFilesUtf8(files)) {
                std::string json = "{\"t\":\"clip_files\",\"paths\":[";
                for (size_t i = 0; i < files.size(); ++i) {
                    if (i > 0) json.push_back(',');
                    json.push_back('"');
                    json += jsonEscape(files[i]);
                    json.push_back('"');
                }
                json += "]}";
                broadcastLine(json);
                return 0;
            }

            std::string txt;
            if (readClipboardTextUtf8(txt)) {
                std::string b64 = base64Encode(reinterpret_cast<const uint8_t*>(txt.data()), txt.size());
                broadcastLine("{\"t\":\"clip_text\",\"b64\":\"" + b64 + "\"}");
            }
            return 0;
        }
        case WM_DESTROY:
            KillTimer(hwnd, kTimerCaptionGuard);
            RemoveClipboardFormatListener(hwnd);
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void handleClientThread(std::shared_ptr<PipeClient> client) {
    PipeLineReader reader(client->handle);
    std::string line;
    while (reader.nextLine(line)) {
        if (line.empty()) continue;
        std::string type;
        if (!getJsonString(line, "t", type)) {
            sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"bad json\"}");
            continue;
        }

        if (type == "ping") {
            sendLineToClient(client, "{\"t\":\"pong\"}");
        } else if (type == "subscribe") {
            client->subscribed.store(true);
            sendLineToClient(client, "{\"t\":\"subscribed\"}");
        } else if (type == "get_text") {
            std::string txt;
            if (readClipboardTextUtf8(txt)) {
                std::string b64 = base64Encode(reinterpret_cast<const uint8_t*>(txt.data()), txt.size());
                sendLineToClient(client, "{\"t\":\"text\",\"b64\":\"" + b64 + "\"}");
            } else {
                sendLineToClient(client, "{\"t\":\"text\",\"b64\":\"\"}");
            }
        } else if (type == "set_text") {
            std::string b64;
            std::string utf8Text;
            if (getJsonString(line, "b64", b64)) {
                utf8Text = base64Decode(b64);
            } else if (!getJsonString(line, "text", utf8Text)) {
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"missing b64/text\"}");
                continue;
            }
            SetTextReq req;
            req.text = utf8ToUtf16(utf8Text);
            SendMessageW(g_hwnd, WM_APP_SET_TEXT, 0, reinterpret_cast<LPARAM>(&req));
            if (req.ok) sendLineToClient(client, "{\"t\":\"ok\"}");
            else sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"" + jsonEscape(req.err) + "\"}");
        } else if (type == "set_files") {
            std::vector<std::string> u8paths;
            if (!getJsonStringArray(line, "paths", u8paths) || u8paths.empty()) {
                std::vector<std::string> b64paths;
                if (getJsonStringArray(line, "paths_b64", b64paths)) {
                    for (const auto& b : b64paths) u8paths.push_back(base64Decode(b));
                }
            }
            if (u8paths.empty()) {
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"missing paths\"}");
                continue;
            }
            SetFilesReq req;
            for (const auto& p : u8paths) req.paths.push_back(utf8ToUtf16(p));
            SendMessageW(g_hwnd, WM_APP_SET_FILES, 0, reinterpret_cast<LPARAM>(&req));
            if (req.ok) sendLineToClient(client, "{\"t\":\"ok\"}");
            else sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"" + jsonEscape(req.err) + "\"}");
        } else if (type == "file_begin") {
            std::string u8path;
            if (!getJsonString(line, "path", u8path) || u8path.empty()) {
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"missing path\"}");
                continue;
            }
            if (client->uploadHandle != INVALID_HANDLE_VALUE) {
                CloseHandle(client->uploadHandle);
                client->uploadHandle = INVALID_HANDLE_VALUE;
            }
            std::wstring wpath = utf8ToUtf16(u8path);
            ensureParentDirs(wpath);
            HANDLE hFile = CreateFileW(
                wpath.c_str(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                nullptr,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
            if (hFile == INVALID_HANDLE_VALUE) {
                DWORD err = GetLastError();
                char buf[64];
                std::snprintf(buf, sizeof(buf), "CreateFileW failed (%lu)", err);
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"" + std::string(buf) + "\"}");
                continue;
            }
            client->uploadHandle = hFile;
            client->uploadPath = std::move(wpath);
            client->uploadBytes = 0;
            sendLineToClient(client, "{\"t\":\"ok\"}");
        } else if (type == "file_chunk") {
            if (client->uploadHandle == INVALID_HANDLE_VALUE) {
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"no active file_begin\"}");
                continue;
            }
            std::string b64;
            if (!getJsonString(line, "b64", b64)) {
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"missing b64\"}");
                continue;
            }
            std::string raw = base64Decode(b64);
            size_t off = 0;
            bool writeOk = true;
            while (off < raw.size()) {
                DWORD toWrite = static_cast<DWORD>(raw.size() - off);
                DWORD written = 0;
                if (!WriteFile(client->uploadHandle, raw.data() + off, toWrite, &written, nullptr) || written == 0) {
                    writeOk = false;
                    break;
                }
                off += written;
            }
            if (!writeOk) {
                CloseHandle(client->uploadHandle);
                client->uploadHandle = INVALID_HANDLE_VALUE;
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"WriteFile failed\"}");
            } else {
                client->uploadBytes += raw.size();
            }
        } else if (type == "file_end") {
            if (client->uploadHandle == INVALID_HANDLE_VALUE) {
                sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"no active upload\"}");
                continue;
            }
            CloseHandle(client->uploadHandle);
            client->uploadHandle = INVALID_HANDLE_VALUE;
            std::string stageClip;
            if (getJsonString(line, "stage_clip", stageClip) && stageClip == "1") {
                SetFilesReq req;
                req.paths.push_back(client->uploadPath);
                SendMessageW(g_hwnd, WM_APP_SET_FILES, 0, reinterpret_cast<LPARAM>(&req));
            }
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(client->uploadBytes));
            sendLineToClient(
                client,
                "{\"t\":\"file_saved\",\"bytes\":" + std::string(buf) + ",\"path\":\"" + jsonEscape(utf16ToUtf8(client->uploadPath)) + "\"}");
        } else if (type == "file_abort") {
            if (client->uploadHandle != INVALID_HANDLE_VALUE) {
                CloseHandle(client->uploadHandle);
                client->uploadHandle = INVALID_HANDLE_VALUE;
                if (!client->uploadPath.empty()) DeleteFileW(client->uploadPath.c_str());
            }
            client->uploadPath.clear();
            client->uploadBytes = 0;
            sendLineToClient(client, "{\"t\":\"ok\"}");
        } else {
            sendLineToClient(client, "{\"t\":\"err\",\"msg\":\"unknown type\"}");
        }
    }

    if (client->uploadHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(client->uploadHandle);
        client->uploadHandle = INVALID_HANDLE_VALUE;
    }

    client->alive.store(false);
    {
        std::lock_guard<std::mutex> lock(g_clients_mtx);
        for (auto it = g_clients.begin(); it != g_clients.end(); ++it) {
            if (it->get() == client.get()) {
                g_clients.erase(it);
                break;
            }
        }
    }
    DisconnectNamedPipe(client->handle);
    CloseHandle(client->handle);
    client->handle = INVALID_HANDLE_VALUE;
}

void pipeServerLoop() {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    PSECURITY_DESCRIPTOR pSD = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)S:(ML;;NW;;;ME)",
            SDDL_REVISION_1,
            &pSD,
            nullptr)) {
        sa.lpSecurityDescriptor = pSD;
    }

    while (true) {
        HANDLE hPipe = CreateNamedPipeW(
            kPipeName,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            pSD ? &sa : nullptr);
        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(250);
            continue;
        }

        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL connected = ConnectNamedPipe(hPipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                DWORD dummy = 0;
                connected = GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
            } else if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            }
        }
        CloseHandle(ov.hEvent);

        if (!connected) {
            CloseHandle(hPipe);
            Sleep(50);
            continue;
        }

        auto client = std::make_shared<PipeClient>();
        client->handle = hPipe;
        {
            std::lock_guard<std::mutex> lock(g_clients_mtx);
            g_clients.push_back(client);
        }
        std::thread(handleClientThread, client).detach();
    }
}

int runDaemon() {
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\AlexDeskBridgeDaemon");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        if (hMutex) CloseHandle(hMutex);
        return 0;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = msgWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kWndClass;
    if (!RegisterClassExW(&wc)) return 1;

    HWND hwnd = CreateWindowExW(0, kWndClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;

    std::thread(pipeServerLoop).detach();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (hMutex) CloseHandle(hMutex);
    return 0;
}

void triggerScheduledDaemon() {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = kTaskRunCmd;
    if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

HANDLE connectPipeEnsuringDaemon() {
    bool triggered = false;
    for (int i = 0; i < 40; ++i) {
        HANDLE hPipe = CreateFileW(
            kPipeName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) return hPipe;
        DWORD err = GetLastError();
        if ((err == ERROR_FILE_NOT_FOUND || err == ERROR_PIPE_BUSY) && !triggered) {
            triggerScheduledDaemon();
            triggered = true;
        }
        WaitNamedPipeW(kPipeName, 150);
        Sleep(100);
    }
    return INVALID_HANDLE_VALUE;
}

int runRelay() {
    HANDLE hPipe = connectPipeEnsuringDaemon();
    if (hPipe == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "deskbridge pipe unavailable\n");
        return 2;
    }

    std::mutex pipeWriteMtx;
    {
        const char subMsg[] = "{\"t\":\"subscribe\"}\n";
        std::lock_guard<std::mutex> lock(pipeWriteMtx);
        pipeWriteOverlapped(hPipe, subMsg, static_cast<DWORD>(sizeof(subMsg) - 1));
    }

    std::atomic<bool> stop{false};

    // Thread: pipe -> stdout
    std::thread reader([&]() {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        PipeLineReader pipeReader(hPipe);
        std::string line;
        while (!stop.load() && pipeReader.nextLine(line)) {
            if (line.find("\"t\":\"subscribed\"") != std::string::npos) continue;
            std::string out = line + "\n";
            DWORD written = 0;
            if (!WriteFile(hOut, out.data(), static_cast<DWORD>(out.size()), &written, nullptr)) break;
            FlushFileBuffers(hOut);
        }
        stop.store(true);
    });

    // Main thread: stdin -> pipe (buffered 64 KiB reads for fast file chunk streaming)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    std::string inBuf;
    char buf[65536];
    DWORD got = 0;
    while (!stop.load() && ReadFile(hIn, buf, sizeof(buf), &got, nullptr) && got > 0) {
        inBuf.append(buf, got);
        size_t nl = 0;
        while ((nl = inBuf.find('\n')) != std::string::npos) {
            std::string line(inBuf, 0, nl);
            inBuf.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) {
                std::string msg = line + "\n";
                std::lock_guard<std::mutex> lock(pipeWriteMtx);
                if (!pipeWriteOverlapped(hPipe, msg.data(), static_cast<DWORD>(msg.size()))) {
                    stop.store(true);
                    break;
                }
            }
        }
    }

    stop.store(true);
    CancelIoEx(hPipe, nullptr);
    CloseHandle(hPipe);
    if (reader.joinable()) reader.join();
    return 0;
}

int runSetFilesOneShot(int argc, wchar_t** argv) {
    if (argc < 3) return 1;
    HANDLE hPipe = connectPipeEnsuringDaemon();
    if (hPipe == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "deskbridge pipe unavailable\n");
        return 2;
    }
    std::string json = "{\"t\":\"set_files\",\"paths\":[";
    for (int i = 2; i < argc; ++i) {
        if (i > 2) json.push_back(',');
        json.push_back('"');
        json += jsonEscape(utf16ToUtf8(argv[i]));
        json.push_back('"');
    }
    json += "]}\n";
    if (!pipeWriteOverlapped(hPipe, json.data(), static_cast<DWORD>(json.size()))) {
        CloseHandle(hPipe);
        return 3;
    }
    std::string resp;
    bool ok = pipeReadLineOverlapped(hPipe, resp);
    CloseHandle(hPipe);
    if (!ok) return 4;
    std::printf("%s\n", resp.c_str());
    return (resp.find("\"t\":\"ok\"") != std::string::npos) ? 0 : 5;
}

int runPingOneShot() {
    HANDLE hPipe = connectPipeEnsuringDaemon();
    if (hPipe == INVALID_HANDLE_VALUE) return 2;
    const char pingMsg[] = "{\"t\":\"ping\"}\n";
    if (!pipeWriteOverlapped(hPipe, pingMsg, static_cast<DWORD>(sizeof(pingMsg) - 1))) {
        CloseHandle(hPipe);
        return 3;
    }
    std::string resp;
    bool ok = pipeReadLineOverlapped(hPipe, resp);
    CloseHandle(hPipe);
    if (!ok) return 4;
    std::printf("%s\n", resp.c_str());
    return (resp.find("\"t\":\"pong\"") != std::string::npos) ? 0 : 5;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2) {
        std::wstring mode = argv[1];
        if (mode == L"--daemon") return runDaemon();
        if (mode == L"--relay") return runRelay();
        if (mode == L"--set-files") return runSetFilesOneShot(argc, argv);
        if (mode == L"--ping") return runPingOneShot();
    }
    return runDaemon();
}
