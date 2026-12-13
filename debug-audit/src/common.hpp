#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace dbgaudit {

enum class Status {
    CLEAR = 0,
    INFO = 1,
    WARNING = 2,
    DETECTED = 3
};

struct CheckResult {
    std::string id;
    std::string category;
    std::string name;
    Status status = Status::CLEAR;
    bool detected = false;
    std::string raw_value;
    std::string detail;
};

struct AuditMetadata {
    uint32_t current_pid = 0;
    uint32_t parent_pid = 0;
    std::string current_image;
    std::string parent_image;
    std::string parent_path;
    std::string arch = "x64";
};

struct AuditSummary {
    size_t total_checks = 0;
    size_t clear_count = 0;
    size_t info_count = 0;
    size_t warning_count = 0;
    size_t detected_count = 0;
    std::string verdict;
};

inline const char* status_to_string(Status s) noexcept {
    switch (s) {
        case Status::CLEAR:    return "CLEAR";
        case Status::INFO:     return "INFO";
        case Status::WARNING:  return "WARNING";
        case Status::DETECTED: return "DETECTED";
    }
    return "UNKNOWN";
}

inline CheckResult make_result(
    std::string id,
    std::string category,
    std::string name,
    Status status,
    std::string raw_value,
    std::string detail) {
    CheckResult r;
    r.id = std::move(id);
    r.category = std::move(category);
    r.name = std::move(name);
    r.status = status;
    r.detected = (status == Status::DETECTED);
    r.raw_value = std::move(raw_value);
    r.detail = std::move(detail);
    return r;
}

inline std::string wide_to_utf8(std::wstring_view ws) {
    if (ws.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

inline std::string to_lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline bool contains_ci(std::string_view haystack, std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    const std::string h = to_lower_ascii(haystack);
    const std::string n = to_lower_ascii(needle);
    return h.find(n) != std::string::npos;
}

inline std::string format_hex(uint64_t value, int width = 0) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase;
    if (width > 0) {
        oss << std::setw(width) << std::setfill('0');
    }
    oss << value;
    return oss.str();
}

inline std::string json_escape(std::string_view sv) {
    std::string out;
    out.reserve(sv.size() + 16);
    for (unsigned char c : sv) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

inline bool enable_console_ansi() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE || hOut == nullptr) {
        return false;
    }
    DWORD mode = 0;
    if (!GetConsoleMode(hOut, &mode)) {
        return false;
    }
    return SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
}

inline AuditSummary compute_summary(const std::vector<CheckResult>& results) {
    AuditSummary s;
    s.total_checks = results.size();
    for (const auto& r : results) {
        switch (r.status) {
            case Status::CLEAR:    ++s.clear_count;    break;
            case Status::INFO:     ++s.info_count;     break;
            case Status::WARNING:  ++s.warning_count;  break;
            case Status::DETECTED: ++s.detected_count; break;
        }
    }
    if (s.detected_count > 0) {
        s.verdict = "DEBUGGER_INDICATORS_PRESENT";
    } else if (s.warning_count > 0) {
        s.verdict = "ANALYSIS_ARTIFACTS_WARNING";
    } else {
        s.verdict = "CLEAN_NO_DEBUGGER_INDICATORS";
    }
    return s;
}

inline std::string render_json(
    const std::vector<CheckResult>& results,
    const AuditMetadata& meta,
    const AuditSummary& summary) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"tool\": \"anti-debug-audit\",\n";
    oss << "  \"version\": \"1.0.0\",\n";
    oss << "  \"mode\": \"read-only-diagnostic\",\n";
    oss << "  \"environment\": {\n";
    oss << "    \"arch\": \"" << json_escape(meta.arch) << "\",\n";
    oss << "    \"pid\": " << meta.current_pid << ",\n";
    oss << "    \"image\": \"" << json_escape(meta.current_image) << "\",\n";
    oss << "    \"parent_pid\": " << meta.parent_pid << ",\n";
    oss << "    \"parent_image\": \"" << json_escape(meta.parent_image) << "\",\n";
    oss << "    \"parent_path\": \"" << json_escape(meta.parent_path) << "\"\n";
    oss << "  },\n";
    oss << "  \"summary\": {\n";
    oss << "    \"total_checks\": " << summary.total_checks << ",\n";
    oss << "    \"clear\": " << summary.clear_count << ",\n";
    oss << "    \"info\": " << summary.info_count << ",\n";
    oss << "    \"warning\": " << summary.warning_count << ",\n";
    oss << "    \"detected\": " << summary.detected_count << ",\n";
    oss << "    \"verdict\": \"" << json_escape(summary.verdict) << "\"\n";
    oss << "  },\n";
    oss << "  \"checks\": [\n";
    for (size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        oss << "    {\n";
        oss << "      \"id\": \"" << json_escape(r.id) << "\",\n";
        oss << "      \"category\": \"" << json_escape(r.category) << "\",\n";
        oss << "      \"name\": \"" << json_escape(r.name) << "\",\n";
        oss << "      \"status\": \"" << status_to_string(r.status) << "\",\n";
        oss << "      \"detected\": " << (r.detected ? "true" : "false") << ",\n";
        oss << "      \"raw_value\": \"" << json_escape(r.raw_value) << "\",\n";
        oss << "      \"detail\": \"" << json_escape(r.detail) << "\"\n";
        oss << "    }" << ((i + 1 < results.size()) ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

inline void render_table(
    const std::vector<CheckResult>& results,
    const AuditMetadata& meta,
    const AuditSummary& summary,
    bool verbose,
    bool use_color) {
    const char* c_reset  = use_color ? "\x1b[0m"  : "";
    const char* c_bold   = use_color ? "\x1b[1m"  : "";
    const char* c_green  = use_color ? "\x1b[32m" : "";
    const char* c_cyan   = use_color ? "\x1b[36m" : "";
    const char* c_yellow = use_color ? "\x1b[33m" : "";
    const char* c_red    = use_color ? "\x1b[31m" : "";

    auto color_for = [&](Status st) -> const char* {
        switch (st) {
            case Status::CLEAR:    return c_green;
            case Status::INFO:     return c_cyan;
            case Status::WARNING:  return c_yellow;
            case Status::DETECTED: return c_red;
        }
        return c_reset;
    };

    std::cout << c_bold << "=== anti-debug-audit (Read-Only Windows Debugger Indicator Benchmark) ===" << c_reset << "\n";
    std::cout << "Process : " << meta.current_image << " (PID " << meta.current_pid << ", " << meta.arch << ")\n";
    std::cout << "Parent  : " << meta.parent_image << " (PID " << meta.parent_pid << ")";
    if (!meta.parent_path.empty()) {
        std::cout << " [" << meta.parent_path << "]";
    }
    std::cout << "\n\n";

    std::cout << std::left
              << std::setw(8)  << "ID"
              << std::setw(18) << "CATEGORY"
              << std::setw(10) << "STATUS"
              << std::setw(36) << "CHECK"
              << "DETAIL\n";
    std::cout << std::string(112, '-') << "\n";

    for (const auto& r : results) {
        std::cout << std::left
                  << std::setw(8)  << r.id
                  << std::setw(18) << r.category
                  << color_for(r.status) << std::setw(10) << status_to_string(r.status) << c_reset
                  << std::setw(36) << r.name
                  << r.detail << "\n";
        if (verbose && !r.raw_value.empty()) {
            std::cout << "        raw=" << r.raw_value << "\n";
        }
    }

    std::cout << "\n" << c_bold << "Summary: " << c_reset
              << "total=" << summary.total_checks
              << " | " << c_green  << "clear="    << summary.clear_count    << c_reset
              << " | " << c_cyan   << "info="     << summary.info_count     << c_reset
              << " | " << c_yellow << "warning="  << summary.warning_count  << c_reset
              << " | " << c_red    << "detected=" << summary.detected_count << c_reset
              << " | verdict=" << c_bold << summary.verdict << c_reset << "\n";
}

} // namespace dbgaudit
