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

namespace vmaudit {

enum class Severity {
    PASS = 0,
    INFO = 1,
    SOFT_WARNING = 2,
    HARD_VM_DETECT = 3
};

struct CheckResult {
    std::string id;
    std::string category;
    std::string name;
    Severity severity = Severity::PASS;
    bool vmp_relevant = false;
    bool detected = false;
    std::string detail;
    std::string remediation;
};

struct AuditContext {
    bool is_intel = false;
    bool is_amd = false;
    bool hypervisor_bit = false;
    bool is_host_vbs_root = false;
    std::string cpu_vendor;
    std::string cpu_brand;
    std::string hv_vendor;
    uint32_t logical_processors = 0;
    uint32_t smbios_core_count = 0;
    uint32_t max_basic_leaf = 0;
};

struct AuditSummary {
    size_t total_checks = 0;
    size_t pass_count = 0;
    size_t info_count = 0;
    size_t soft_warning_count = 0;
    size_t hard_detect_count = 0;
    size_t vmp_total = 0;
    size_t vmp_hard_detects = 0;
    size_t vmp_soft_warnings = 0;
    bool vmp_pass = true;
    bool general_pass = true;
    int stealth_score = 100;
    std::string verdict;
};

inline const char* severity_to_string(Severity s) noexcept {
    switch (s) {
        case Severity::PASS:           return "PASS";
        case Severity::INFO:           return "INFO";
        case Severity::SOFT_WARNING:   return "SOFT_WARNING";
        case Severity::HARD_VM_DETECT: return "HARD_VM_DETECT";
    }
    return "UNKNOWN";
}

inline CheckResult make_result(
    std::string id,
    std::string category,
    std::string name,
    Severity severity,
    bool vmp_relevant,
    std::string detail,
    std::string remediation = "") {
    CheckResult r;
    r.id = std::move(id);
    r.category = std::move(category);
    r.name = std::move(name);
    r.severity = severity;
    r.vmp_relevant = vmp_relevant;
    r.detected = (severity == Severity::HARD_VM_DETECT);
    r.detail = std::move(detail);
    r.remediation = std::move(remediation);
    return r;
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

inline std::string trim_ascii(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\r' || sv[start] == '\n' || sv[start] == '\0')) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r' || sv[end - 1] == '\n' || sv[end - 1] == '\0')) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

inline std::string sanitize_printable(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char c : sv) {
        if (c >= 0x20 && c <= 0x7E) {
            out.push_back(static_cast<char>(c));
        } else if (c == '\0') {
            continue;
        } else {
            out.push_back('.');
        }
    }
    return out;
}

inline std::string wide_to_utf8(std::wstring_view ws) {
    if (ws.empty()) {
        return {};
    }
    int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
        nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
        out.data(), needed, nullptr, nullptr);
    // Strip trailing embedded NULs if any
    while (!out.empty() && out.back() == '\0') {
        out.pop_back();
    }
    return out;
}

inline std::string hex_u32(uint32_t v) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << std::setw(8) << std::setfill('0') << v;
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

inline AuditSummary compute_summary(const std::vector<CheckResult>& results, const AuditContext& ctx) {
    AuditSummary s;
    s.total_checks = results.size();
    int score = 100;

    for (const auto& r : results) {
        if (r.vmp_relevant) {
            ++s.vmp_total;
        }
        switch (r.severity) {
            case Severity::PASS:
                ++s.pass_count;
                break;
            case Severity::INFO:
                ++s.info_count;
                break;
            case Severity::SOFT_WARNING:
                ++s.soft_warning_count;
                if (r.vmp_relevant) {
                    ++s.vmp_soft_warnings;
                }
                score -= 2;
                break;
            case Severity::HARD_VM_DETECT:
                ++s.hard_detect_count;
                if (r.vmp_relevant) {
                    ++s.vmp_hard_detects;
                    score -= 15;
                } else {
                    score -= 10;
                }
                break;
        }
    }

    if (score < 0) score = 0;
    if (score > 100) score = 100;
    s.stealth_score = score;
    s.vmp_pass = (s.vmp_hard_detects == 0);
    s.general_pass = (s.hard_detect_count == 0);

    if (s.vmp_pass && s.general_pass) {
        if (ctx.is_host_vbs_root) {
            s.verdict = "BARE-METAL PASS (HOST VBS/HYPER-V ROOT PARTITION ACTIVE)";
        } else {
            s.verdict = "STEALTH PASS (BARE-METAL PARITY)";
        }
    } else if (!s.vmp_pass) {
        s.verdict = "VM DETECTED (VMP & GENERAL ANTI-VM FAIL)";
    } else {
        s.verdict = "PARTIAL STEALTH (VMP PASS, GENERAL ANTI-VM FAIL)";
    }

    return s;
}

inline std::string render_json(const std::vector<CheckResult>& results, const AuditContext& ctx, const AuditSummary& s) {
    std::ostringstream o;
    o << "{\n";
    o << "  \"schema_version\": \"1.0\",\n";
    o << "  \"tool\": \"vm-audit\",\n";
    o << "  \"host_profile\": {\n";
    o << "    \"cpu_vendor\": \"" << json_escape(ctx.cpu_vendor) << "\",\n";
    o << "    \"cpu_brand\": \"" << json_escape(ctx.cpu_brand) << "\",\n";
    o << "    \"hypervisor_bit\": " << (ctx.hypervisor_bit ? "true" : "false") << ",\n";
    o << "    \"hv_vendor\": \"" << json_escape(ctx.hv_vendor) << "\",\n";
    o << "    \"host_vbs_root\": " << (ctx.is_host_vbs_root ? "true" : "false") << ",\n";
    o << "    \"logical_processors\": " << ctx.logical_processors << "\n";
    o << "  },\n";
    o << "  \"summary\": {\n";
    o << "    \"stealth_score\": " << s.stealth_score << ",\n";
    o << "    \"vmp_verdict\": \"" << (s.vmp_pass ? "PASS" : "FAIL") << "\",\n";
    o << "    \"general_verdict\": \"" << (s.general_pass ? "PASS" : "FAIL") << "\",\n";
    o << "    \"verdict\": \"" << json_escape(s.verdict) << "\",\n";
    o << "    \"total_checks\": " << s.total_checks << ",\n";
    o << "    \"pass_count\": " << s.pass_count << ",\n";
    o << "    \"info_count\": " << s.info_count << ",\n";
    o << "    \"soft_warning_count\": " << s.soft_warning_count << ",\n";
    o << "    \"hard_detect_count\": " << s.hard_detect_count << ",\n";
    o << "    \"vmp_total\": " << s.vmp_total << ",\n";
    o << "    \"vmp_hard_detects\": " << s.vmp_hard_detects << ",\n";
    o << "    \"vmp_soft_warnings\": " << s.vmp_soft_warnings << "\n";
    o << "  },\n";
    o << "  \"checks\": [\n";
    for (size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        o << "    {\n";
        o << "      \"id\": \"" << json_escape(r.id) << "\",\n";
        o << "      \"category\": \"" << json_escape(r.category) << "\",\n";
        o << "      \"name\": \"" << json_escape(r.name) << "\",\n";
        o << "      \"severity\": \"" << severity_to_string(r.severity) << "\",\n";
        o << "      \"vmp_relevant\": " << (r.vmp_relevant ? "true" : "false") << ",\n";
        o << "      \"detected\": " << (r.detected ? "true" : "false") << ",\n";
        o << "      \"detail\": \"" << json_escape(r.detail) << "\",\n";
        o << "      \"remediation\": \"" << json_escape(r.remediation) << "\"\n";
        o << "    }" << (i + 1 < results.size() ? "," : "") << "\n";
    }
    o << "  ]\n";
    o << "}\n";
    return o.str();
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
    mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    return SetConsoleMode(hOut, mode) != 0;
}

inline void render_ansi_table(
    const std::vector<CheckResult>& results,
    const AuditContext& ctx,
    const AuditSummary& s,
    bool verbose,
    bool use_color) {
    const char* C_RESET  = use_color ? "\x1b[0m"    : "";
    const char* C_BOLD   = use_color ? "\x1b[1m"    : "";
    const char* C_DIM    = use_color ? "\x1b[2m"    : "";
    const char* C_RED    = use_color ? "\x1b[91m"   : "";
    const char* C_GREEN  = use_color ? "\x1b[92m"   : "";
    const char* C_YELLOW = use_color ? "\x1b[93m"   : "";
    const char* C_CYAN   = use_color ? "\x1b[96m"   : "";
    const char* C_MAG    = use_color ? "\x1b[95m"   : "";

    std::cout << C_BOLD << C_CYAN
              << "========================================================================================\n"
              << "  VM-AUDIT (Native x64 C++20) -- Anti-VM & VMProtect 3.x-3.10.x Verification Suite\n"
              << "========================================================================================\n"
              << C_RESET;

    std::cout << "  CPU Vendor : " << ctx.cpu_vendor
              << "  |  Brand : " << ctx.cpu_brand << "\n";
    std::cout << "  HV Bit     : " << (ctx.hypervisor_bit ? "1 (Present)" : "0 (Clear)")
              << "  |  HV Vendor : " << (ctx.hv_vendor.empty() ? "<none>" : ctx.hv_vendor)
              << "  |  Host VBS Root : " << (ctx.is_host_vbs_root ? "YES (VMP-Exempt)" : "NO")
              << "\n\n";

    std::cout << C_BOLD
              << std::left << std::setw(10) << "ID"
              << std::setw(14) << "CATEGORY"
              << std::setw(11) << "STATUS"
              << std::setw(6)  << "VMP"
              << "CHECK & SUMMARY\n"
              << C_RESET;
    std::cout << std::string(88, '-') << "\n";

    for (const auto& r : results) {
        const char* color = C_GREEN;
        const char* badge = "[PASS]";
        switch (r.severity) {
            case Severity::PASS:           color = C_GREEN;  badge = "[PASS]"; break;
            case Severity::INFO:           color = C_CYAN;   badge = "[INFO]"; break;
            case Severity::SOFT_WARNING:   color = C_YELLOW; badge = "[WARN]"; break;
            case Severity::HARD_VM_DETECT: color = C_RED;    badge = "[FAIL]"; break;
        }

        std::cout << std::left << std::setw(10) << r.id
                  << std::setw(14) << r.category
                  << color << std::setw(11) << badge << C_RESET
                  << (r.vmp_relevant ? C_MAG : C_DIM) << std::setw(6) << (r.vmp_relevant ? "VMP" : "-") << C_RESET
                  << C_BOLD << r.name << C_RESET << "\n";

        if (verbose || r.severity != Severity::PASS) {
            std::cout << "          " << C_DIM << "Detail: " << C_RESET << r.detail << "\n";
        } else {
            std::string short_detail = r.detail;
            if (short_detail.size() > 110) {
                short_detail = short_detail.substr(0, 107) + "...";
            }
            std::cout << "          " << C_DIM << short_detail << C_RESET << "\n";
        }

        if (!r.remediation.empty() && (verbose || r.severity == Severity::HARD_VM_DETECT || r.severity == Severity::SOFT_WARNING)) {
            std::cout << "          " << C_YELLOW << "Remediation: " << C_RESET << r.remediation << "\n";
        }
    }

    std::cout << "\n" << std::string(88, '=') << "\n";
    const char* vmp_col = s.vmp_pass ? C_GREEN : C_RED;
    const char* gen_col = s.general_pass ? C_GREEN : C_RED;
    const char* sc_col  = (s.stealth_score >= 90) ? C_GREEN : ((s.stealth_score >= 70) ? C_YELLOW : C_RED);

    std::cout << C_BOLD << "  STEALTH SCORE      : " << sc_col << s.stealth_score << " / 100%" << C_RESET << "\n";
    std::cout << C_BOLD << "  VMP 3.x-3.10 VERDICT: " << vmp_col << (s.vmp_pass ? "PASS" : "FAIL")
              << C_RESET << " (" << s.vmp_hard_detects << " hard detects, " << s.vmp_soft_warnings << " warnings across " << s.vmp_total << " VMP checks)\n";
    std::cout << C_BOLD << "  GENERAL ANTI-VM    : " << gen_col << (s.general_pass ? "PASS" : "FAIL")
              << C_RESET << " (" << s.hard_detect_count << " hard detects, " << s.soft_warning_count
              << " warnings, " << s.info_count << " info, " << s.pass_count << " pass)\n";
    std::cout << C_BOLD << "  OVERALL VERDICT    : " << (s.general_pass ? C_GREEN : C_RED) << s.verdict << C_RESET << "\n";
    std::cout << std::string(88, '=') << "\n";
}

} // namespace vmaudit
