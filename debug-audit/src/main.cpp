#include "checks.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout
        << "anti-debug-audit — Read-Only Windows Debugger Indicator Diagnostic Tool (x64 C++20)\n"
        << "\n"
        << "Usage:\n"
        << "  anti-debug-audit.exe [options]\n"
        << "\n"
        << "Options:\n"
        << "  --json       Output structured JSON report only (machine-readable)\n"
        << "  --verbose    Show raw register/field values under each table row\n"
        << "  --no-color   Disable ANSI terminal color codes\n"
        << "  -h, --help   Show this help message\n"
        << "\n"
        << "Exit Codes:\n"
        << "  0  Clean (0 DETECTED findings)\n"
        << "  2  Debugger indicator(s) detected (>= 1 DETECTED finding)\n"
        << "  1  Invalid CLI arguments\n";
}

} // namespace

int main(int argc, char** argv) {
    bool json_mode = false;
    bool verbose = false;
    bool no_color = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--json") {
            json_mode = true;
        } else if (arg == "--verbose" || arg == "-v") {
            verbose = true;
        } else if (arg == "--no-color") {
            no_color = true;
        } else if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            print_usage();
            return 1;
        }
    }

    dbgaudit::AuditMetadata meta{};
    std::vector<dbgaudit::CheckResult> results;
    results.reserve(16);

    dbgaudit::run_all_debugger_checks(meta, results);
    const dbgaudit::AuditSummary summary = dbgaudit::compute_summary(results);

    if (json_mode) {
        std::cout << dbgaudit::render_json(results, meta, summary);
    } else {
        const bool use_color = (!no_color) && dbgaudit::enable_console_ansi();
        dbgaudit::render_table(results, meta, summary, verbose, use_color);
    }

    return (summary.detected_count == 0) ? 0 : 2;
}
