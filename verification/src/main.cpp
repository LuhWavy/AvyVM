#include "checks.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout
        << "vm-audit — Native x64 C++20 Anti-VM & VMProtect 3.x-3.10.x Verification Suite\n"
        << "\n"
        << "Usage:\n"
        << "  vm-audit.exe [options]\n"
        << "\n"
        << "Options:\n"
        << "  --json       Output structured JSON report only (machine-readable)\n"
        << "  --verbose    Show full details & remediation notes for all checks\n"
        << "  --vmp-only   Include only VMProtect-relevant checks in output & score\n"
        << "  --no-color   Disable ANSI terminal color codes\n"
        << "  -h, --help   Show this help message\n"
        << "\n"
        << "Exit Codes:\n"
        << "  0  Stealth PASS (0 HARD_VM_DETECT findings)\n"
        << "  2  VM Detected (>= 1 HARD_VM_DETECT finding)\n"
        << "  1  Invalid CLI arguments\n";
}

} // namespace

int main(int argc, char** argv) {
    bool json_mode = false;
    bool verbose = false;
    bool vmp_only = false;
    bool no_color = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--json") {
            json_mode = true;
        } else if (arg == "--verbose" || arg == "-v") {
            verbose = true;
        } else if (arg == "--vmp-only") {
            vmp_only = true;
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

    vmaudit::AuditContext ctx{};
    std::vector<vmaudit::CheckResult> all_results;
    all_results.reserve(32);

    // Run CPUID first so ctx (vendor, hypervisor_bit, is_host_vbs_root) is populated for later checks
    vmaudit::run_cpuid_checks(ctx, all_results);
    vmaudit::run_timing_checks(ctx, all_results);
    vmaudit::run_firmware_checks(ctx, all_results);
    vmaudit::run_hardware_checks(ctx, all_results);
    vmaudit::run_os_artifact_checks(ctx, all_results);

    std::vector<vmaudit::CheckResult> filtered;
    if (vmp_only) {
        for (const auto& r : all_results) {
            if (r.vmp_relevant) {
                filtered.push_back(r);
            }
        }
    } else {
        filtered = std::move(all_results);
    }

    const vmaudit::AuditSummary summary = vmaudit::compute_summary(filtered, ctx);

    if (json_mode) {
        std::cout << vmaudit::render_json(filtered, ctx, summary);
    } else {
        bool use_color = false;
        if (!no_color) {
            use_color = vmaudit::enable_console_ansi();
        }
        vmaudit::render_ansi_table(filtered, ctx, summary, verbose, use_color);
    }

    return (summary.hard_detect_count == 0) ? 0 : 2;
}
