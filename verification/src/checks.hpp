#pragma once

#include "common.hpp"
#include <vector>

namespace vmaudit {

void run_cpuid_checks(AuditContext& ctx, std::vector<CheckResult>& out);
void run_timing_checks(const AuditContext& ctx, std::vector<CheckResult>& out);
void run_firmware_checks(AuditContext& ctx, std::vector<CheckResult>& out);
void run_hardware_checks(const AuditContext& ctx, std::vector<CheckResult>& out);
void run_os_artifact_checks(const AuditContext& ctx, std::vector<CheckResult>& out);

} // namespace vmaudit
