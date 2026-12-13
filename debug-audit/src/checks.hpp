#pragma once

#include "common.hpp"

#include <vector>

namespace dbgaudit {

void run_all_debugger_checks(AuditMetadata& meta, std::vector<CheckResult>& out);

} // namespace dbgaudit
