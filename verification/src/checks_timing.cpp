#include "checks.hpp"

#include <intrin.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <vector>

namespace vmaudit {
namespace {

class AffinityGuard {
public:
    explicit AffinityGuard(DWORD_PTR mask) {
        old_mask_ = SetThreadAffinityMask(GetCurrentThread(), mask);
    }
    ~AffinityGuard() {
        if (old_mask_ != 0) {
            SetThreadAffinityMask(GetCurrentThread(), old_mask_);
        }
    }
    AffinityGuard(const AffinityGuard&) = delete;
    AffinityGuard& operator=(const AffinityGuard&) = delete;

private:
    DWORD_PTR old_mask_ = 0;
};

struct TimingStats {
    uint64_t min_v = 0;
    uint64_t p25 = 0;
    uint64_t p50 = 0;
    uint64_t p75 = 0;
    uint64_t p90 = 0;
    uint64_t p95 = 0;
    uint64_t p99 = 0;
    uint64_t iqr = 0;
    size_t backwards_count = 0;
};

TimingStats compute_stats(std::vector<uint64_t>& samples, size_t backwards_count) {
    TimingStats st;
    st.backwards_count = backwards_count;
    if (samples.empty()) {
        return st;
    }
    std::sort(samples.begin(), samples.end());
    auto pct = [&](double p) -> uint64_t {
        size_t idx = static_cast<size_t>(p * static_cast<double>(samples.size() - 1));
        return samples[idx];
    };
    st.min_v = samples.front();
    st.p25 = pct(0.25);
    st.p50 = pct(0.50);
    st.p75 = pct(0.75);
    st.p90 = pct(0.90);
    st.p95 = pct(0.95);
    st.p99 = pct(0.99);
    st.iqr = (st.p75 >= st.p25) ? (st.p75 - st.p25) : 0;
    return st;
}

} // namespace

void run_timing_checks(const AuditContext& ctx, std::vector<CheckResult>& out) {
    constexpr size_t kWarmup = 200;
    constexpr size_t kSamples = 2000;

    TimingStats cpuid_stats{};
    TimingStats math_stats{};

    {
        AffinityGuard pin_core0(1ULL);

        // --- 1. Serialized RDTSC -> CPUID -> RDTSCP loop ---
        int regs[4] = {};
        unsigned int aux = 0;

        for (size_t i = 0; i < kWarmup; ++i) {
            _mm_lfence();
            volatile uint64_t t0 = __rdtsc();
            __cpuid(regs, 0);
            volatile uint64_t t1 = __rdtscp(&aux);
            _mm_lfence();
            (void)t0;
            (void)t1;
        }

        std::vector<uint64_t> cpuid_deltas;
        cpuid_deltas.reserve(kSamples);
        size_t backwards = 0;

        for (size_t i = 0; i < kSamples; ++i) {
            _mm_lfence();
            uint64_t t0 = __rdtsc();
            __cpuid(regs, 0);
            uint64_t t1 = __rdtscp(&aux);
            _mm_lfence();
            if (t1 < t0) {
                ++backwards;
            } else {
                cpuid_deltas.push_back(t1 - t0);
            }
        }
        cpuid_stats = compute_stats(cpuid_deltas, backwards);

        // --- 2. Non-exiting transcendental/ALU baseline (mirrors VMP/secret.club FYL2X) ---
        volatile double sink = 1.23456789;
        for (size_t i = 0; i < kWarmup; ++i) {
            double v = sink + 1.0001;
            double r = std::log2(v) + std::sqrt(v + 2.0);
            sink = (r > 0.5) ? r : 1.23456789;
        }

        std::vector<uint64_t> math_deltas;
        math_deltas.reserve(kSamples);
        size_t math_backwards = 0;

        for (size_t i = 0; i < kSamples; ++i) {
            double v = 1.5 + static_cast<double>(i & 0x3F) * 0.03125;
            _mm_lfence();
            uint64_t t0 = __rdtsc();
            // Dependent transcendental + sqrt sequence (~60-110 cycles on bare metal, 0 VM-exits)
            double a = std::log2(v);
            double b = std::sqrt(a + 2.5);
            double c = std::log2(b + 1.5);
            uint64_t t1 = __rdtscp(&aux);
            _mm_lfence();
            sink = c;
            if (t1 < t0) {
                ++math_backwards;
            } else {
                math_deltas.push_back(t1 - t0);
            }
        }
        math_stats = compute_stats(math_deltas, math_backwards);
    }

    // --- TIME-01: Serialized RDTSC-CPUID-RDTSCP Cycle Latency ---
    {
        std::ostringstream d;
        d << "2000 samples (core 0): min=" << cpuid_stats.min_v
          << ", p50=" << cpuid_stats.p50
          << ", p90=" << cpuid_stats.p90
          << ", p95=" << cpuid_stats.p95
          << ", p99=" << cpuid_stats.p99
          << ", IQR=" << cpuid_stats.iqr
          << " cycles (backwards=" << cpuid_stats.backwards_count << ")";

        if (cpuid_stats.backwards_count > 0) {
            out.push_back(make_result(
                "TIME-01", "Timing",
                "Serialized RDTSC-CPUID-RDTSCP VM-Exit Latency",
                Severity::HARD_VM_DETECT, true,
                d.str() + " — NON-MONOTONIC backwards TSC observed!",
                "Fix KVM tsc_offset compensation clamping so TSC never moves backwards across CPUID exits."));
        } else if (cpuid_stats.p50 > 500) {
            if (ctx.is_host_vbs_root) {
                out.push_back(make_result(
                    "TIME-01", "Timing",
                    "Serialized RDTSC-CPUID-RDTSCP VM-Exit Latency",
                    Severity::SOFT_WARNING, true,
                    d.str() + " — elevated CPUID cycles expected under HOST_VBS_ROOT (hvix64.exe Ring -1 intercepts CPUID).",
                    "Disable host VBS ('bcdedit /set hypervisorlaunchtype off') to restore bare-metal ~100-200 cycle CPUID baseline and eliminate VirtualBox/VMware WHPX overhead."));
            } else {
                out.push_back(make_result(
                    "TIME-01", "Timing",
                    "Serialized RDTSC-CPUID-RDTSCP VM-Exit Latency",
                    Severity::HARD_VM_DETECT, true,
                    d.str() + " — median exceeds 500-cycle bare-metal ceiling (uncompensated VM-exit overhead!).",
                    "Apply Linux 6.x KVM tsc_offset subtraction around CPUID exits (vmx.c/svm.c) + isolcpus vCPU pinning."));
            }
        } else {
            out.push_back(make_result(
                "TIME-01", "Timing",
                "Serialized RDTSC-CPUID-RDTSCP VM-Exit Latency",
                Severity::PASS, true,
                d.str() + " — within bare-metal envelope (<= 500 cycles)."));
        }
    }

    // --- TIME-02: CPUID vs Non-Exiting Math/FPU Ratio (FYL2X analog) ---
    {
        const double denom = static_cast<double>(std::max<uint64_t>(math_stats.p50, 1));
        const double ratio = static_cast<double>(cpuid_stats.p50) / denom;

        std::ostringstream d;
        d << std::fixed << std::setprecision(2)
          << "CPUID p50=" << cpuid_stats.p50 << " cyc vs non-exiting log2/sqrt p50=" << math_stats.p50
          << " cyc (min=" << math_stats.min_v << ", p95=" << math_stats.p95
          << ") -> Ratio=" << ratio << "x";

        if (cpuid_stats.p50 > 450 && ratio > 3.5) {
            if (ctx.is_host_vbs_root) {
                out.push_back(make_result(
                    "TIME-02", "Timing",
                    "CPUID / Non-Exiting FPU Baseline Ratio (FYL2X Analog)",
                    Severity::SOFT_WARNING, true,
                    d.str() + " — high ratio caused by HOST_VBS_ROOT CPUID VM-exits while math executes natively.",
                    "Disable VBS on bare-metal host if running local timing calibration."));
            } else {
                out.push_back(make_result(
                    "TIME-02", "Timing",
                    "CPUID / Non-Exiting FPU Baseline Ratio (FYL2X Analog)",
                    Severity::HARD_VM_DETECT, true,
                    d.str() + " — strong VM-exit differential detected (defeats naive constant-factor TSC scaling!).",
                    "Subtract VM-exit delta only inside KVM CPUID exit handler via tsc_offset so non-exiting math stays native while CPUID drops to ~120-200 cycles."));
            }
        } else {
            out.push_back(make_result(
                "TIME-02", "Timing",
                "CPUID / Non-Exiting FPU Baseline Ratio (FYL2X Analog)",
                Severity::PASS, true,
                d.str() + " — consistent with bare-metal execution."));
        }
    }

    // --- TIME-03: Clock Coherence (Sleep(100) vs QPC, GetTickCount64, RDTSC) ---
    {
        LARGE_INTEGER freq{}, q0{}, q1{};
        QueryPerformanceFrequency(&freq);

        _mm_lfence();
        QueryPerformanceCounter(&q0);
        ULONGLONG g0 = GetTickCount64();
        uint64_t tsc0 = __rdtsc();

        Sleep(100);

        _mm_lfence();
        uint64_t tsc1 = __rdtsc();
        ULONGLONG g1 = GetTickCount64();
        QueryPerformanceCounter(&q1);

        const double qpc_sec = (freq.QuadPart > 0)
            ? static_cast<double>(q1.QuadPart - q0.QuadPart) / static_cast<double>(freq.QuadPart)
            : 0.0;
        const double qpc_ms = qpc_sec * 1000.0;
        const double gtc_ms = static_cast<double>(g1 - g0);
        const double tsc_ghz = (qpc_sec > 0.001 && tsc1 >= tsc0)
            ? (static_cast<double>(tsc1 - tsc0) / (qpc_sec * 1e9))
            : 0.0;
        const double drift_ms = std::fabs(qpc_ms - gtc_ms);

        std::ostringstream d;
        d << std::fixed << std::setprecision(2)
          << "Sleep(100ms) -> QPC=" << qpc_ms << "ms, GetTickCount64=" << gtc_ms
          << "ms (|delta|=" << drift_ms << "ms), Est.TSC=" << tsc_ghz << " GHz";

        if (qpc_ms < 70.0 || gtc_ms < 70.0) {
            out.push_back(make_result(
                "TIME-03", "Timing",
                "Cross-Source Clock Coherence (Sleep vs QPC/GTC64/TSC)",
                Severity::HARD_VM_DETECT, false,
                d.str() + " — sleep acceleration / sandbox time skipping detected!",
                "Disable sandbox sleep acceleration and use synchronized invariant TSC + native QPC/HPET timers."));
        } else if (drift_ms > 40.0 || tsc_ghz < 0.5 || tsc_ghz > 10.0) {
            out.push_back(make_result(
                "TIME-03", "Timing",
                "Cross-Source Clock Coherence (Sleep vs QPC/GTC64/TSC)",
                Severity::SOFT_WARNING, false,
                d.str() + " — clock source skew or abnormal TSC rate detected.",
                "Verify invariant TSC (<feature policy='require' name='invtsc'/>) and avoid aggressive global TSC offset drift."));
        } else {
            out.push_back(make_result(
                "TIME-03", "Timing",
                "Cross-Source Clock Coherence (Sleep vs QPC/GTC64/TSC)",
                Severity::PASS, false,
                d.str() + " — all clock sources coherent."));
        }
    }
}

} // namespace vmaudit
