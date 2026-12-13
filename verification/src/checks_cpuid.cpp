#include "checks.hpp"

#include <intrin.h>

#include <array>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace vmaudit {
namespace {

std::string cpuid_vendor_string(int leaf) {
    int regs[4] = {};
    __cpuid(regs, leaf);
    char buf[13] = {};
    if (leaf == 0) {
        // Basic vendor leaf order: EBX, EDX, ECX
        std::memcpy(buf + 0, &regs[1], 4);
        std::memcpy(buf + 4, &regs[3], 4);
        std::memcpy(buf + 8, &regs[2], 4);
    } else {
        // Hypervisor vendor leaf order: EBX, ECX, EDX
        std::memcpy(buf + 0, &regs[1], 4);
        std::memcpy(buf + 4, &regs[2], 4);
        std::memcpy(buf + 8, &regs[3], 4);
    }
    buf[12] = '\0';
    return std::string(buf, 12);
}

std::string cpuid_brand_string() {
    int ext[4] = {};
    __cpuid(ext, static_cast<int>(0x80000000u));
    if (static_cast<uint32_t>(ext[0]) < 0x80000004u) {
        return {};
    }
    char brand[49] = {};
    for (int i = 0; i < 3; ++i) {
        int regs[4] = {};
        __cpuid(regs, static_cast<int>(0x80000002u + static_cast<uint32_t>(i)));
        std::memcpy(brand + i * 16, regs, 16);
    }
    brand[48] = '\0';
    return trim_ascii(brand);
}

struct HvSig {
    const char* name;
    const char* sig;
    size_t len;
};

constexpr HvSig kKnownHvSignatures[] = {
    { "Linux KVM",         "KVMKVMKVM",    9 },
    { "VMware",            "VMwareVMware", 12 },
    { "Oracle VirtualBox", "VBoxVBoxVBox", 12 },
    { "Microsoft Hyper-V", "Microsoft Hv", 12 },
    { "Xen",               "XenVMMXenVMM", 12 },
    { "QEMU TCG",          "TCGTCGTCGTCG", 12 },
    { "Parallels",         "prl hyperv",   10 },
    { "Parallels (alt)",   " lrpepyh vr",  11 },
    { "FreeBSD bhyve",     "bhyve bhyve",  11 },
    { "ACRN",              "ACRNACRNACRN", 12 },
    { "QNX",               "QNXQVMBSQG",   10 },
};

const char* match_hv_signature(const std::string& raw12) {
    for (const auto& s : kKnownHvSignatures) {
        if (raw12.size() >= s.len && std::memcmp(raw12.data(), s.sig, s.len) == 0) {
            return s.name;
        }
    }
    return nullptr;
}

// --- VEH helpers for Trap Flag + CPUID (#4) and Legacy Backdoors (#13) ---
struct TrapFlagState {
    uintptr_t stub_start = 0;
    uintptr_t stub_end = 0;
    uintptr_t expected_rip = 0;
    uintptr_t observed_rip = 0;
    bool fired = false;
};

TrapFlagState g_tf_state{};

LONG CALLBACK trap_flag_veh(PEXCEPTION_POINTERS ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const auto addr = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    if (ep->ExceptionRecord->ExceptionCode == STATUS_SINGLE_STEP &&
        addr >= g_tf_state.stub_start && addr < g_tf_state.stub_end) {
        g_tf_state.fired = true;
        g_tf_state.observed_rip = addr;
        ep->ContextRecord->EFlags &= ~0x100UL;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

struct BackdoorVehState {
    uintptr_t fault_ip = 0;
    uintptr_t skip_len = 0;
    DWORD exception_code = 0;
    bool faulted = false;
};

BackdoorVehState g_bd_state{};

LONG CALLBACK backdoor_veh(PEXCEPTION_POINTERS ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const auto addr = reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    if (addr == g_bd_state.fault_ip) {
        g_bd_state.faulted = true;
        g_bd_state.exception_code = ep->ExceptionRecord->ExceptionCode;
        ep->ContextRecord->Rip += g_bd_state.skip_len;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

void* alloc_rx_stub(const unsigned char* code, size_t len) {
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        return nullptr;
    }
    std::memcpy(mem, code, len);
    DWORD old_prot = 0;
    if (!VirtualProtect(mem, 4096, PAGE_EXECUTE_READ, &old_prot)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return nullptr;
    }
    FlushInstructionCache(GetCurrentProcess(), mem, len);
    return mem;
}

} // namespace

void run_cpuid_checks(AuditContext& ctx, std::vector<CheckResult>& out) {
    // 1. Basic CPUID leaf 0 & leaf 1
    int leaf0[4] = {};
    __cpuid(leaf0, 0);
    ctx.max_basic_leaf = static_cast<uint32_t>(leaf0[0]);
    ctx.cpu_vendor = trim_ascii(cpuid_vendor_string(0));
    ctx.is_intel = (ctx.cpu_vendor == "GenuineIntel");
    ctx.is_amd   = (ctx.cpu_vendor == "AuthenticAMD");
    ctx.cpu_brand = cpuid_brand_string();
    ctx.logical_processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);

    int leaf1[4] = {};
    __cpuid(leaf1, 1);
    const uint32_t ecx1 = static_cast<uint32_t>(leaf1[2]);
    ctx.hypervisor_bit = ((ecx1 & (1u << 31)) != 0);

    // Query leaf 0x40000000 and 0x40000003 for Hyper-V root partition exemption
    int hv0[4] = {};
    __cpuid(hv0, static_cast<int>(0x40000000u));
    const std::string hv0_raw = cpuid_vendor_string(static_cast<int>(0x40000000u));
    const std::string hv0_clean = trim_ascii(sanitize_printable(hv0_raw));

    bool is_ms_hv = (hv0_raw.size() >= 12 && std::memcmp(hv0_raw.data(), "Microsoft Hv", 12) == 0);
    uint32_t hv3_eax = 0;
    uint32_t hv3_ebx = 0;
    bool create_partitions = false;
    bool cpu_management = false;

    if (ctx.hypervisor_bit) {
        ctx.hv_vendor = hv0_clean;
        if (is_ms_hv && static_cast<uint32_t>(hv0[0]) >= 0x40000003u) {
            int hv3[4] = {};
            __cpuid(hv3, static_cast<int>(0x40000003u));
            hv3_eax = static_cast<uint32_t>(hv3[0]);
            hv3_ebx = static_cast<uint32_t>(hv3[1]);
            create_partitions = ((hv3_ebx & 0x1u) != 0);
            cpu_management = ((hv3_ebx & (1u << 12)) != 0);
            if (create_partitions) {
                ctx.is_host_vbs_root = true;
            }
        }
    }

    // --- CPUID-01: Hypervisor Present Bit + Hyper-V Root Partition Exemption ---
    {
        std::ostringstream detail;
        if (!ctx.hypervisor_bit) {
            detail << "CPUID[1].ECX[31] = 0 (clear). No hypervisor advertised.";
            out.push_back(make_result(
                "CPUID-01", "CPUID",
                "Hypervisor Present Bit (Leaf 0x1 ECX[31]) & Root Exemption",
                Severity::PASS, true, detail.str()));
        } else if (ctx.is_host_vbs_root) {
            detail << "CPUID[1].ECX[31] = 1, Leaf 0x40000000 = \"Microsoft Hv\", "
                   << "Leaf 0x40000003 EBX = " << hex_u32(hv3_ebx)
                   << " (CreatePartitions=1, CpuManagement=" << (cpu_management ? "1" : "0")
                   << "). Classified as HOST_VBS_ROOT (bare-metal Windows host running VBS/Hyper-V root partition — matches VMP's 0x40000003 exemption).";
            out.push_back(make_result(
                "CPUID-01", "CPUID",
                "Hypervisor Present Bit (Leaf 0x1 ECX[31]) & Root Exemption",
                Severity::SOFT_WARNING, true, detail.str(),
                "On a bare-metal host, VMP exempts VBS root partition. To test Tier-2 hypervisors (VirtualBox/VMware) without WHPX/NEM degradation, disable VBS via 'bcdedit /set hypervisorlaunchtype off'."));
        } else if (is_ms_hv) {
            detail << "CPUID[1].ECX[31] = 1, Leaf 0x40000000 = \"Microsoft Hv\", "
                   << "Leaf 0x40000003 EBX = " << hex_u32(hv3_ebx)
                   << " (CreatePartitions=0, EAX=" << hex_u32(hv3_eax)
                   << "). Hyper-V GUEST child partition detected!";
            out.push_back(make_result(
                "CPUID-01", "CPUID",
                "Hypervisor Present Bit (Leaf 0x1 ECX[31]) & Root Exemption",
                Severity::HARD_VM_DETECT, true, detail.str(),
                "Remove <hyperv> enlightenments in KVM/libvirt and disable the 'hypervisor' CPU feature; Hyper-V child VMs cannot hide CPUID 0x40000000."));
        } else {
            detail << "CPUID[1].ECX[31] = 1 with hypervisor vendor \"" << hv0_clean << "\".";
            out.push_back(make_result(
                "CPUID-01", "CPUID",
                "Hypervisor Present Bit (Leaf 0x1 ECX[31]) & Root Exemption",
                Severity::HARD_VM_DETECT, true, detail.str(),
                "Disable hypervisor bit: KVM (<feature policy='disable' name='hypervisor'/> + <kvm><hidden state='on'/></kvm>), VMware (hypervisor.cpuid.v0 = \"FALSE\"), VBox (--paravirt-provider=none + --cpuid-set)."));
        }
    }

    // --- CPUID-02: Hypervisor Leaf Range 0x40000000-0x400000FF & CPU Vendor Match ---
    {
        std::vector<std::string> hits;
        bool vendor_mismatch = (!ctx.is_intel && !ctx.is_amd);
        if (vendor_mismatch) {
            hits.push_back("Non-standard Leaf 0x0 CPU vendor: \"" + ctx.cpu_vendor + "\"");
        }

        // Scan 0x40000000..0x400000FF in steps (all 256 leaves are fast on native/KVM)
        for (uint32_t leaf = 0x40000000u; leaf <= 0x400000FFu; ++leaf) {
            int r[4] = {};
            __cpuid(r, static_cast<int>(leaf));
            char sig12[13] = {};
            std::memcpy(sig12 + 0, &r[1], 4);
            std::memcpy(sig12 + 4, &r[2], 4);
            std::memcpy(sig12 + 8, &r[3], 4);
            std::string raw(sig12, 12);
            if (const char* matched = match_hv_signature(raw)) {
                std::ostringstream entry;
                entry << hex_u32(leaf) << "=\"" << sanitize_printable(raw) << "\" (" << matched << ")";
                hits.push_back(entry.str());
            }
            if (leaf == 0x40000001u && static_cast<uint32_t>(r[0]) == 0x31237648u) {
                hits.push_back("0x40000001 EAX=\"Hv#1\" (Hyper-V interface)");
            }
        }

        if (hits.empty()) {
            out.push_back(make_result(
                "CPUID-02", "CPUID",
                "Hypervisor Leaves (0x40000000-0x400000FF) & Vendor Scan",
                Severity::PASS, true,
                "CPU vendor \"" + ctx.cpu_vendor + "\"; zero hypervisor signatures across 0x40000000-0x400000FF."));
        } else {
            // Check if all hits are solely Microsoft Hv / Hv#1 under verified HOST_VBS_ROOT
            bool only_vbs_root = ctx.is_host_vbs_root && !vendor_mismatch;
            if (only_vbs_root) {
                for (const auto& h : hits) {
                    if (h.find("Microsoft Hv") == std::string::npos && h.find("Hv#1") == std::string::npos) {
                        only_vbs_root = false;
                        break;
                    }
                }
            }

            std::ostringstream oss;
            oss << "Found " << hits.size() << " signature(s): ";
            for (size_t i = 0; i < hits.size(); ++i) {
                if (i > 0) oss << "; ";
                oss << hits[i];
            }
            if (only_vbs_root) {
                oss << " (expected under HOST_VBS_ROOT on bare-metal Windows).";
                out.push_back(make_result(
                    "CPUID-02", "CPUID",
                    "Hypervisor Leaves (0x40000000-0x400000FF) & Vendor Scan",
                    Severity::SOFT_WARNING, true, oss.str(),
                    "Disable host VBS if bare-metal hypervisor-free CPUID leaves are needed for Tier-2 VM testing."));
            } else {
                out.push_back(make_result(
                    "CPUID-02", "CPUID",
                    "Hypervisor Leaves (0x40000000-0x400000FF) & Vendor Scan",
                    Severity::HARD_VM_DETECT, true, oss.str(),
                    "Hide KVM/Hyper-V/VMware/VBox CPUID leaves (<kvm><hidden state='on'/></kvm>, omit <hyperv>, patch KVM cpuid.c if needed)."));
            }
        }
    }

    // --- CPUID-03: Invalid / Out-of-Range Leaf Fallback (Intel MaxBasicLeaf vs AMD Zero) ---
    {
        int max_regs[4] = {};
        __cpuidex(max_regs, static_cast<int>(ctx.max_basic_leaf), 0);

        int test_4000[4] = {};
        __cpuidex(test_4000, static_cast<int>(0x40000000u), 0);

        int test_invalid[4] = {};
        __cpuidex(test_invalid, static_cast<int>(0x13371337u), 0);

        auto eq_regs = [](const int a[4], const int b[4]) {
            return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
        };
        auto is_zero = [](const int a[4]) {
            return a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0;
        };

        bool inv_matches_max = eq_regs(test_invalid, max_regs);
        bool inv_is_zero = is_zero(test_invalid);
        bool hv_matches_max = eq_regs(test_4000, max_regs);
        bool hv_is_zero = is_zero(test_4000);

        std::ostringstream d;
        d << "Vendor=" << ctx.cpu_vendor << ", MaxBasicLeaf=" << hex_u32(ctx.max_basic_leaf)
          << " [" << hex_u32(static_cast<uint32_t>(max_regs[0])) << "," << hex_u32(static_cast<uint32_t>(max_regs[1]))
          << "," << hex_u32(static_cast<uint32_t>(max_regs[2])) << "," << hex_u32(static_cast<uint32_t>(max_regs[3])) << "]; "
          << "Leaf 0x13371337=" << (inv_matches_max ? "MaxBasicLeaf" : (inv_is_zero ? "ALL_ZERO" : "CUSTOM"))
          << "; Leaf 0x40000000=" << (hv_matches_max ? "MaxBasicLeaf" : (hv_is_zero ? "ALL_ZERO" : "CUSTOM/HV"));

        if (ctx.is_intel) {
            if (!ctx.hypervisor_bit) {
                if (inv_matches_max && hv_matches_max) {
                    out.push_back(make_result(
                        "CPUID-03", "CPUID",
                        "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                        Severity::PASS, true, d.str() + " — matches Intel SDM MaxBasicLeaf clamp."));
                } else {
                    out.push_back(make_result(
                        "CPUID-03", "CPUID",
                        "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                        Severity::HARD_VM_DETECT, true,
                        d.str() + " — violates Intel SDM MaxBasicLeaf fallback (likely hypervisor zeroing 0x40000000/invalid leaves).",
                        "Ensure KVM arch/x86/kvm/cpuid.c returns CPUID[MaxBasicLeaf] for unimplemented leaves on Intel guests instead of all zeros."));
                }
            } else if (ctx.is_host_vbs_root) {
                // Under Hyper-V VBS root partition, 0x40000000 returns "Microsoft Hv" and Hyper-V may zero/clamp 0x13371337
                Severity sev = inv_matches_max ? Severity::INFO : Severity::SOFT_WARNING;
                out.push_back(make_result(
                    "CPUID-03", "CPUID",
                    "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                    sev, true,
                    d.str() + " (HOST_VBS_ROOT active: hvix64.exe mediates 0x40000000+ range).",
                    sev == Severity::SOFT_WARNING ? "Expected when Windows VBS is active; disable VBS on host to observe raw silicon fallback." : ""));
            } else {
                out.push_back(make_result(
                    "CPUID-03", "CPUID",
                    "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                    Severity::HARD_VM_DETECT, true,
                    d.str() + " — active guest hypervisor alters 0x40000000/invalid leaf semantics.",
                    "Hide hypervisor CPUID leaves and align invalid-leaf fallback with Intel SDM MaxBasicLeaf."));
            }
        } else if (ctx.is_amd) {
            if (!ctx.hypervisor_bit) {
                if (inv_is_zero && hv_is_zero) {
                    out.push_back(make_result(
                        "CPUID-03", "CPUID",
                        "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                        Severity::PASS, true, d.str() + " — matches AMD APM all-zero fallback."));
                } else {
                    out.push_back(make_result(
                        "CPUID-03", "CPUID",
                        "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                        Severity::SOFT_WARNING, true,
                        d.str() + " — deviates from classic AMD all-zero fallback (note: some Zen generations clamp).",
                        "Verify KVM cpuid.c invalid-leaf behavior matches physical AMD host silicon."));
                }
            } else if (ctx.is_host_vbs_root) {
                out.push_back(make_result(
                    "CPUID-03", "CPUID",
                    "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                    Severity::INFO, true,
                    d.str() + " (HOST_VBS_ROOT active)."));
            } else {
                out.push_back(make_result(
                    "CPUID-03", "CPUID",
                    "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                    Severity::HARD_VM_DETECT, true,
                    d.str() + " — active guest hypervisor alters 0x40000000.",
                    "Hide hypervisor CPUID leaves and return all zeros for 0x40000000 on AMD guests."));
            }
        } else {
            out.push_back(make_result(
                "CPUID-03", "CPUID",
                "Invalid CPUID Leaf Fallback Semantics (Intel/AMD)",
                Severity::SOFT_WARNING, true, d.str() + " — unknown CPU vendor."));
        }
    }

    // --- CPUID-04: Processor Brand String (0x80000002-0x80000004) ---
    {
        static const char* kBadBrandTokens[] = {
            "QEMU", "Virtual", "KVM", "Common KVM", "Common 32-bit", "Bochs", "VMware", "VBox", "TCG"
        };
        std::string hit;
        for (const char* tok : kBadBrandTokens) {
            if (contains_ci(ctx.cpu_brand, tok)) {
                hit = tok;
                break;
            }
        }
        if (ctx.cpu_brand.empty()) {
            out.push_back(make_result(
                "CPUID-04", "CPUID",
                "Processor Brand String (Leaves 0x80000002-0x80000004)",
                Severity::HARD_VM_DETECT, true,
                "Brand string is empty.",
                "Use <cpu mode='host-passthrough' migratable='off'/> so real CPU brand string is exposed."));
        } else if (!hit.empty()) {
            out.push_back(make_result(
                "CPUID-04", "CPUID",
                "Processor Brand String (Leaves 0x80000002-0x80000004)",
                Severity::HARD_VM_DETECT, true,
                "Virtual CPU brand detected: \"" + ctx.cpu_brand + "\" (matched \"" + hit + "\").",
                "Configure host-passthrough CPU mode in libvirt/QEMU to expose physical silicon brand string."));
        } else {
            out.push_back(make_result(
                "CPUID-04", "CPUID",
                "Processor Brand String (Leaves 0x80000002-0x80000004)",
                Severity::PASS, true,
                "Authentic brand string: \"" + ctx.cpu_brand + "\"."));
        }
    }

    // --- CPUID-05: Topology, Cache Leaves & VMX/SVM Exposure ---
    {
        const bool vmx_bit = ((ecx1 & (1u << 5)) != 0);
        const uint32_t max_logical_pkg = (static_cast<uint32_t>(leaf1[1]) >> 16) & 0xFFu;

        // Deterministic cache leaves: Intel leaf 0x4, AMD leaf 0x8000001D
        int cache_count = 0;
        if (ctx.is_intel && ctx.max_basic_leaf >= 4) {
            for (int sub = 0; sub < 8; ++sub) {
                int c[4] = {};
                __cpuidex(c, 4, sub);
                if ((c[0] & 0x1F) == 0) break;
                ++cache_count;
            }
        } else if (ctx.is_amd) {
            for (int sub = 0; sub < 8; ++sub) {
                int c[4] = {};
                __cpuidex(c, static_cast<int>(0x8000001Du), sub);
                if ((c[0] & 0x1F) == 0) break;
                ++cache_count;
            }
        }

        // Extended topology leaf 0xB on Intel
        uint32_t smt_threads = 0;
        uint32_t pkg_logical = 0;
        if (ctx.is_intel && ctx.max_basic_leaf >= 0xB) {
            int t0[4] = {}, t1[4] = {};
            __cpuidex(t0, 0xB, 0);
            __cpuidex(t1, 0xB, 1);
            smt_threads = static_cast<uint32_t>(t0[1]) & 0xFFFFu;
            pkg_logical = static_cast<uint32_t>(t1[1]) & 0xFFFFu;
        }

        std::ostringstream d;
        d << "LogicalCPUs=" << ctx.logical_processors
          << ", Leaf1.MaxPkgIDs=" << max_logical_pkg
          << ", CacheDescriptors=" << cache_count;
        if (ctx.is_intel && pkg_logical > 0) {
            d << ", Leaf0xB(SMT=" << smt_threads << ", PkgLogical=" << pkg_logical << ")";
        }
        d << ", VMX(ECX[5])=" << (vmx_bit ? "1 (Exposed)" : "0 (Masked/Off)");

        bool odd_cpus = (ctx.logical_processors == 1 || (ctx.logical_processors % 2 != 0));
        if (cache_count == 0) {
            out.push_back(make_result(
                "CPUID-05", "CPUID",
                "CPU Topology, Cache Leaves & VMX Exposure",
                Severity::SOFT_WARNING, true,
                d.str() + " — zero cache descriptors reported!",
                "Enable <cache mode='passthrough'/> and realistic <topology sockets='1' cores='4' threads='2'/>."));
        } else if (odd_cpus) {
            out.push_back(make_result(
                "CPUID-05", "CPUID",
                "CPU Topology, Cache Leaves & VMX Exposure",
                Severity::SOFT_WARNING, true,
                d.str() + " — odd/single logical processor count is atypical for bare metal.",
                "Assign an even vCPU count matching physical core/SMT topology (e.g., 4 cores x 2 threads = 8)."));
        } else {
            out.push_back(make_result(
                "CPUID-05", "CPUID",
                "CPU Topology, Cache Leaves & VMX Exposure",
                Severity::PASS, true, d.str()));
        }
    }

    // --- CPUID-06: Trap Flag (EFLAGS.TF) + CPUID Single-Step RIP Delivery (VMP #4) ---
    {
        if (IsDebuggerPresent()) {
            out.push_back(make_result(
                "CPUID-06", "CPUID",
                "Trap Flag (EFLAGS.TF) + CPUID Single-Step RIP Check",
                Severity::INFO, true,
                "Debugger attached; skipping single-step TF+CPUID probe to avoid debugger trap interference."));
        } else {
            // mov r8, rbx; xor eax, eax; xor ecx, ecx; pushfq; or qword [rsp], 0x100; popfq; cpuid; nop; mov rbx, r8; ret
            static const unsigned char kTfStub[] = {
                0x49, 0x89, 0xD8,                               // 0..2:   mov r8, rbx
                0x31, 0xC0,                                     // 3..4:   xor eax, eax
                0x31, 0xC9,                                     // 5..6:   xor ecx, ecx
                0x9C,                                           // 7:      pushfq
                0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, // 8..15:  or qword ptr [rsp], 0x100
                0x9D,                                           // 16:     popfq
                0x0F, 0xA2,                                     // 17..18: cpuid
                0x90,                                           // 19:     nop (expected #DB RIP!)
                0x4C, 0x89, 0xC3,                               // 20..22: mov rbx, r8
                0xC3                                            // 23:     ret
            };

            void* mem = alloc_rx_stub(kTfStub, sizeof(kTfStub));
            if (!mem) {
                out.push_back(make_result(
                    "CPUID-06", "CPUID",
                    "Trap Flag (EFLAGS.TF) + CPUID Single-Step RIP Check",
                    Severity::INFO, true,
                    "Could not allocate executable stub page (VirtualAlloc/VirtualProtect denied)."));
            } else {
                const auto base = reinterpret_cast<uintptr_t>(mem);
                g_tf_state = {};
                g_tf_state.stub_start = base;
                g_tf_state.stub_end = base + sizeof(kTfStub);
                g_tf_state.expected_rip = base + 19;

                PVOID hVeh = AddVectoredExceptionHandler(1, trap_flag_veh);
                using StubFn = void (*)();
                reinterpret_cast<StubFn>(mem)();
                if (hVeh) {
                    RemoveVectoredExceptionHandler(hVeh);
                }
                VirtualFree(mem, 0, MEM_RELEASE);

                if (g_tf_state.fired && g_tf_state.observed_rip == g_tf_state.expected_rip) {
                    out.push_back(make_result(
                        "CPUID-06", "CPUID",
                        "Trap Flag (EFLAGS.TF) + CPUID Single-Step RIP Check",
                        Severity::PASS, true,
                        "STATUS_SINGLE_STEP delivered accurately at post-CPUID NOP (offset +19; passes VMP 3.6+ #DB RIP check)."));
                } else if (ctx.is_host_vbs_root && g_tf_state.fired &&
                           g_tf_state.observed_rip == g_tf_state.expected_rip + 1) {
                    std::ostringstream d;
                    d << "STATUS_SINGLE_STEP fired at offset +20 (post-NOP) instead of +19 (post-CPUID) due to active HOST_VBS_ROOT "
                      << "(hvix64.exe intercepts CPUID and advances RIP without pending #DB injection; bare-metal VMP-exempt via 0x40000003).";
                    out.push_back(make_result(
                        "CPUID-06", "CPUID",
                        "Trap Flag (EFLAGS.TF) + CPUID Single-Step RIP Check",
                        Severity::SOFT_WARNING, true, d.str(),
                        "Disable host VBS ('bcdedit /set hypervisorlaunchtype off') to observe raw bare-metal #DB RIP delivery at offset +19."));
                } else {
                    std::ostringstream d;
                    d << "Defective #DB injection across CPUID! fired=" << (g_tf_state.fired ? "true" : "false")
                      << ", expected_offset=19, observed_offset="
                      << static_cast<long long>(g_tf_state.observed_rip - g_tf_state.stub_start);
                    out.push_back(make_result(
                        "CPUID-06", "CPUID",
                        "Trap Flag (EFLAGS.TF) + CPUID Single-Step RIP Check",
                        Severity::HARD_VM_DETECT, true, d.str(),
                        "Upgrade hypervisor (Linux KVM 6.x / VMware 17.x / VirtualBox >= 7.0.4) to fix #DB RIP advancement across CPUID VM-exits."));
                }
            }
        }
    }

    // --- CPUID-07: Legacy Hypervisor Backdoors (VMware Port 0x5658 & VPC 0x0F 0x3F) (VMP #13) ---
    {
        // 1) VMware I/O Backdoor port 0x5658 ("VMXh")
        static const unsigned char kVmwareStub[] = {
            0x49, 0x89, 0xD8,                   // 0..2:   mov r8, rbx
            0xB8, 0x68, 0x58, 0x4D, 0x56,       // 3..7:   mov eax, 0x564D5868
            0x31, 0xDB,                         // 8..9:   xor ebx, ebx
            0xB9, 0x0A, 0x00, 0x00, 0x00,       // 10..14: mov ecx, 10 (GETVERSION)
            0xBA, 0x58, 0x56, 0x00, 0x00,       // 15..19: mov edx, 0x5658
            0xED,                               // 20:     in eax, dx (must raise #GP)
            0x89, 0xD8,                         // 21..22: mov eax, ebx
            0x4C, 0x89, 0xC3,                   // 23..25: mov rbx, r8
            0xC3                                // 26:     ret
        };

        // 2) VirtualPC illegal opcode 0x0F 0x3F 0x07 0x0B
        static const unsigned char kVpcStub[] = {
            0x31, 0xC0,                         // 0..1: xor eax, eax
            0x0F, 0x3F, 0x07, 0x0B,             // 2..5: VPC backdoor opcode (must raise #UD)
            0xC3                                // 6:    ret
        };

        bool vmware_open = false;
        bool vpc_open = false;
        DWORD vmware_exc = 0;
        DWORD vpc_exc = 0;

        if (void* mem = alloc_rx_stub(kVmwareStub, sizeof(kVmwareStub))) {
            g_bd_state = {};
            g_bd_state.fault_ip = reinterpret_cast<uintptr_t>(mem) + 20;
            g_bd_state.skip_len = 1;
            PVOID hVeh = AddVectoredExceptionHandler(1, backdoor_veh);
            using FnU32 = uint32_t (*)();
            uint32_t magic_ret = reinterpret_cast<FnU32>(mem)();
            if (hVeh) RemoveVectoredExceptionHandler(hVeh);
            VirtualFree(mem, 0, MEM_RELEASE);

            vmware_exc = g_bd_state.exception_code;
            if (!g_bd_state.faulted && magic_ret == 0x564D5868u) {
                vmware_open = true;
            }
        }

        if (void* mem = alloc_rx_stub(kVpcStub, sizeof(kVpcStub))) {
            g_bd_state = {};
            g_bd_state.fault_ip = reinterpret_cast<uintptr_t>(mem) + 2;
            g_bd_state.skip_len = 4;
            PVOID hVeh = AddVectoredExceptionHandler(1, backdoor_veh);
            using FnVoid = void (*)();
            reinterpret_cast<FnVoid>(mem)();
            if (hVeh) RemoveVectoredExceptionHandler(hVeh);
            VirtualFree(mem, 0, MEM_RELEASE);

            vpc_exc = g_bd_state.exception_code;
            if (!g_bd_state.faulted) {
                vpc_open = true;
            }
        }

        std::ostringstream d;
        d << "VMware port 0x5658=" << (vmware_open ? "RESPONDED (VMXh)" : ("FAULT " + hex_u32(vmware_exc)))
          << "; VirtualPC 0x0F3F=" << (vpc_open ? "EXECUTED (OPEN)" : ("FAULT " + hex_u32(vpc_exc)));

        if (vmware_open || vpc_open) {
            out.push_back(make_result(
                "CPUID-07", "CPUID",
                "Legacy Backdoor Traps (VMware 0x5658 & VPC 0x0F3F)",
                Severity::HARD_VM_DETECT, true, d.str(),
                "Set <vmport state='off'/> in libvirt XML or monitor_control.restrict_backdoor = \"TRUE\" in VMware .vmx."));
        } else {
            out.push_back(make_result(
                "CPUID-07", "CPUID",
                "Legacy Backdoor Traps (VMware 0x5658 & VPC 0x0F3F)",
                Severity::PASS, true, d.str() + " (proper #GP/#UD faults)."));
        }
    }
}

} // namespace vmaudit
