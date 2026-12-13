#!/usr/bin/env python3
"""
patch-kvm-kernel.py

Automated, fail-fast stealth source patcher for Linux 6.x KVM (6.6 / 6.8 / 6.12 / 6.14+).
Implements:
  1. Approach A CPUID VM-exit tsc_offset compensation in arch/x86/kvm/vmx/vmx.c (Intel VT-x)
     and arch/x86/kvm/svm/svm.c (AMD-V), keeping RDTSC/RDTSCP unintercepted and updating
     l1_tsc_offset / tsc_offset using module-local hardware primitives (vmcs_write64 /
     vmcb->control.tsc_offset + vmcb_mark_dirty, guarded by !is_guest_mode(vcpu)) because
     kvm_vcpu_write_tsc_offset() is static in arch/x86/kvm/x86.c and not exported to
     kvm-intel.ko / kvm-amd.ko.
  2. Invalid CPUID leaf fallback alignment in arch/x86/kvm/cpuid.c so querying hidden
     0x40000000..0x400000FF returns CPUID[MaxBasicLeaf] on Intel guests (Intel SDM Vol. 2A)
     and all zeros on AMD guests (AMD APM Vol. 3).
  3. Strict enforcement of kvm.ignore_msrs=0 and #GP(0) injection on both RDMSR and WRMSR
     for hidden KVM MSRs (0x4b564d00..0x4b564d07, incl. MSR_KVM_ASYNC_PF_INT 0x4b564d06)
     in arch/x86/kvm/x86.c. (Setting ignore_msrs=1 silently returns 0 instead of #GP(0),
     immediately exposing KVM to RDMSR #GP anti-VM checks in VMAware, Al-Khaser, Pafish.)

Supports --dry-run, --verify, and unit testing against mock kernel source trees.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Tuple


@dataclass
class KvmPatchConfig:
    synthetic_cpuid_cycles: int = 120
    vmexit_overhead_cycles: int = 450
    max_comp_cycles: int = 4000
    enforce_ignore_msrs_zero: bool = True


@dataclass
class FilePatchResult:
    rel_path: str
    status: str  # PATCHED, ALREADY_CLEAN, SKIPPED_MISSING, FAILED
    changes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


VMX_MARKER = "/* STEALTH_VMX_CPUID_TSC_COMP */"
SVM_MARKER = "/* STEALTH_SVM_CPUID_TSC_COMP */"
X86_MARKER = "/* STEALTH_KVM_MSR_GP_ENFORCED */"
X86_SET_MARKER = "/* STEALTH_KVM_SET_MSR_GP_ENFORCED */"
CPUID_MARKER = "/* STEALTH_CPUID_INVALID_LEAF_ALIGNED */"


def build_vmx_helper(cfg: KvmPatchConfig) -> str:
    return f"""{VMX_MARKER}
#define KVM_STEALTH_SYNTHETIC_CPUID_CYCLES {cfg.synthetic_cpuid_cycles}ULL
#define KVM_STEALTH_VMEXIT_OVERHEAD_CYCLES {cfg.vmexit_overhead_cycles}ULL
#define KVM_STEALTH_MAX_COMP_CYCLES        {cfg.max_comp_cycles}ULL

static int handle_cpuid_stealth(struct kvm_vcpu *vcpu)
{{
\tu64 exit_start = rdtsc_ordered();
\tint ret = kvm_emulate_cpuid(vcpu);
\tu64 exit_end = rdtsc_ordered();
\tu64 elapsed = (exit_end > exit_start) ? (exit_end - exit_start) : 0ULL;
\tu64 total_overhead = elapsed + KVM_STEALTH_VMEXIT_OVERHEAD_CYCLES;
\tu64 target_cost = KVM_STEALTH_SYNTHETIC_CPUID_CYCLES + (exit_end & 0x1FULL);

\tif (!is_guest_mode(vcpu) && total_overhead > target_cost) {{
\t\tu64 adjust = total_overhead - target_cost;
\t\tif (adjust > KVM_STEALTH_MAX_COMP_CYCLES)
\t\t\tadjust = KVM_STEALTH_MAX_COMP_CYCLES;
\t\tvcpu->arch.l1_tsc_offset -= adjust;
\t\tvcpu->arch.tsc_offset -= adjust;
\t\tvmcs_write64(TSC_OFFSET, vcpu->arch.tsc_offset);
\t}}
\treturn ret;
}}
"""


def build_svm_helper(cfg: KvmPatchConfig, inner_handler: str) -> str:
    return f"""{SVM_MARKER}
#define KVM_STEALTH_SVM_SYNTHETIC_CPUID_CYCLES {cfg.synthetic_cpuid_cycles}ULL
#define KVM_STEALTH_SVM_VMEXIT_OVERHEAD_CYCLES {cfg.vmexit_overhead_cycles}ULL
#define KVM_STEALTH_SVM_MAX_COMP_CYCLES        {cfg.max_comp_cycles}ULL

static int svm_cpuid_interception_stealth(struct kvm_vcpu *vcpu)
{{
\tu64 exit_start = rdtsc_ordered();
\tint ret = {inner_handler}(vcpu);
\tu64 exit_end = rdtsc_ordered();
\tu64 elapsed = (exit_end > exit_start) ? (exit_end - exit_start) : 0ULL;
\tu64 total_overhead = elapsed + KVM_STEALTH_SVM_VMEXIT_OVERHEAD_CYCLES;
\tu64 target_cost = KVM_STEALTH_SVM_SYNTHETIC_CPUID_CYCLES + (exit_end & 0x1FULL);

\tif (!is_guest_mode(vcpu) && total_overhead > target_cost) {{
\t\tu64 adjust = total_overhead - target_cost;
\t\tif (adjust > KVM_STEALTH_SVM_MAX_COMP_CYCLES)
\t\t\tadjust = KVM_STEALTH_SVM_MAX_COMP_CYCLES;
\t\tvcpu->arch.l1_tsc_offset -= adjust;
\t\tvcpu->arch.tsc_offset -= adjust;
\t\tto_svm(vcpu)->vmcb->control.tsc_offset = vcpu->arch.tsc_offset;
\t\tvmcb_mark_dirty(to_svm(vcpu)->vmcb, VMCB_INTERCEPTS);
\t}}
\treturn ret;
}}
"""


def patch_vmx_c(text: str, cfg: KvmPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    if VMX_MARKER in text:
        return text, changes, errors

    # Verify RDTSC exiting is NOT being enabled (Approach A keeps RDTSC/RDTSCP unintercepted)
    table_pat = r'(static\s+int\s+\(\*const\s+kvm_vmx_exit_handlers\[\]\)\s*\(\s*struct\s+kvm_vcpu\s*\*\s*vcpu\s*\)\s*=\s*\{)'
    m_table = re.search(table_pat, text)
    if not m_table:
        errors.append("Anchor not found: kvm_vmx_exit_handlers[] in arch/x86/kvm/vmx/vmx.c")
        return text, changes, errors

    entry_pat = r'(\[EXIT_REASON_CPUID\]\s*=\s*)(kvm_emulate_cpuid|handle_cpuid)(\s*,)'
    if not re.search(entry_pat, text):
        errors.append("Anchor not found: [EXIT_REASON_CPUID] = kvm_emulate_cpuid, in vmx.c")
        return text, changes, errors

    helper = build_vmx_helper(cfg)
    text = text[:m_table.start()] + helper + "\n" + text[m_table.start():]
    text, n = re.subn(entry_pat, r'\g<1>handle_cpuid_stealth\g<3>', text, count=1)
    if n == 0:
        errors.append("Failed to wire [EXIT_REASON_CPUID] -> handle_cpuid_stealth")
        return text, changes, errors

    changes.append(
        f"Injected Approach A Intel VMX handle_cpuid_stealth() using module-local vmcs_write64(TSC_OFFSET, ...) "
        f"(target={cfg.synthetic_cpuid_cycles} cyc, overhead={cfg.vmexit_overhead_cycles} cyc, "
        f"clamp={cfg.max_comp_cycles} cyc)"
    )
    return text, changes, errors


def patch_svm_c(text: str, cfg: KvmPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    if SVM_MARKER in text:
        return text, changes, errors

    table_pat = r'(static\s+int\s+\(\*const\s+svm_exit_handlers\[\]\)\s*\(\s*struct\s+kvm_vcpu\s*\*\s*vcpu\s*\)\s*=\s*\{)'
    m_table = re.search(table_pat, text)
    if not m_table:
        errors.append("Anchor not found: svm_exit_handlers[] in arch/x86/kvm/svm/svm.c")
        return text, changes, errors

    entry_pat = r'(\[SVM_EXIT_CPUID\]\s*=\s*)(kvm_emulate_cpuid|cpuid_interception)(\s*,)'
    m_entry = re.search(entry_pat, text)
    if not m_entry:
        errors.append("Anchor not found: [SVM_EXIT_CPUID] = ... in svm.c")
        return text, changes, errors

    inner_handler = m_entry.group(2)
    helper = build_svm_helper(cfg, inner_handler)
    text = text[:m_table.start()] + helper + "\n" + text[m_table.start():]
    text, n = re.subn(entry_pat, r'\g<1>svm_cpuid_interception_stealth\g<3>', text, count=1)
    if n == 0:
        errors.append("Failed to wire [SVM_EXIT_CPUID] -> svm_cpuid_interception_stealth")
        return text, changes, errors

    changes.append(
        f"Injected Approach A AMD SVM svm_cpuid_interception_stealth() wrapping {inner_handler}() "
        f"using module-local vmcb->control.tsc_offset + vmcb_mark_dirty()"
    )
    return text, changes, errors


def patch_x86_c(text: str, cfg: KvmPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    # 1. Enforce ignore_msrs = false (NEVER 1 / true — ignore_msrs=1 suppresses #GP on RDMSR(0x40000000/0x4b564d00))
    p_ignore_true = r'(bool\s+(?:__read_mostly\s+)?ignore_msrs\s*=\s*)(true|1)(\s*;)'
    text, n_ign = re.subn(
        p_ignore_true,
        r'\g<1>false\g<3> /* stealth: ignore_msrs MUST stay 0 so unhandled/HV MSRs raise #GP(0) */',
        text,
    )
    if n_ign:
        changes.append("Forced ignore_msrs default from true/1 -> false (0) to preserve #GP(0) MSR checks")

    # 2. Enforce #GP(0) on KVM paravirt MSRs (0x4b564d00..0x4b564d07, incl. MSR_KVM_ASYNC_PF_INT 0x4b564d06)
    # when KVM CPUID signature is hidden — on BOTH RDMSR (kvm_get_msr_common) and WRMSR (kvm_set_msr_common).
    if X86_MARKER not in text:
        p_msr_fn = r'(int\s+kvm_get_msr_common\s*\(\s*struct\s+kvm_vcpu\s*\*\s*vcpu\s*,\s*struct\s+msr_data\s*\*\s*msr_info\s*\)\s*\{)'
        m_fn = re.search(p_msr_fn, text, flags=re.DOTALL)
        if not m_fn:
            errors.append("Anchor not found: int kvm_get_msr_common(struct kvm_vcpu *vcpu, struct msr_data *msr_info)")
            return text, changes, errors

        guard_code = f"""
\t{X86_MARKER}
\t/* Reject KVM paravirt MSRs (0x4b564d00..0x4b564d07, incl. MSR_KVM_ASYNC_PF_INT 0x4b564d06)
\t * with #GP(0) when KVM CPUID leaf 0x40000000 is hidden.
\t * Note: kvm.ignore_msrs MUST remain 0; setting ignore_msrs=1 silently returns 0
\t * instead of injecting #GP(0), which immediately exposes KVM to anti-VM MSR probes. */
\tif (!msr_info->host_initiated &&
\t    msr_info->index >= 0x4b564d00U &&
\t    msr_info->index <= 0x4b564d07U &&
\t    !kvm_find_cpuid_entry(vcpu, KVM_CPUID_SIGNATURE))
\t\treturn 1;
"""
        text = text[:m_fn.end()] + guard_code + text[m_fn.end():]
        changes.append(
            "Injected RDMSR #GP(0) guard in kvm_get_msr_common() for hidden KVM MSRs (0x4b564d00..0x4b564d07)"
        )

    if X86_SET_MARKER not in text:
        p_set_fn = r'(int\s+kvm_set_msr_common\s*\(\s*struct\s+kvm_vcpu\s*\*\s*vcpu\s*,\s*struct\s+msr_data\s*\*\s*msr_info\s*\)\s*\{)'
        m_set = re.search(p_set_fn, text, flags=re.DOTALL)
        if m_set:
            set_guard = f"""
\t{X86_SET_MARKER}
\t/* Reject WRMSR to hidden KVM paravirt MSRs (0x4b564d00..0x4b564d07) with #GP(0). */
\tif (!msr_info->host_initiated &&
\t    msr_info->index >= 0x4b564d00U &&
\t    msr_info->index <= 0x4b564d07U &&
\t    !kvm_find_cpuid_entry(vcpu, KVM_CPUID_SIGNATURE))
\t\treturn 1;
"""
            text = text[:m_set.end()] + set_guard + text[m_set.end():]
            changes.append(
                "Injected WRMSR #GP(0) guard in kvm_set_msr_common() for hidden KVM MSRs (0x4b564d00..0x4b564d07)"
            )

    return text, changes, errors


def patch_cpuid_c(text: str, cfg: KvmPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    if CPUID_MARKER in text:
        return text, changes, errors

    # Anchor on bool kvm_cpuid(struct kvm_vcpu *vcpu, u32 *eax, u32 *ebx, u32 *ecx, u32 *edx, bool exact_only)
    # In Linux 6.x, kvm_cpuid calls kvm_find_cpuid_entry_index / cpuid_entry2_find and checks out-of-range fallback.
    p_fn = r'(bool\s+kvm_cpuid\s*\([^)]*\)\s*\{)'
    m_fn = re.search(p_fn, text, flags=re.DOTALL)
    if not m_fn:
        errors.append("Anchor not found: bool kvm_cpuid(...) in arch/x86/kvm/cpuid.c")
        return text, changes, errors

    # Locate the `if (best)` / `else` zeroing block inside kvm_cpuid() or inject a clean post-lookup alignment
    p_zero = r'([ \t]*\*eax\s*=\s*\*ebx\s*=\s*\*ecx\s*=\s*\*edx\s*=\s*0\s*;)'
    m_zero = re.search(p_zero, text[m_fn.start():])
    if not m_zero:
        errors.append("Anchor not found: *eax = *ebx = *ecx = *edx = 0; inside kvm_cpuid()")
        return text, changes, errors

    abs_start = m_fn.start() + m_zero.start()
    abs_end = m_fn.start() + m_zero.end()
    aligned_fallback = f"""{CPUID_MARKER}
\t\t/* Align out-of-range/hidden hypervisor leaf fallback with bare-metal silicon:
\t\t * Intel SDM Vol. 2A: unimplemented leaves (incl. hidden 0x40000000..0x400000FF)
\t\t * return CPUID[MaxBasicLeaf]. AMD APM Vol. 3: return all zeros. */
\t\tif (!exact_only && (function >= 0x40000000U && function <= 0x400000FFU) &&
\t\t    guest_cpuid_is_intel(vcpu)) {{
\t\t\tstruct kvm_cpuid_entry2 *basic0 = kvm_find_cpuid_entry(vcpu, 0);
\t\t\tstruct kvm_cpuid_entry2 *max_leaf = basic0 ?
\t\t\t\tkvm_find_cpuid_entry_index(vcpu, basic0->eax, 0) : NULL;
\t\t\tif (max_leaf) {{
\t\t\t\t*eax = max_leaf->eax;
\t\t\t\t*ebx = max_leaf->ebx;
\t\t\t\t*ecx = max_leaf->ecx;
\t\t\t\t*edx = max_leaf->edx;
\t\t\t}} else {{
\t\t\t\t*eax = *ebx = *ecx = *edx = 0;
\t\t\t}}
\t\t}} else {{
\t\t\t*eax = *ebx = *ecx = *edx = 0;
\t\t}}"""

    text = text[:abs_start] + aligned_fallback + text[abs_end:]
    changes.append(
        "Aligned invalid/hidden CPUID leaf (0x40000000..0x400000FF) fallback in kvm_cpuid(): "
        "Intel -> CPUID[MaxBasicLeaf], AMD -> all zeros"
    )
    return text, changes, errors


def verify_kvm_file(rel_path: str, text: str) -> List[str]:
    issues: List[str] = []
    if rel_path == "arch/x86/kvm/vmx/vmx.c":
        if VMX_MARKER not in text:
            issues.append("Missing Approach A VMX CPUID tsc_offset patch marker")
        if "vmcs_write64(TSC_OFFSET, vcpu->arch.tsc_offset)" not in text:
            issues.append("Missing module-local vmcs_write64(TSC_OFFSET, vcpu->arch.tsc_offset) in vmx.c")
        if "is_guest_mode(vcpu)" not in text:
            issues.append("Missing !is_guest_mode(vcpu) guard in vmx.c")
        if "kvm_vcpu_write_tsc_offset(" in text:
            issues.append("Invalid unexported kvm_vcpu_write_tsc_offset() call in vmx.c")
        if "[EXIT_REASON_CPUID] = handle_cpuid_stealth" not in text:
            issues.append("EXIT_REASON_CPUID not wired to handle_cpuid_stealth")
    elif rel_path == "arch/x86/kvm/svm/svm.c":
        if SVM_MARKER not in text:
            issues.append("Missing Approach A SVM CPUID tsc_offset patch marker")
        if "to_svm(vcpu)->vmcb->control.tsc_offset = vcpu->arch.tsc_offset" not in text:
            issues.append("Missing module-local vmcb->control.tsc_offset update in svm.c")
        if "vmcb_mark_dirty(to_svm(vcpu)->vmcb, VMCB_INTERCEPTS)" not in text:
            issues.append("Missing vmcb_mark_dirty(..., VMCB_INTERCEPTS) in svm.c")
        if "is_guest_mode(vcpu)" not in text:
            issues.append("Missing !is_guest_mode(vcpu) guard in svm.c")
        if "kvm_vcpu_write_tsc_offset(" in text:
            issues.append("Invalid unexported kvm_vcpu_write_tsc_offset() call in svm.c")
        if "[SVM_EXIT_CPUID] = svm_cpuid_interception_stealth" not in text:
            issues.append("SVM_EXIT_CPUID not wired to svm_cpuid_interception_stealth")
    elif rel_path == "arch/x86/kvm/x86.c":
        if re.search(r'bool\s+(?:__read_mostly\s+)?ignore_msrs\s*=\s*(true|1)\s*;', text):
            issues.append("ignore_msrs is set to true/1 (MUST be false/0 to preserve #GP(0) checks!)")
        if X86_MARKER not in text or "0x4b564d07U" not in text:
            issues.append("Missing RDMSR #GP(0) guard (0x4b564d00..0x4b564d07) in kvm_get_msr_common()")
        if re.search(r'int\s+kvm_set_msr_common\s*\(', text) and X86_SET_MARKER not in text:
            issues.append("Missing WRMSR #GP(0) guard (0x4b564d00..0x4b564d07) in kvm_set_msr_common()")
    elif rel_path == "arch/x86/kvm/cpuid.c":
        if CPUID_MARKER not in text:
            issues.append("Missing Intel/AMD invalid CPUID leaf fallback alignment in cpuid.c")
    return issues


PatchFn = Callable[[str, KvmPatchConfig], Tuple[str, List[str], List[str]]]

KERNEL_TARGETS: List[Tuple[str, PatchFn]] = [
    ("arch/x86/kvm/vmx/vmx.c", patch_vmx_c),
    ("arch/x86/kvm/svm/svm.c", patch_svm_c),
    ("arch/x86/kvm/x86.c", patch_x86_c),
    ("arch/x86/kvm/cpuid.c", patch_cpuid_c),
]


def run_patcher(
    kernel_dir: Path,
    cfg: KvmPatchConfig,
    dry_run: bool = False,
    verify_only: bool = False,
    strict_all_files: bool = False,
) -> Tuple[int, List[FilePatchResult]]:
    if not kernel_dir.is_dir():
        raise FileNotFoundError(f"Linux kernel directory does not exist: {kernel_dir}")

    results: List[FilePatchResult] = []
    present = 0
    failed = False

    for rel_path, fn in KERNEL_TARGETS:
        full_path = kernel_dir / rel_path
        if not full_path.is_file():
            if strict_all_files:
                results.append(FilePatchResult(rel_path, "FAILED", errors=["Required KVM kernel file missing"]))
                failed = True
            else:
                results.append(FilePatchResult(rel_path, "SKIPPED_MISSING"))
            continue

        present += 1
        original = full_path.read_text(encoding="utf-8", errors="surrogateescape")

        if verify_only:
            issues = verify_kvm_file(rel_path, original)
            if issues:
                results.append(FilePatchResult(rel_path, "FAILED", errors=issues))
                failed = True
            else:
                results.append(FilePatchResult(rel_path, "ALREADY_CLEAN"))
            continue

        updated, changes, errors = fn(original, cfg)
        if errors:
            results.append(FilePatchResult(rel_path, "FAILED", changes=changes, errors=errors))
            failed = True
            continue

        issues = verify_kvm_file(rel_path, updated)
        if issues:
            results.append(FilePatchResult(rel_path, "FAILED", changes=changes, errors=issues))
            failed = True
            continue

        if updated != original:
            if not dry_run:
                full_path.write_text(updated, encoding="utf-8", errors="surrogateescape")
            results.append(FilePatchResult(rel_path, "PATCHED", changes=changes))
        else:
            results.append(FilePatchResult(rel_path, "ALREADY_CLEAN"))

    if present == 0:
        raise RuntimeError(f"No recognized Linux KVM source files found under {kernel_dir}.")

    return (1 if failed else 0), results


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Automated stealth source patcher for Linux 6.x KVM (Approach A tsc_offset + invalid-leaf + ignore_msrs=0)."
    )
    p.add_argument("--kernel-dir", required=True, type=Path, help="Path to Linux 6.x kernel source root")
    p.add_argument(
        "--synthetic-cpuid-cycles",
        type=int,
        default=120,
        help="Target bare-metal CPUID cycle cost (default: 120; valid range 60..240)",
    )
    p.add_argument(
        "--vmexit-overhead-cycles",
        type=int,
        default=450,
        help="Calibrated hardware VM-exit + VM-entry boundary cycles outside handler (default: 450)",
    )
    p.add_argument(
        "--max-compensation-cycles",
        type=int,
        default=4000,
        help="Safety upper clamp for per-exit tsc_offset subtraction (default: 4000)",
    )
    p.add_argument("--strict-all-files", action="store_true", help="Fail if any of the 4 KVM files is missing")
    p.add_argument("--dry-run", action="store_true", help="Preview patches without modifying files on disk")
    p.add_argument("--verify", action="store_true", help="Verify Linux KVM source tree is cleanly hardened")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not (60 <= args.synthetic_cpuid_cycles <= 240):
        print("[ERROR] --synthetic-cpuid-cycles must be in bare-metal range 60..240.", file=sys.stderr)
        return 2
    if not (0 <= args.vmexit_overhead_cycles <= 2500):
        print("[ERROR] --vmexit-overhead-cycles must be in 0..2500.", file=sys.stderr)
        return 2
    if not (500 <= args.max_compensation_cycles <= 20000):
        print("[ERROR] --max-compensation-cycles must be in 500..20000.", file=sys.stderr)
        return 2

    cfg = KvmPatchConfig(
        synthetic_cpuid_cycles=args.synthetic_cpuid_cycles,
        vmexit_overhead_cycles=args.vmexit_overhead_cycles,
        max_comp_cycles=args.max_compensation_cycles,
    )

    mode = "VERIFY" if args.verify else ("DRY-RUN" if args.dry_run else "PATCH")
    print(f"=== Linux 6.x KVM Stealth Patcher [{mode}] ===")
    print(f"  Kernel dir:            {args.kernel_dir}")
    print(f"  Approach:              Approach A (CPUID VM-exit tsc_offset subtraction; RDTSC unintercepted)")
    print(f"  Target CPUID cycles:   {cfg.synthetic_cpuid_cycles} (+0..31 jitter)")
    print(f"  VM-exit overhead est.: {cfg.vmexit_overhead_cycles} cycles (clamp: {cfg.max_comp_cycles})")
    print(f"  kvm.ignore_msrs:       ENFORCED 0 (preserves bare-metal #GP(0) on HV/KVM RDMSR checks)")

    try:
        rc, results = run_patcher(
            kernel_dir=args.kernel_dir,
            cfg=cfg,
            dry_run=args.dry_run,
            verify_only=args.verify,
            strict_all_files=args.strict_all_files,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    counts = {"PATCHED": 0, "ALREADY_CLEAN": 0, "SKIPPED_MISSING": 0, "FAILED": 0}
    for res in results:
        counts[res.status] = counts.get(res.status, 0) + 1
        if res.status == "SKIPPED_MISSING":
            continue
        print(f"  [{res.status:13s}] {res.rel_path}")
        for ch in res.changes:
            print(f"      + {ch}")
        for err in res.errors:
            print(f"      ! {err}", file=sys.stderr)

    print(
        f"Summary: patched={counts['PATCHED']} clean={counts['ALREADY_CLEAN']} "
        f"skipped={counts['SKIPPED_MISSING']} failed={counts['FAILED']}"
    )
    return rc


if __name__ == "__main__":
    sys.exit(main())
