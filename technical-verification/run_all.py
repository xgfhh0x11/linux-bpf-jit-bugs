#!/usr/bin/env python3
"""Run every technical check and print a table.

Each check confirms, purely in Python (no kernel), that a reported JIT defect
is a genuine specification violation: the eBPF *reference* semantics (what the
interpreter computes) disagree with the *pre-fix* JIT behaviour on an input the
verifier allows, and agree with the *post-fix* behaviour.

Tiers:
  A  self-contained proof from the host ISA + patch (brute-force witness)
  B  patch's hardware-observed witness verified against the reference
  C  control-flow / concurrency logic model (runtime evidence is authoritative)

The post-fix code is modelled only where the fix-ok column says YES.

Note: ppc32-mov-fold is not modelled here -- its reproducer is withheld by the
author on purpose; see its README in the archive.
"""
import importlib

MODULES = [
    'ppc64_shift_mask', 'ppc32_shift_mask', 'arm32_shift_mask',
    'x86_32_shift64', 'riscv32_shift64', 'shift64_same_reg',
    'tailcall_index', 'mips_atomic64_fetch', 'sparc64_store_imm',
    'ppc32_divmod_const', 'ppc32_memsx', 'tailcall_count', 'xfrm_netns',
]

def main():
    results = [importlib.import_module(m).check() for m in MODULES]
    name_w = max(len(r['name']) for r in results)
    print("=" * (name_w + 34))
    print("%-*s  tier  bug?  fix-ok?" % (name_w, "defect"))
    print("=" * (name_w + 34))
    all_ok = True
    for r in results:
        ok = r['bug_real'] and r['fix_correct'] is not False
        all_ok = all_ok and ok
        print("%-*s   %s    %-4s  %-4s" % (name_w, r['name'], r['tier'],
              "YES" if r['bug_real'] else "no",
              "n/a" if r['fix_correct'] is None else ("YES" if r['fix_correct'] else "NO")))
    print("=" * (name_w + 34))
    print()
    for r in results:
        print("* %s" % r['name'])
        print("    %s" % r['witness'])
    print()
    print("fix-ok n/a: the post-fix code is not modelled by that script.")
    print("EVERY CHECK FINDS THE DIVERGENCE; NO MODELLED FIX DISAGREES WITH THE INTERPRETER:", all_ok)
    return 0 if all_ok else 1

if __name__ == '__main__':
    raise SystemExit(main())
