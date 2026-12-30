"""sparc64 BPF JIT: immediate of a 64-bit store not sign-extended (Tier A).
Fixes 7a12b5031c6b ("sparc64: Add eBPF JIT.").

BPF_ST | BPF_MEM | BPF_DW stores its 32-bit immediate sign-extended to 64 bits.
The JIT loaded it with emit_loadimm(), which zero-extends any constant that
does not fit in 13 bits. Storing 0x80000001 wrote 0x0000000080000001 instead of
0xffffffff80000001. The fix uses emit_loadimm_sext().
"""
from common import u, sgn, MASKW

def store_dw_imm(imm32, buggy):
    if buggy:
        return u(imm32, 32)                 # zero-extended (the bug)
    return sgn(imm32, 32) & MASKW[64]       # sign-extended (spec + fix)

def check():
    wit = []
    for imm in (0x80000001, 0xffffffff, 0x7fff, 0x2000, 0x80000000):
        spec = sgn(imm, 32) & MASKW[64]
        bug = store_dw_imm(imm, True)
        fix = store_dw_imm(imm, False)
        if bug != spec:
            wit.append("ST.DW imm=%#x: interp stores %#018x, pre-fix stores %#018x, post-fix %#018x"
                       % (imm, spec, bug, fix))
    fix_ok = all(store_dw_imm(i, False) == (sgn(i, 32) & MASKW[64])
                 for i in range(-5, 5)) and \
             all(store_dw_imm(i, False) == (sgn(i, 32) & MASKW[64])
                 for i in (0x80000001, 0xffffffff, 0x7fffffff))
    return dict(name='sparc64-store-imm', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit), witness=wit[0])

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
