"""ppc32 BPF JIT: 64-bit division/modulo by a constant (Tier B).
Fixes 51c66ad849a7 ("powerpc/bpf: Implement extended BPF on PPC32") and
8ecf3c1dab1c ("powerpc/bpf/32: Fix failing test_bpf tests").

BPF_ALU64 DIV/MOD by a power of two always used an arithmetic shift (srawi) and
negated the dividend for a negative immediate -- which is neither of the two
divisions BPF defines: unsigned (a negative imm is a divisor near 2^64, logical
shift) nor signed (round toward zero). We verify the two witnesses quoted in the
patch against the eBPF reference for unsigned 64-bit division.
"""
from common import u, MASKW

CASES = [
    # (dividend, imm, observed pre-fix JIT value)
    (0x37486f8a0000000f, -128, 0xff916f20ebffffff),
    (0xffff800000007fff, 0x40000000, 0xfffffffffffe0000),
]

def check():
    rows = []
    ok = True
    for x, imm, before in CASES:
        d = u((imm & MASKW[64]) if imm < 0 else imm, 64)
        ref = 0 if d == 0 else (u(x, 64) // d)
        bug_real = (before != ref)
        ok = ok and bug_real
        rows.append("%#x /u %d (=/u %#x): interp %#x, pre-fix JIT %#x -> diverges %s"
                    % (x, imm, d, ref, before, bug_real))
    return dict(name='ppc32-divmod-const', tier='B', bug_real=ok,
                fix_correct=None, ndiv=len(CASES), witness=" | ".join(rows))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
