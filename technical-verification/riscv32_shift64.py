"""riscv32 (RV32) BPF JIT: ALU64 shift by register, count not masked.
Fixes 5f316b65e99f ("riscv, bpf: Add RV32G eBPF JIT").

The 64-bit shift is synthesised by branching on (amount - 32) and shifting with
32-bit instructions, with the amount taken straight from the source register,
never masked (the interpreter masks with 63). A count of 64 takes the '>= 32'
path (shift by 32) where the interpreter leaves the value unchanged. The RV32
sll/srl themselves use count & 31. The fix ANDs the amount with 63 first.
(The same patch also fixes a dst==src clobber: see shift64_same_reg.py.)
Modelled instruction-for-instruction for the LSH synthesis.
"""
from common import u, ref_shift, SAMPLE

M = 0xffffffff
def rv32_lsh64(x, a, fixed):
    lo = x & M; hi = (x >> 32) & M
    cnt = (a & 63) if fixed else (a & M)      # value feeding the branch/shifts
    t0 = (cnt - 32) & M
    t0s = t0 - (1 << 32) if (t0 >> 31) else t0
    if t0s < 0:                               # SMALL path (amount < 32 signed)
        t0v = (lo >> 1) >> ((31 - cnt) & 31)
        hi2 = ((hi << (cnt & 31)) & M | t0v) & M
        lo2 = (lo << (cnt & 31)) & M
        return (hi2 << 32) | lo2
    hi2 = (lo << (t0 & 31)) & M               # BIG path
    return (hi2 << 32) | 0

def check():
    wit = []
    for x in (1, 0xdeadbeefcafef00d, (1 << 63) | 1):
        for a in range(0, 130):
            if rv32_lsh64(x, a, False) != ref_shift(x, a, 64, 'lsh'):
                wit.append((a, x)); break
    fix_ok = all(rv32_lsh64(x, a, True) == ref_shift(x, a, 64, 'lsh')
                 for a in range(0, 200) for x in SAMPLE)
    a, x = wit[0]
    witness = ("ALU64 LSH by %d of %#x -> interp %#x, pre-fix %#x, post-fix %#x"
               % (a, x, ref_shift(x, a, 64, 'lsh'),
                  rv32_lsh64(x, a, False), rv32_lsh64(x, a, True)))
    return dict(name='riscv32-shift64', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit), witness=witness)

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
