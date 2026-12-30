"""arm32 BPF JIT: shift by register, count not masked (32 and 64 bits).
Fixes 39c13c204bb1 ("ARM: net: bpf: better code generation ...").

ARM shift instructions take the count from Rs[7:0], so a 32-bit count of 32
shifts everything out and a 64-bit count is not reduced mod 64, while BPF masks
with 31 / 63. The fix ANDs the count with 0x1f / 0x3f first. Modelled here for
the 32-bit ALU case (the classic-filter witness from the patch: 1 lsh 32).
"""
from common import u, sgn, ref_shift, MASKW, SAMPLE

def arm32_shift(x, c, kind, masked):
    n = (c & 31) if masked else (c & 0xff)   # Rs[7:0]
    x = u(x, 32)
    if kind == 'lsh':
        return 0 if n >= 32 else u(x << n, 32)
    if kind == 'rsh':
        return 0 if n >= 32 else x >> n
    if kind == 'arsh':
        if n >= 32:
            return MASKW[32] if (x >> 31) else 0
        return u(sgn(x, 32) >> n, 32)

def check():
    wit = []
    for kind in ('lsh', 'rsh', 'arsh'):
        x = 1 if kind == 'lsh' else 0x80000000
        for c in range(0, 256):
            if arm32_shift(x, c, kind, False) != ref_shift(x, c, 32, kind):
                wit.append((kind, c, x))
    fix_ok = all(arm32_shift(x, c, kind, True) == ref_shift(x, c, 32, kind)
                 for kind in ('lsh', 'rsh', 'arsh')
                 for c in range(0, 256) for x in SAMPLE)
    # the patch's named witness: ldi #1; lsh x(#32) -> interp 1, JIT 0
    named = (arm32_shift(1, 32, 'lsh', False), ref_shift(1, 32, 32, 'lsh'))
    return dict(name='arm32-shift-mask', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit),
                witness="classic filter '1 lsh 32': interp %#x, pre-fix JIT %#x (patch's example)"
                        % (named[1], named[0]))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
