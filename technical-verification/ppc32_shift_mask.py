"""ppc32 BPF JIT: 32-bit shift by register, count not masked.
Fixes 51c66ad849a7 ("powerpc/bpf: Implement extended BPF on PPC32").

Emits bare slw/srw/sraw (6-bit count); a 32-bit count of 32..63 clears the
result (or sign-fills for sraw) instead of masking with 31. Fix masks first.
The 64-bit forms rely on the 6-bit count and are handled separately.
"""
from common import u, sgn, ref_shift, MASKW, SAMPLE

def ppc32_shift(x, c, kind, masked):
    n = (c & 31) if masked else (c & 63)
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
        for c in range(0, 66):
            if ppc32_shift(x, c, kind, False) != ref_shift(x, c, 32, kind):
                wit.append((kind, c, x))
    fix_ok = all(ppc32_shift(x, c, kind, True) == ref_shift(x, c, 32, kind)
                 for kind in ('lsh', 'rsh', 'arsh')
                 for c in range(0, 200) for x in SAMPLE)
    k, c, x = wit[0]
    witness = ("w0 %s by %d of %#x -> interp %#x, pre-fix %#x, post-fix %#x"
               % (k.upper(), c, x, ref_shift(x, c, 32, k),
                  ppc32_shift(x, c, k, False), ppc32_shift(x, c, k, True)))
    return dict(name='ppc32-shift-mask', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit), witness=witness)

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
