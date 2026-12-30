"""ppc64 BPF JIT: shift by register, count not masked.
Fixes 156d0e290e96 ("powerpc/ebpf/jit: Implement JIT compiler for extended BPF").

Pre-fix emits slw/srw/sraw (6-bit count) and sld/srd/srad (7-bit count)
straight, so a count >= the operand width zeroes the result (or sign-fills it
for the arithmetic shift) instead of shifting by the count masked with the
width. The fix masks the count (RLWINM .,27,31 / RLDICL .,58) first.
"""
from common import u, sgn, ref_shift, MASKW, SAMPLE

def power_shift(x, c, w, kind, masked):
    hostbits = 6 if w == 32 else 7
    n = (c & (w - 1)) if masked else (c & ((1 << hostbits) - 1))
    x = u(x, w)
    if kind == 'lsh':
        return 0 if n >= w else u(x << n, w)
    if kind == 'rsh':
        return 0 if n >= w else x >> n
    if kind == 'arsh':
        if n >= w:
            return MASKW[w] if (x >> (w - 1)) else 0
        return u(sgn(x, w) >> n, w)

def check():
    wit = []
    for w in (32, 64):
        for kind in ('lsh', 'rsh', 'arsh'):
            x = 1 if kind == 'lsh' else (1 << (w - 1))
            for c in range(0, 2 * w + 2):
                if power_shift(x, c, w, kind, False) != ref_shift(x, c, w, kind):
                    wit.append((w, kind, c, x))
    fix_ok = all(power_shift(x, c, w, kind, True) == ref_shift(x, c, w, kind)
                 for w in (32, 64) for kind in ('lsh', 'rsh', 'arsh')
                 for c in range(0, 300) for x in SAMPLE)
    w0 = wit[0]
    witness = ("ALU%d %s by %d of %#x -> interp %#x, pre-fix %#x, post-fix %#x"
               % (w0[0], w0[1].upper(), w0[2], w0[3],
                  ref_shift(w0[3], w0[2], w0[0], w0[1]),
                  power_shift(w0[3], w0[2], w0[0], w0[1], False),
                  power_shift(w0[3], w0[2], w0[0], w0[1], True)))
    return dict(name='ppc64-shift-mask', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit), witness=witness)

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
