"""x86-32 BPF JIT: ALU64 shift by register, count not masked.
Fixes 03f5781be2c7 ("bpf, x86_32: add eBPF JIT compiler for ia32").

The shld/shrd + shift use the low bits of %cl, but the 'cmp $32,%ecx' that
selects the >=32 correction uses the full, unmasked %ecx. A count of 64 wrongly
takes the >=32 path (shift by 32) where the interpreter leaves the value
unchanged (64 & 63 == 0). The fix uses 'test $32,%cl' (bit 5 of the masked
count) instead.
"""
from common import u, ref_shift, SAMPLE

M = 0xffffffff
def ge32(c, fixed):
    return bool(c & 32) if fixed else ((c & M) >= 32)

def lsh64(x, c, fixed):
    lo = x & M; hi = (x >> 32) & M; cl = c & 31
    nhi = hi if cl == 0 else ((hi << cl) | (lo >> (32 - cl))) & M
    nlo = (lo << cl) & M
    if ge32(c, fixed):
        nhi, nlo = nlo, 0
    return (nhi << 32) | nlo

def rsh64(x, c, fixed):
    lo = x & M; hi = (x >> 32) & M; cl = c & 31
    nlo = lo if cl == 0 else ((lo >> cl) | (hi << (32 - cl))) & M
    nhi = hi >> cl
    if ge32(c, fixed):
        nlo, nhi = nhi, 0
    return (nhi << 32) | nlo

def arsh64(x, c, fixed):
    lo = x & M; hi = (x >> 32) & M; cl = c & 31
    shi = hi - (1 << 32) if (hi >> 31) else hi
    nlo = lo if cl == 0 else ((lo >> cl) | (hi << (32 - cl))) & M
    nhi = (shi >> cl) & M
    if ge32(c, fixed):
        nlo = nhi
        nhi = M if (hi >> 31) else 0
    return (nhi << 32) | nlo

JIT = {'lsh': lsh64, 'rsh': rsh64, 'arsh': arsh64}

def check():
    wit = []
    for kind, f in JIT.items():
        for x in (1, (1 << 63) | 1, 0xdeadbeefcafef00d):
            for c in range(0, 130):
                if f(x, c, False) != ref_shift(x, c, 64, kind):
                    wit.append((kind, c, x)); break
            if wit and wit[-1][0] == kind:
                continue
    fix_ok = all(f(x, c, True) == ref_shift(x, c, 64, kind)
                 for kind, f in JIT.items()
                 for c in range(0, 200) for x in SAMPLE)
    k, c, x = wit[0]
    witness = ("ALU64 %s by %d of %#x -> interp %#x, pre-fix %#x, post-fix %#x"
               % (k.upper(), c, x, ref_shift(x, c, 64, k),
                  JIT[k](x, c, False), JIT[k](x, c, True)))
    return dict(name='x86-32-shift64', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit), witness=witness)

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
