"""ppc32 BPF JIT: sign-extending load leaves a stale high word (Tier A).
Fixes 8ecf3c1dab1c ("powerpc/bpf/32: Fix failing test_bpf tests").

BPF_MEMSX loads produce a 64-bit register, sign-extended from the loaded value.
The JIT wrote the destination high word only when the verifier did NOT insert a
zero-extension; but for BPF_MEMSX the verifier never inserts one, so the high
word kept its previous (stale) value. The fix always writes the sign (srawi 31).
"""
from common import u, MASKW

def memsx_load(loaded_lo, prev_dst, buggy):
    lo = u(loaded_lo, 32)                      # value already sign-extended into 32 bits
    if buggy:
        hi = (prev_dst >> 32) & 0xffffffff     # stale high word
    else:
        hi = 0xffffffff if (lo >> 31) else 0   # srawi dst,31 -> sign
    return (hi << 32) | lo

def check():
    # load a byte 0xFF (sign-extends to 0xffffffff in the low word) into a reg
    # whose previous value had a non-zero high word.
    loaded_lo = 0xffffffff
    prev = 0x1234567800000000
    spec = MASKW[64]                           # 0xffffffffffffffff
    bug = memsx_load(loaded_lo, prev, True)
    fix = memsx_load(loaded_lo, prev, False)
    bug_real = (bug != spec)
    fix_ok = (fix == spec) and \
             (memsx_load(0x7f, 0x1111111100000000, False) == 0x7f)
    return dict(name='ppc32-memsx', tier='A', bug_real=bug_real, fix_correct=fix_ok,
                ndiv=1,
                witness="MEMSX b=0xFF, stale hi: interp %#018x, pre-fix %#018x, post-fix %#018x"
                        % (spec, bug, fix))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
