"""Shared helpers: fixed-width integer arithmetic and the eBPF reference
semantics (RFC 9669, exactly as the in-kernel interpreter implements them).

Every check compares three functions on the same inputs:
  * the eBPF *reference* (what the portable interpreter computes),
  * the *pre-fix* JIT behaviour (derived from the host ISA / the patch's '-' lines),
  * the *post-fix* JIT behaviour (the patch's '+' lines).
A defect is real iff reference != pre-fix for some input the verifier allows;
the fix is correct iff reference == post-fix for all such inputs.
"""

MASKW = {32: (1 << 32) - 1, 64: (1 << 64) - 1}

def u(x, w):
    "x as an unsigned w-bit value"
    return x & MASKW[w]

def sgn(x, w):
    "x as a signed w-bit value"
    x = u(x, w)
    return x - (1 << w) if (x >> (w - 1)) else x

def ref_shift(x, c, w, kind):
    "eBPF reference shift: count masked with width-1 (RFC 9669 Sec 4.1)."
    n = c & (w - 1)
    x = u(x, w)
    if kind == 'lsh':
        return u(x << n, w)
    if kind == 'rsh':
        return x >> n
    if kind == 'arsh':
        return u(sgn(x, w) >> n, w)
    raise ValueError(kind)

# A spread of revealing values used to confirm a fix matches the interpreter.
SAMPLE = [0, 1, 2, 3, 7, 0x7fffffff, 0x80000000, 0xffffffff,
          (1 << 31), (1 << 63), (1 << 63) | 1, MASKW[64],
          0x37486f8a0000000f, 0xffff800000007fff, 0x5892c1e70000ffff]
