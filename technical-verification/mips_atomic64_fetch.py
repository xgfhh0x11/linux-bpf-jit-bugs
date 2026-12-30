"""MIPS atomic64_fetch_*() truncate the returned old value (Tier A, not a JIT).
Fixes a38ee6bb14a4 ("MIPS: atomic: Use one macro to generate 32b & 64b functions").

ATOMIC_FETCH_OP() declared its temporaries as 'int' even when generating the
atomic64 variants, so atomic64_fetch_{add,sub,and,or,xor}() returned only the
low 32 bits of the old value, sign-extended (clang emits a 'sll'). The value
stored in memory is correct. Witness: a Landlock domain id (2^32 + random).
"""
from common import u, sgn, MASKW

def fetch_add(old, inc, buggy):
    ret = sgn(old & 0xffffffff, 32) & MASKW[64] if buggy else u(old, 64)
    return ret, u(old + inc, 64)     # (returned old value, new value in memory)

def check():
    old = (1 << 32) | 0xac68650f      # e.g. a fresh Landlock domain id
    inc = 1
    good_ret, good_mem = fetch_add(old, inc, False)
    bug_ret, bug_mem = fetch_add(old, inc, True)
    bug_real = (bug_ret != good_ret)
    mem_same = (bug_mem == good_mem)  # memory value is fine either way
    return dict(name='mips-atomic64-fetch', tier='A', bug_real=bug_real,
                fix_correct=(good_ret == u(old, 64)), ndiv=1,
                witness="fetch_add(old=%#x): correct returns %#x, pre-fix returns %#x (sign-extended low 32); memory correct both: %s"
                        % (old, good_ret, bug_ret, mem_same))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
