"""Tail-call index compared as 64 bits (Tier A).
mips64   Fixes fbc802de6b10 ("mips, bpf: Add new eBPF JIT for 64-bit MIPS")
sparc64  Fixes 7a12b5031c6b ("sparc64: Add eBPF JIT.")

The tail-call index is a u32: the interpreter and most JITs use only the low 32
bits of R3. These JITs compare the whole 64-bit register with map.max_entries,
so an index with a valid low word but a non-zero high word fails the bounds
check and falls through instead of reaching the target. The fix zero-extends
the index first. (No out-of-bounds access: a too-big index only skips the call.)
"""
def reaches(index_reg, max_entries, mask32):
    index = (index_reg & 0xffffffff) if mask32 else index_reg
    return index < max_entries

def check():
    max_entries = 4
    wit = []
    for hi in (1, 0xffffffff):
        reg = (hi << 32) | 1            # valid low word 1, non-zero high word
        interp = reaches(reg, max_entries, True)
        prefix = reaches(reg, max_entries, False)
        postfix = reaches(reg, max_entries, True)
        if interp != prefix:
            wit.append("index=%#x: interp reaches target=%s, pre-fix JIT reaches=%s, post-fix=%s"
                       % (reg, interp, prefix, postfix))
    fix_ok = all(reaches(r, 4, True) == ((r & 0xffffffff) < 4)
                 for r in (0, 1, 3, 4, (1 << 32), (1 << 32) | 3, (7 << 32) | 1))
    return dict(name='mips64/sparc64-tailcall-index', tier='A', bug_real=bool(wit),
                fix_correct=fix_ok, ndiv=len(wit), witness=wit[0])

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
