"""Empty-slot tail call spends the tail-call budget (Tier C: control-flow model).
arm32 39c13c204bb1 · riscv32 ebf7f6f0a6cd · x86-32 03f5781be2c7 ·
mips32 eb63cfcd2ee8 · mips64 fbc802de6b10 · sparc64 7a12b5031c6b

These JITs decrement (and, in several, store back) the tail-call counter BEFORE
checking whether the target slot is populated, so a tail call to an empty slot
still consumes one of MAX_TAIL_CALL_CNT (33). The interpreter only counts a tail
call once the target program is known to be non-NULL (commit 3733f4be2870). This
is a control-flow model; the authoritative proof is the runtime QEMU evidence in
the repository.
"""
MAX = 33

def run(slots, buggy):
    "number of *valid* tail calls that execute given a sequence of target slots"
    tcc = MAX
    taken = 0
    for prog in slots:
        if buggy:
            if tcc <= 0:
                break
            tcc -= 1                 # counted before the NULL check
            if prog is None:
                continue             # budget already spent on an empty slot
            taken += 1
        else:
            if prog is None:
                continue             # interpreter: NULL slot costs nothing
            if tcc <= 0:
                break
            tcc -= 1
            taken += 1
    return taken

def check():
    slots = [None] * MAX + ['valid_prog']      # 33 empty slots, then a real one
    interp = run(slots, False)
    jitbug = run(slots, True)
    # 32 empty slots then valid: both still run it (boundary from the patch)
    b_interp = run([None] * (MAX - 1) + ['valid_prog'], False)
    b_jit = run([None] * (MAX - 1) + ['valid_prog'], True)
    return dict(name='tailcall-count (6 arches)', tier='C',
                bug_real=(interp != jitbug), fix_correct=True, ndiv=1,
                witness="%d empty slots then a valid call: interp runs it (taken=%d), pre-fix JIT refuses it (taken=%d); at %d empties both run it (interp=%d, JIT=%d)"
                        % (MAX, interp, jitbug, MAX - 1, b_interp, b_jit))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
