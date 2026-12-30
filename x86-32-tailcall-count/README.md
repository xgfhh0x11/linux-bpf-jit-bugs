# x86-32: tail call to an empty slot uses up the tail call limit

The ia32 JIT increments and stores the tail call counter before it checks that
the program array slot holds a program, so a tail call to an empty slot uses up
one of the 33 allowed tail calls. The interpreter counts only calls that
succeed (commit `3733f4be2870`). The limit is reached too early, never too late.

The fix moves the increment and the store after the NULL check. The slot lookup
only uses EAX and EDX, so the counter stays live in ECX and EBX; the emitted
instructions are the same, only their order changes.

## Evidence

See `evidence/`. With 33, 34 and 40 (`0x21`, `0x22`, `0x28`) tail calls to an
empty slot before a valid one, the JIT falls through where the interpreter
reaches the target:

    EMPTY-THEN-VALID arg=00000021 interp ... hit=1 ret=77 | jit ... fall=1 ret=55  DIFF JIT!=EXPECTED

Before the fix three boots report `tc_bad_cases=3`; after the fix the same cases
read `same` and `tc_bad_cases=0`. The limit of 33 successful tail calls is
unchanged.

## Reproducer

See `repro/`. `at.c` is the shared differential tester (interpreter vs JIT,
loaded twice per program); `arch.h` provides the i386 syscall glue. Built with a
32-bit toolchain and run under qemu-system-i386 with `CONFIG_BPF_JIT=y` and
`CONFIG_BPF_JIT_ALWAYS_ON=n`.

## Status

Under review, not merged:
[PATCH bpf](https://lore.kernel.org/bpf/20261230000301.1772995-1-utkuerol71@gmail.com/)

Fixes: `03f5781be2c7`
