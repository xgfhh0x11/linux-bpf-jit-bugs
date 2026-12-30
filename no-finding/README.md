# Back ends with no finding: m68k, riscv64, s390x

The same test programs that found the 19 defects were also run on three back ends
where they found nothing. These logs back the "Back ends with no finding"
paragraph of the paper (Section IX). The test programs are in
[`../harness`](../harness).

A clean run says something about the cases that were tried, not that the JIT
conforms. Each log is one boot under QEMU. The five test images were booted twice
more on each back end, with the same result; those logs are in `<arch>/repeat/`
(riscv64 with the default CPU, s390x with the default kernel under QEMU 10.2.4).
That the tests are able to fail on these three back ends is shown in
[`../positive-control`](../positive-control).

## What ran

| Log | Content | Result |
|-----|---------|--------|
| `*v0*`, `*v1*`, `*v2*` | instruction batteries: 1010, 1040 and 2295 programs loaded; 193032, 194112 and 347004 comparisons | `MISMATCH=00000000` |
| `*v3*` | shift battery: 150 programs, 132600 comparisons | `MISMATCH=00000000` |
| `*at*` | atomic programs and 102 tail call cases | `BAD=00000000`, `tc_bad_cases=00000000` |
| `fz_*` | random programs: 5120 per run on m68k and riscv64, 4096 per run on s390x | `DIFFS=00000000` |

The `rejected` count is the same on every architecture: those programs are
refused by the verifier and never reach a JIT. On m68k, 98 of the 128 atomic
programs that loaded were JIT-compiled (`jited=00000062`); the JIT does not
support the others.

## riscv64

`*_nozb.log` is the default QEMU 6.2 `virt` CPU. `*_zb.log` has the Zba and Zbb
extensions switched on and advertised in the device tree, so the JIT uses them.
`S_rv64_v3.log` and `fz_rv64_*.log` are from the default CPU.

## s390x: the crash was the emulator

On QEMU 6.2 the guest crashed inside JIT-compiled code on the first program
(`Oops: 003b`, `Krnl Code: Bad PSW`). That is not an s390 JIT defect. The same
kernel image and the same test images were run on two emulators:

| Kernel | QEMU 6.2 | QEMU 10.2.4 |
|--------|----------|-------------|
| `default`: unmodified, base `204d9a62039b` | 4 of 4 runs crash | 4 of 4 complete, no mismatch |
| `smallmod`: `MODULES_LEN` cut from 2 GB to 512 MB | 4 of 4 complete, no mismatch | 4 of 4 complete, no mismatch |

The `smallmod` kernel is a local test build only, made to keep JIT code within
reach of a short branch; it is not a proposed change. The shift battery and the
four random-program runs were done on QEMU 10.2.4 with the `default` kernel only.

The results for the other ten back ends in this repository are from QEMU 6.2 and
were not repeated on the newer emulator.

The name of the build machine was replaced in these logs.
