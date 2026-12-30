# Independent technical verification of the BPF JIT divergences

Each script here checks, **purely in Python with no kernel**, that a reported
JIT defect is a genuine specification violation rather than a misunderstanding.
For every defect it compares three functions on the same inputs:

* the eBPF **reference** semantics (what the portable interpreter computes,
  per RFC 9669),
* the **pre-fix** JIT behaviour (derived from the host ISA and the patch's
  removed lines),
* the **post-fix** JIT behaviour (the patch's added lines).

A defect is real iff *reference != pre-fix* for an input the verifier allows,
and the fix is correct iff *reference == post-fix* for all such inputs. The
scripts print the concrete witness input and the three values.

## Tiers (honesty about what each proves)

* **A** -- self-contained proof from the host instruction semantics and the
  patch; the witness is found by brute-force search over the input space.
* **B** -- the hardware-observed witness value quoted verbatim in the patch /
  README is verified against the reference semantics (confirms the reported
  "before" value violates the spec and the "after" value matches it).
* **C** -- a control-flow / concurrency **logic model** of the defect. The
  authoritative proof for these is the runtime QEMU / KASAN evidence bundled
  in the archive; the model only shows the logic is unsound.

## Run

    python3 run_all.py          # table + witnesses for every defect
    python3 ppc64_shift_mask.py # one defect, as JSON

Do **not** add `-I`: isolated mode drops the script's own directory from the
import path, so `import common` fails. These are author-written scripts, not
untrusted input.

## Coverage

13 scripts cover 18 of the 19 JIT divergences and the two non-JIT defects (MIPS
`atomic64_fetch_*` truncation, xfrm netns imbalance). `ppc32-mov-fold` is
deliberately omitted: its reproducer is withheld by the author (see the archive).

Limits. These are models written from the patches, not the JITs themselves.
The post-fix code is modelled only where `run_all.py` prints `fix-ok YES`; the
tier B scripts and the tail-call counter model show the divergence only. Not
modelled: the arm32 64-bit shifts, the riscv32 right shifts and its dst == src
case, and the ppc32 merged-MOV case of `ppc32-shift64-same-reg`.

The point: the maintainer rejected the series with no technical objection.
These checks are a standing, reproducible rebuttal that anyone can run.
