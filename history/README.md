# Sibling fixes in the history of the BPF JIT back ends

This directory measures how often a defect fixed in one BPF JIT back end was
fixed later in another, and how much later. It supports the section "The pattern
in the history" of the paper.

- `sibling_history.py` reads a kernel tree. It lists the fixes, prints the
  candidate pairs found by two detectors, and computes the numbers from
  `chains.tsv`.
- `chains.tsv` is the list of chains. Each member was confirmed by reading its
  commit message. The column `found_by` says how it was found: `C` the later
  commit cites the earlier one, `S` the subjects match after the architecture
  prefix is removed, `R` by reading.
- `output.txt` is the output for revision `204d9a62039b` (December 2026), with
  `-v`, so every candidate pair is listed.

To run it again:

    python3 sibling_history.py /path/to/linux 204d9a62039b -v

## Result

Of 1366 commits that touch the back ends, 333 carry a `Fixes:` tag. There are
19 chains with 51 member commits. Eight chains were completed within 30 days,
five of them on one day. Eleven took longer; the longest, the 32-bit tail call
index, runs from October 2017 (x86-64) to December 2025 (LoongArch), 3011 days.

## Limits

The number of chains is a lower bound. A fix that does not cite the earlier fix
and does not share its wording is found only in the three topics that were read
by hand (tail calls, shifts, extension). Whether two commits fix the same defect
is a judgment made by one person; the list is here so it can be checked. Fixes
without a `Fixes:` tag are not in the population, and defects that were never
fixed are not counted.
