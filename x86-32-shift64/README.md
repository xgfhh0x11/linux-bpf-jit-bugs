# x86-32: 64-bit shift by register: count not masked

The count of a 64-bit shift by register is not masked with 63, so a count of 64 takes the path for counts of 32 and more.

## Evidence

960 of 12150 checks differ before the fix and none after, in three boots each. The after logs are from v2; v3 changes only comments.

## Reproducer

See `repro/`.

## Status

Under review, not merged: [v3](https://lore.kernel.org/bpf/20261229174307.1031274-1-utkuerol71@gmail.com/)

Fixes: `03f5781be2c7`
