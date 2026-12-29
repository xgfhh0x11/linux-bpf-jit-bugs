#!/bin/sh
# Cross-compile the kernel-syscall reproducer for ppc64le.
# Output: ppc_bpf_shift (static, placed into the initramfs as /init).
set -e
CROSS=${CROSS:-powerpc64le-linux-gnu-}
${CROSS}gcc -static -O2 -Wall "$(dirname "$0")/ppc_bpf_shift.c" -o "$(dirname "$0")/ppc_bpf_shift"
echo "built: $(dirname "$0")/ppc_bpf_shift"
