#!/bin/sh
# ppc64le çapraz derleme ile kernel-syscall reproducer'ını üretir.
# Çıktı: ppc_bpf_shift (statik, initramfs'e /init olarak konur).
set -e
CROSS=${CROSS:-powerpc64le-linux-gnu-}
${CROSS}gcc -static -O2 -Wall "$(dirname "$0")/ppc_bpf_shift.c" -o "$(dirname "$0")/ppc_bpf_shift"
echo "built: $(dirname "$0")/ppc_bpf_shift"
