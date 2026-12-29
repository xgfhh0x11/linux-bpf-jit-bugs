#!/bin/sh
# Boot the ppc64 kernel in qemu, run the reproducer as PID 1, and print the
# JIT vs INTERP result. CLEAN = no bug (fix in effect).
#
# Requires: VMLINUX = a ppc64le vmlinux built with BPF_JIT=y and
#           BPF_JIT_ALWAYS_ON=n. Default: the ppc64-src tree.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
VMLINUX=${VMLINUX:-/root/work/ppc64-src/vmlinux}
BOOTS=${BOOTS:-3}

# reproducer + initramfs
sh "$HERE/repro/build_repro.sh"
WORK="$(mktemp -d)"
mkdir -p "$WORK/initrd/proc"
cp "$HERE/repro/ppc_bpf_shift" "$WORK/initrd/init"
( cd "$WORK/initrd" && find . | cpio -o -H newc 2>/dev/null | gzip ) > "$WORK/initramfs.cpio.gz"

i=1
while [ "$i" -le "$BOOTS" ]; do
  echo "===== boot $i ====="
  timeout 90 qemu-system-ppc64 -M pseries -cpu POWER9 -m 2G -nographic -vga none \
    -kernel "$VMLINUX" -initrd "$WORK/initramfs.cpio.gz" \
    -append "console=hvc0 panic=1" 2>&1 \
    | grep -E "jit_enable|PPC64 BPF shift|divergence|RESULT=|before|after_jit|errno"
  i=$((i+1))
done
rm -rf "$WORK"
