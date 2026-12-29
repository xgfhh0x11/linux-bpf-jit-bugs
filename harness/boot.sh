#!/bin/bash
# boot.sh <arch> <kernel> <tag> [timeout] : boots v0 v1 v2 at in parallel, prints summaries
cd "$(dirname "$0")"; mkdir -p log; T=${4:-100}
case $1 in
 m68k) Q="qemu-system-m68k -M virt -cpu m68040 -m 256"; C=ttyGF0;;
 s390x) Q="qemu-system-s390x -M s390-ccw-virtio -cpu max -m 512"; C=ttysclp0;;
 ppc64le) Q="qemu-system-ppc64 -M pseries -cpu POWER9 -m 1024 -vga none"; C=hvc0;;
 ppc32) Q="qemu-system-ppc -M mac99 -m 512 -vga none"; C=ttyPZ0;; mips32) Q="qemu-system-mipsel -M malta -cpu 24Kf -m 256"; C=ttyS0;; mips64) Q="qemu-system-mips64el -M malta -cpu MIPS64R2-generic -m 256"; C=ttyS0;; sparc64) Q="qemu-system-sparc64 -M sun4u -m 512"; C=ttyS0;;
 arm) Q="qemu-system-arm -M virt -cpu cortex-a15 -m 512"; C=ttyAMA0;; rv64) Q="qemu-system-riscv64 -M virt -m 512"; C=ttyS0;; rv32) Q="qemu-system-riscv32 -M virt -m 512 -bios /root/work/riscv32-lab/opensbi/build/platform/generic/firmware/fw_dynamic.bin"; C=ttyS0;; i386) Q="qemu-system-i386 -M pc -m 512"; C=ttyS0;;
esac
for t in ${PARTS:-v0 v1 v2 at}; do ( timeout $T $Q -nographic -no-reboot -kernel $2 -initrd $1_$t.gz -append "console=$C panic=1 rdinit=/init quiet $XA" </dev/null >log/$3_$t.log 2>&1; echo "rc=$?" >>log/$3_$t.log ) & done; wait
for t in ${PARTS:-v0 v1 v2 at}; do echo "=== $3 $t"; grep -aE 'START|TOTAL|DONE|DIFF|ASYM|JITSTATE|CORRUPT|EXPECTED|panic|Oops|BUG|rc=' log/$3_$t.log | head -${HL:-14}; done
