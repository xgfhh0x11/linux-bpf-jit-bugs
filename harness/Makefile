# Portable build for the BPF JIT conformance runner.
#
# The test bodies (v4.c single instructions, at.c atomics+tail calls) are
# architecture-independent; only arch.h (a ~30-line syscall/endian shim) is
# per-target. One source, every back end.
#
#   make TARGET=ppc64le            # build v4 for one target
#   make TARGET=sparc64 at         # build at.c instead
#   make PART=2 TARGET=i386        # pick the v4 operand battery (0..4)
#   make local                     # build v4 for every target whose gcc is installed
#   make clean
#
# The result is a freestanding static ELF to run as init in a QEMU guest
# (see boot.sh). It is NOT meant to run on the host: it reboots at exit.

PART   ?= 0
TARGET ?= i386
OUT    ?= build
CFLAGS := -ffreestanding -nostdlib -fno-stack-protector -static -Os -DPART=$(PART)

# target -> compiler (invocation may include flags)
CC_i386     := gcc -m32
CC_ppc32    := powerpc-linux-gnu-gcc
CC_ppc64    := powerpc64-linux-gnu-gcc
CC_ppc64le  := powerpc64le-linux-gnu-gcc
CC_sparc64  := sparc64-linux-gnu-gcc
CC_arm32    := arm-linux-gnueabi-gcc
CC_riscv64  := riscv64-linux-gnu-gcc
CC_riscv32  := riscv64-linux-gnu-gcc -march=rv32gc -mabi=ilp32
CC_mips32   := mips-linux-gnu-gcc
CC_mips32el := mipsel-linux-gnu-gcc
CC_mips64   := mips64-linux-gnuabi64-gcc
CC_s390x    := s390x-linux-gnu-gcc
CC_m68k     := m68k-linux-gnu-gcc

TARGETS := i386 ppc32 ppc64 ppc64le sparc64 arm32 riscv64 riscv32 \
           mips32 mips32el mips64 s390x m68k

CC     := $(CC_$(TARGET))
# PowerPC (and 64-bit math on 32-bit hosts) pull in libgcc helpers; link it when present.
LIBGCC := $(shell $(CC) -print-libgcc-file-name 2>/dev/null)

.PHONY: v4 at local clean print-cc
v4:
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $(OUT)/v4.$(TARGET) v4.c $(LIBGCC)
at:
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $(OUT)/at.$(TARGET) at.c $(LIBGCC)

# Build v4 for every target whose cross-gcc is on PATH; report a matrix.
# Recurses into make so each target's CC_<t> mapping is resolved correctly.
local:
	@for t in $(TARGETS); do \
	  bin=$$($(MAKE) -s print-cc TARGET=$$t | awk '{print $$1}'); \
	  if command -v $$bin >/dev/null 2>&1; then \
	    if $(MAKE) -s v4 TARGET=$$t >/dev/null 2>&1; \
	      then echo "built  $$t"; else echo "FAIL   $$t"; fi; \
	  else echo "skip   $$t (no $$bin)"; fi; \
	done

print-cc:
	@echo '$(CC)'

clean:
	rm -rf $(OUT)
