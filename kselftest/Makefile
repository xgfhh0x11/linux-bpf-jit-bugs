# SPDX-License-Identifier: GPL-2.0
# Build: make            (host gcc + kernel UAPI headers; no libbpf)
# Run:   sudo make run   (needs root; see README for the ALWAYS_ON=n note)
CC     ?= gcc
CFLAGS ?= -O2 -Wall
TESTS  := jit_conformance tailcall_conformance extend_conformance

all: $(TESTS)

%: %.c
	$(CC) $(CFLAGS) -o $@ $<

run: all
	@rc=0; for t in $(TESTS); do echo "# == $$t =="; ./$$t || rc=$$?; done; exit $$rc

clean:
	rm -f $(TESTS)

.PHONY: all run clean
