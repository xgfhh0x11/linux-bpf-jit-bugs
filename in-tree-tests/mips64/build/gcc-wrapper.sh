#!/bin/sh
case "$1" in
-print-sysroot) echo <dir>/msys; exit 0;;
-dumpmachine) echo mips64el-linux-gnuabi64; exit 0;;
esac
exec /usr/bin/clang-20 --target=mips64el-linux-gnuabi64 --sysroot=<dir>/msys -fuse-ld=lld -Wl,-z,execstack -Wno-unused-command-line-argument "$@"
