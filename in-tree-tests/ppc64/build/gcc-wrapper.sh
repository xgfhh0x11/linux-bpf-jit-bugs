#!/bin/sh
exec /usr/bin/powerpc64le-linux-gnu-gcc -isystem <sysroot>/usr/include "$@" -L<sysroot>/usr/lib/powerpc64le-linux-gnu
