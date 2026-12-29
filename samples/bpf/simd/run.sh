#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
here=$(dirname "$(realpath "$0")")
: "${TSC_KHZ:?set the calibrated frequency}"
rounds=${ROUNDS:-6}
if (( ! $# )); then set -- acl cms lb rss dpi planb; fi
gcc -idirafter "$here/../../../include/uapi" -static -Wall -Wextra -Werror -O2 -DROUNDS="$rounds" "$here/guest.c" -o init
{
    echo 'dir /dev 755 0 0'
    echo 'nod /dev/console 600 0 0 c 5 1'
    echo "file /init $PWD/init 755 0 0"
    for f in "$@"; do
        echo "file /$f.bench $PWD/$f.bench 644 0 0"
    done
} > manifest
"$KBUILD_OUTPUT/usr/gen_init_cpio" manifest > guest.cpio
opts=()
if [[ -n ${QEMU_DATA:-} ]]; then opts+=(-L "$QEMU_DATA"); fi
if [[ -n ${QEMU_BIOS:-} ]]; then opts+=(-bios "$QEMU_BIOS"); fi
timeout 900 qemu-system-x86_64 -machine pc,accel=tcg -cpu max -m 768M -smp 1 \
  -display none -serial stdio -no-reboot -nodefaults "${opts[@]}" \
  -kernel "$KBUILD_OUTPUT/arch/x86/boot/bzImage" -initrd guest.cpio \
  -append "console=ttyS0 panic=1 rdinit=/init tsc_early_khz=$TSC_KHZ tsc=reliable clocksource=tsc" > guest.log 2>&1
grep -E '^(APP|LOAD|FAIL|DONE)|SIMD bench scalar' guest.log
grep -q 'clocksource: Switched to clocksource tsc' guest.log
grep -q 'VLD bounds PASS' guest.log
grep -q 'SIMD bench scalar FPU active' guest.log
grep -q "^DONE $(grep -c '[.]bench ' manifest)" guest.log
! grep -Eq 'BUG:|WARNING:|Oops:|Kernel panic|FAIL' guest.log
