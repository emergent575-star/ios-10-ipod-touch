#!/bin/sh
# Build the armv7s test payload in ARM and Thumb-2 flavours (flat binaries).
set -e
cd "$(dirname "$0")"
OUT=${1:-.}
for mode in arm thumb; do
  flag=-marm; [ $mode = thumb ] && flag=-mthumb
  clang --target=armv7s-none-eabihf -mcpu=swift -mfpu=neon-vfpv4 -mfloat-abi=hard $flag \
        -O2 -ffreestanding -nostdlib -fno-math-errno -fno-stack-protector -fomit-frame-pointer \
        -ffp-contract=off -c emutest.c -o "$OUT/emutest_$mode.o"
  ld.lld -T link.ld "$OUT/emutest_$mode.o" -o "$OUT/emutest_$mode.elf"
  llvm-objcopy -O binary "$OUT/emutest_$mode.elf" "$OUT/emutest_$mode.bin"
done
