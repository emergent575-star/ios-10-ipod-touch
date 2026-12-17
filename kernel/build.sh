#!/bin/sh
# Build the kernel shim as a flat, position-independent Thumb-2 image.
#   out/a6kshim.bin   image (link base 0)
#   out/a6kshim.json  symbol offsets (Thumb bit set on code symbols)
#
# ABI note: the target kernel uses Apple's armv7 ABI.  We compile EABI ELF
# with -ffixed-r9 (r9 is volatile in Apple's ABI) and keep every function
# that crosses the kernel boundary free of 64-bit arguments (the only other
# relevant difference is register-pair alignment of 64-bit args).
set -e
cd "$(dirname "$0")"
OUT=${1:-out}
mkdir -p "$OUT"
clang --target=armv7-none-eabi -mthumb -mcpu=cortex-a9 -mfloat-abi=soft -mfpu=none \
  -ffixed-r9 -O2 -ffreestanding -fno-builtin -fno-stack-protector -fno-common \
  -fno-exceptions -fno-asynchronous-unwind-tables -fno-unwind-tables -fropi \
  -mno-unaligned-access -ffunction-sections \
  -Wall -Wextra -Wno-unused-parameter -Werror -c a6kshim.c -o "$OUT/a6kshim.o"
for base in 0x0 0x10000; do
  ld.lld --defsym=BLOB_BASE=$base -T blob.ld -static --no-undefined -e a6k_undef_tramp \
    "$OUT/a6kshim.o" -o "$OUT/a6kshim.$base.elf"
  if [ -n "$(llvm-objdump -h "$OUT/a6kshim.$base.elf" | awk '$2==".forbidden" && $3!="00000000"')" ]; then
    echo "error: writable globals in blob (use struct a6k_state)"; exit 1
  fi
  llvm-objcopy -O binary --only-section=.blob "$OUT/a6kshim.$base.elf" "$OUT/a6kshim.$base.bin"
done
if ! cmp -s "$OUT/a6kshim.0x0.bin" "$OUT/a6kshim.0x10000.bin"; then
  echo "error: image depends on its load address (absolute reference somewhere)"
  cmp -l "$OUT/a6kshim.0x0.bin" "$OUT/a6kshim.0x10000.bin" | head
  exit 1
fi
cp "$OUT/a6kshim.0x0.bin" "$OUT/a6kshim.bin"
python3 - "$OUT" <<'PY'
import json, subprocess, sys
out = sys.argv[1]
syms = {}
for line in subprocess.check_output(["llvm-nm", "--defined-only", out + "/a6kshim.0x0.elf"], text=True).splitlines():
    val, typ, name = line.split()
    if name.startswith("a6k_"):
        syms[name] = int(val, 16)
size = len(open(out + "/a6kshim.bin", "rb").read())
json.dump({"image_size": size, "symbols": dict(sorted(syms.items(), key=lambda kv: kv[1]))},
          open(out + "/a6kshim.json", "w"), indent=2)
print("a6kshim.bin: %d bytes, position independent, %d exported symbols" % (size, len(syms)))
PY
