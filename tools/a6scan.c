/*
 * a6scan.c - fast scanning core used by armv7s_scan.py / syscall_remap.py
 * (loaded with ctypes).  Reuses the emulator's own decoder so that the
 * static scanner and the kernel trap handler agree on what is "armv7s-only".
 */
#include <stddef.h>
#include <stdint.h>

#define A6EMU_STAT(f) ((void)0)
#include "../emu/a6emu.c"
#include "../emu/a6_softfma.c"

static uint32_t rd16(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return rd16(p) | (rd16(p + 2) << 16); }

/*
 * Linear Thumb-2 sweep of [buf, buf+len).  Records offsets and classes of
 * armv7s-only instructions.  Returns the number found (may exceed max; only
 * the first max are stored).
 */
long a6scan_thumb(const uint8_t *buf, size_t len, uint32_t *offs, uint8_t *cls, long max)
{
    size_t i = 0;
    long n = 0;
    while (i + 2 <= len) {
        uint32_t h1 = rd16(buf + i);
        if ((h1 & 0xE000) == 0xE000 && (h1 & 0x1800) != 0) {
            if (i + 4 > len) break;
            uint32_t insn = (h1 << 16) | rd16(buf + i + 2);
            int c = a6emu_classify(insn, 1);
            if (c) {
                if (n < max) { offs[n] = (uint32_t)i; cls[n] = (uint8_t)c; }
                n++;
            }
            i += 4;
        } else {
            i += 2;
        }
    }
    return n;
}

/* ARM-mode sweep, 4-byte aligned words. */
long a6scan_arm(const uint8_t *buf, size_t len, uint32_t *offs, uint8_t *cls, long max)
{
    size_t i;
    long n = 0;
    for (i = 0; i + 4 <= len; i += 4) {
        int c = a6emu_classify(rd32(buf + i), 0);
        if (c) {
            if (n < max) { offs[n] = (uint32_t)i; cls[n] = (uint8_t)c; }
            n++;
        }
    }
    return n;
}

/*
 * Find syscall trap instructions: ARM "svc #0x80" (0xEF000080, 4-aligned)
 * and Thumb "svc #0x80" (0xDF80, 2-aligned).  kind: 0 = ARM, 1 = Thumb.
 */
long a6scan_svc(const uint8_t *buf, size_t len, uint32_t *offs, uint8_t *kind, long max)
{
    size_t i;
    long n = 0;
    for (i = 0; i + 2 <= len; i += 2) {
        if ((i & 3) == 0 && i + 4 <= len && rd32(buf + i) == 0xEF000080u) {
            if (n < max) { offs[n] = (uint32_t)i; kind[n] = 0; }
            n++;
        } else if (rd16(buf + i) == 0xDF80u) {
            if (n < max) { offs[n] = (uint32_t)i; kind[n] = 1; }
            n++;
        }
    }
    return n;
}
