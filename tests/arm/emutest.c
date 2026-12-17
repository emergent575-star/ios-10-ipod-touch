/*
 * Freestanding armv7s test program for the differential emulator test.
 * Built for Swift (armv7s): the compiler emits SDIV/UDIV/VFMA on its own,
 * plus inline asm to cover every encoding, IT blocks and FPSCR modes.
 * Results are written to out[]; the harness compares a Cortex-A15 run
 * (native) against a Cortex-A9 run (trap + a6emu).
 */
#include <stdint.h>
#include <arm_neon.h>

#define NOINLINE __attribute__((noinline))

static const int32_t ivals[] = {
    0, 1, -1, 2, -2, 3, 7, -7, 100, -100, 12345, -98765, 0x7FFFFFFF,
    (int32_t)0x80000000, 0x40000000, -0x40000000, 65536, 1000000007, -3, 5
};
#define NI (sizeof(ivals) / sizeof(ivals[0]))

static const uint32_t fbits[] = {
    0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x40490FDB, 0x7F800000,
    0xFF800000, 0x7FC00000, 0x7F800001, 0x00000001, 0x80400000, 0x00800000,
    0x7F7FFFFF, 0x3EAAAAAB, 0xC2F6E979, 0x33800000, 0x4B000001, 0xB3800001
};
#define NF (sizeof(fbits) / sizeof(fbits[0]))

static const uint64_t dbits[] = {
    0x0000000000000000ull, 0x8000000000000000ull, 0x3FF0000000000000ull,
    0xBFF0000000000000ull, 0x400921FB54442D18ull, 0x7FF0000000000000ull,
    0x7FF8000000000000ull, 0x7FF0000000000001ull, 0x0000000000000001ull,
    0x0010000000000000ull, 0x7FEFFFFFFFFFFFFFull, 0x3FD5555555555555ull,
    0x3CA0000000000000ull, 0x4330000000000001ull
};
#define ND (sizeof(dbits) / sizeof(dbits[0]))

static inline float bf(uint32_t u) { union { uint32_t u; float f; } x = { u }; return x.f; }
static inline uint32_t fb(float f) { union { float f; uint32_t u; } x; x.f = f; return x.u; }
static inline double bd(uint64_t u) { union { uint64_t u; double d; } x = { u }; return x.d; }
static inline uint64_t db(double d) { union { double d; uint64_t u; } x; x.d = d; return x.u; }

static inline void set_fpscr(uint32_t v) { __asm__ volatile("vmsr fpscr, %0" :: "r"(v)); }
static inline uint32_t get_fpscr(void) { uint32_t v; __asm__ volatile("vmrs %0, fpscr" : "=r"(v)); return v; }

/* compiler-generated division (as in real iOS code) */
NOINLINE int32_t cdiv(int32_t a, int32_t b) { return b ? a / b : 0; }
NOINLINE uint32_t cudiv(uint32_t a, uint32_t b) { return b ? a / b : 0; }
NOINLINE int32_t cmod(int32_t a, int32_t b) { return b ? a % b : 0; }

/* raw instructions: hardware semantics incl. /0 and INT_MIN/-1 */
NOINLINE int32_t asm_sdiv(int32_t a, int32_t b)
{ int32_t r; __asm__ volatile("sdiv %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); return r; }
NOINLINE uint32_t asm_udiv(uint32_t a, uint32_t b)
{ uint32_t r; __asm__ volatile("udiv %0, %1, %2" : "=r"(r) : "r"(a), "r"(b)); return r; }

#if defined(__thumb__)
/* IT block: ITTE NE ; sdivne ; udivne ; sdiveq */
NOINLINE void it_block(int32_t a, int32_t b, int flag, uint32_t *o)
{
    int32_t r1 = 111, r2 = 222, r3 = 333;
    __asm__ volatile(
        "cmp %3, #0\n\t"
        "itte ne\n\t"
        "sdivne %0, %4, %5\n\t"
        "udivne %1, %4, %5\n\t"
        "sdiveq %2, %5, %4\n\t"
        : "+r"(r1), "+r"(r2), "+r"(r3) : "r"(flag), "r"(a), "r"(b) : "cc");
    o[0] = r1; o[1] = r2; o[2] = r3;
}
#else
NOINLINE void it_block(int32_t a, int32_t b, int flag, uint32_t *o)
{
    int32_t r1 = 111, r2 = 222, r3 = 333;
    __asm__ volatile(
        "cmp %3, #0\n\t"
        "sdivne %0, %4, %5\n\t"
        "udivne %1, %4, %5\n\t"
        "sdiveq %2, %5, %4\n\t"
        : "+r"(r1), "+r"(r2), "+r"(r3) : "r"(flag), "r"(a), "r"(b) : "cc");
    o[0] = r1; o[1] = r2; o[2] = r3;
}
#endif

NOINLINE float f_vfma(float d, float n, float m)  { __asm__ volatile("vfma.f32 %0, %1, %2"  : "+t"(d) : "t"(n), "t"(m)); return d; }
NOINLINE float f_vfms(float d, float n, float m)  { __asm__ volatile("vfms.f32 %0, %1, %2"  : "+t"(d) : "t"(n), "t"(m)); return d; }
NOINLINE float f_vfnma(float d, float n, float m) { __asm__ volatile("vfnma.f32 %0, %1, %2" : "+t"(d) : "t"(n), "t"(m)); return d; }
NOINLINE float f_vfnms(float d, float n, float m) { __asm__ volatile("vfnms.f32 %0, %1, %2" : "+t"(d) : "t"(n), "t"(m)); return d; }
NOINLINE double d_vfma(double d, double n, double m)  { __asm__ volatile("vfma.f64 %P0, %P1, %P2"  : "+w"(d) : "w"(n), "w"(m)); return d; }
NOINLINE double d_vfms(double d, double n, double m)  { __asm__ volatile("vfms.f64 %P0, %P1, %P2"  : "+w"(d) : "w"(n), "w"(m)); return d; }
NOINLINE double d_vfnma(double d, double n, double m) { __asm__ volatile("vfnma.f64 %P0, %P1, %P2" : "+w"(d) : "w"(n), "w"(m)); return d; }
NOINLINE double d_vfnms(double d, double n, double m) { __asm__ volatile("vfnms.f64 %P0, %P1, %P2" : "+w"(d) : "w"(n), "w"(m)); return d; }

/* compiler-generated fma via builtin (lowered to vfma on armv7s) */
NOINLINE float cfmaf(float a, float b, float c) { return __builtin_fmaf(a, b, c); }
NOINLINE double cfma(double a, double b, double c) { return __builtin_fma(a, b, c); }

/* a little "real" kernel: dot product + hash with modulo */
NOINLINE uint32_t mixed_kernel(uint32_t seed)
{
    float acc = 0.5f;
    uint32_t h = seed, i;
    for (i = 1; i < 64; i++) {
        acc = __builtin_fmaf(acc, 1.0009765625f, (float)i * 0.25f);
        h = h * 31u + (h / i) + (uint32_t)((int32_t)h % (int32_t)(i * 3 + 1));
    }
    return h ^ fb(acc);
}

void run(uint32_t *out) __attribute__((section(".text.entry")));
void run(uint32_t *out)
{
    uint32_t *o = out;
    unsigned i, j, k, mode;

    for (i = 0; i < NI; i++)
        for (j = 0; j < NI; j++) {
            *o++ = asm_sdiv(ivals[i], ivals[j]);
            *o++ = asm_udiv((uint32_t)ivals[i], (uint32_t)ivals[j]);
            if (!(ivals[i] == (int32_t)0x80000000 && ivals[j] == -1)) {
                *o++ = cdiv(ivals[i], ivals[j]);
                *o++ = cmod(ivals[i], ivals[j]);
            }
            *o++ = cudiv((uint32_t)ivals[i], (uint32_t)ivals[j]);
        }
    for (i = 0; i < 6; i++) {
        it_block(ivals[i + 6], ivals[i + 1], 1, o); o += 3;
        it_block(ivals[i + 6], ivals[i + 1], 0, o); o += 3;
    }

    /* scalar FMA in all rounding modes, with FZ/DN on and off */
    for (mode = 0; mode < 8; mode++) {
        uint32_t fpscr = ((mode & 3) << 22) | ((mode & 4) ? (3u << 24) : 0);
        for (i = 0; i < NF; i++)
            for (j = 0; j < NF; j++)
                for (k = 0; k < NF; k += 3) {
                    float a = bf(fbits[i]), b = bf(fbits[j]), c = bf(fbits[k]);
                    set_fpscr(fpscr);
                    *o++ = fb(f_vfma(a, b, c));
                    *o++ = fb(f_vfms(a, b, c));
                    *o++ = fb(f_vfnma(a, b, c));
                    *o++ = fb(f_vfnms(a, b, c));
                    *o++ = fb(cfmaf(b, c, a));
                    *o++ = get_fpscr();
                }
        for (i = 0; i < ND; i++)
            for (j = 0; j < ND; j++)
                for (k = 0; k < ND; k += 2) {
                    double a = bd(dbits[i]), b = bd(dbits[j]), c = bd(dbits[k]);
                    uint64_t r;
                    set_fpscr(fpscr);
                    r = db(d_vfma(a, b, c));  *o++ = (uint32_t)r; *o++ = (uint32_t)(r >> 32);
                    r = db(d_vfms(a, b, c));  *o++ = (uint32_t)r; *o++ = (uint32_t)(r >> 32);
                    r = db(d_vfnma(a, b, c)); *o++ = (uint32_t)r; *o++ = (uint32_t)(r >> 32);
                    r = db(d_vfnms(a, b, c)); *o++ = (uint32_t)r; *o++ = (uint32_t)(r >> 32);
                    r = db(cfma(b, c, a));    *o++ = (uint32_t)r; *o++ = (uint32_t)(r >> 32);
                    *o++ = get_fpscr();
                }
    }
    set_fpscr(0);

    /* NEON FMA, D and Q forms */
    for (i = 0; i + 4 <= NF; i++) {
        float32x4_t a = { bf(fbits[i]), bf(fbits[i + 1]), bf(fbits[i + 2]), bf(fbits[i + 3]) };
        float32x4_t b = { bf(fbits[NF - 1 - i]), 1.5f, -2.25f, bf(fbits[(i * 5) % NF]) };
        float32x4_t c = { 3.0f, bf(fbits[(i * 7) % NF]), bf(fbits[(i * 3) % NF]), 0.1f };
        float32x4_t r1 = vfmaq_f32(a, b, c);
        float32x4_t r2 = vfmsq_f32(a, b, c);
        float32x2_t r3 = vfma_f32(vget_low_f32(a), vget_high_f32(b), vget_low_f32(c));
        float32x2_t r4 = vfms_f32(vget_high_f32(a), vget_low_f32(b), vget_high_f32(c));
        for (j = 0; j < 4; j++) { *o++ = fb(r1[j]); *o++ = fb(r2[j]); }
        for (j = 0; j < 2; j++) { *o++ = fb(r3[j]); *o++ = fb(r4[j]); }
        *o++ = get_fpscr();
    }

    for (i = 0; i < 8; i++)
        *o++ = mixed_kernel(0x1234567u * (i + 1));

    *o++ = 0xC0FFEE00u;          /* end marker */
    out[-1] = (uint32_t)(o - out);
}
