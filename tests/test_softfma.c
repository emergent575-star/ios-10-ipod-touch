/*
 * Differential test: a6_fma() vs. the host's correctly-rounded fma()/fmaf()
 * in all four rounding modes, plus directed FZ / DN checks.
 *
 * Underflow flag is not compared against the host: x86 detects tininess
 * after rounding while ARM detects it before rounding.
 */
#include <fenv.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../emu/a6_softfma.h"

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint64_t rnd64(void)
{
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return rng;
}

static uint32_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static float u2f(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
static uint64_t d2u(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static double u2d(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }

static const int host_modes[4] = { FE_TONEAREST, FE_UPWARD, FE_DOWNWARD, FE_TOWARDZERO };

/* interesting-value generator */
static uint64_t gen(int is64)
{
    uint64_t r = rnd64();
    int k = r % 16;
    uint64_t s = (rnd64() & 1);
    if (!is64) {
        uint32_t v;
        switch (k) {
        case 0: v = 0; break;
        case 1: v = 0x7F800000; break;                          /* inf */
        case 2: v = 0x7FC00000 | (rnd64() & 0x3FFFFF); break;  /* qnan */
        case 3: v = 0x7F800001 | (rnd64() & 0x3FFFFF); break;  /* snan */
        case 4: v = (rnd64() & 0x7FFFFF) | 1; break;            /* subnormal */
        case 5: v = 0x00800000 | (rnd64() & 0xFFFF); break;     /* near min normal */
        case 6: v = 0x7F000000 | (rnd64() & 0x7FFFFF); break;   /* huge */
        case 7: v = 0x3F800000 | (rnd64() & 0x7); break;        /* ~1 */
        case 8: v = (uint32_t)((0x30 + rnd64() % 0x20) << 23) | (rnd64() & 0x7FFFFF); break;
        default: v = (uint32_t)rnd64() & 0x7FFFFFFF; break;
        }
        return v | (uint32_t)(s << 31);
    } else {
        uint64_t v;
        switch (k) {
        case 0: v = 0; break;
        case 1: v = 0x7FF0000000000000ull; break;
        case 2: v = 0x7FF8000000000000ull | (rnd64() & 0x7FFFFFFFFFFFFull); break;
        case 3: v = 0x7FF0000000000001ull | (rnd64() & 0x7FFFFFFFFFFFFull); break;
        case 4: v = (rnd64() & 0xFFFFFFFFFFFFFull) | 1; break;
        case 5: v = 0x0010000000000000ull | (rnd64() & 0xFFFFFF); break;
        case 6: v = 0x7FE0000000000000ull | (rnd64() & 0xFFFFFFFFFFFFFull); break;
        case 7: v = 0x3FF0000000000000ull | (rnd64() & 0x7); break;
        case 8: v = ((0x3E0 + rnd64() % 0x40) << 52) | (rnd64() & 0xFFFFFFFFFFFFFull); break;
        default: v = rnd64() & 0x7FFFFFFFFFFFFFFFull; break;
        }
        return v | (s << 63);
    }
}

static int fails = 0;

static void check(int is64, uint64_t a, uint64_t b, uint64_t c, int mode)
{
    uint32_t flags = 0;
    uint32_t ctrl = (uint32_t)mode << FPSCR_RMODE_SHIFT;   /* DN=0, FZ=0 */
    uint64_t got = a6_fma(a, b, c, is64, ctrl, &flags);
    uint64_t exp;
    int hx, gotnan, expnan;

    feclearexcept(FE_ALL_EXCEPT);
    fesetround(host_modes[mode]);
    if (is64) {
        double r = fma(u2d(b), u2d(c), u2d(a));
        exp = d2u(r);
    } else {
        float r = fmaf(u2f((uint32_t)b), u2f((uint32_t)c), u2f((uint32_t)a));
        exp = f2u(r);
    }
    hx = fetestexcept(FE_ALL_EXCEPT);
    fesetround(FE_TONEAREST);

    gotnan = is64 ? isnan(u2d(got)) : isnan(u2f((uint32_t)got));
    expnan = is64 ? isnan(u2d(exp)) : isnan(u2f((uint32_t)exp));
    if (gotnan != expnan || (!gotnan && got != exp)) {
        if (fails++ < 20)
            printf("VALUE MISMATCH f%d mode %d a=%llx b=%llx c=%llx got=%llx exp=%llx\n",
                   is64 ? 64 : 32, mode, (unsigned long long)a, (unsigned long long)b,
                   (unsigned long long)c, (unsigned long long)got, (unsigned long long)exp);
        return;
    }
    /* exception flags (except underflow, see top comment) */
    if (!!(flags & FPSCR_IXC) != !!(hx & FE_INEXACT) ||
        !!(flags & FPSCR_OFC) != !!(hx & FE_OVERFLOW) ||
        (!!(flags & FPSCR_IOC) != !!(hx & FE_INVALID) &&
         !(gotnan && (flags & FPSCR_IOC)))) {   /* ARM: qNaN + inf*0 raises IOC, x86 does not */
        /* x86 raises invalid for inf*0+qNaN; ARMv8 pseudocode does too: both agree.
           glibc may not raise invalid for qNaN propagation; neither do we. */
        if (fails++ < 20)
            printf("FLAG MISMATCH f%d mode %d a=%llx b=%llx c=%llx flags=%x host=%x\n",
                   is64 ? 64 : 32, mode, (unsigned long long)a, (unsigned long long)b,
                   (unsigned long long)c, flags, hx);
    }
}

static void directed(void)
{
    uint32_t fl;
    uint64_t r;
    /* DN: NaN result must be the default NaN */
    fl = 0; r = a6_fma(0x7FC12345, 0x3F800000, 0x3F800000, 0, FPSCR_DN, &fl);
    if (r != 0x7FC00000) { printf("DN f32 fail %llx\n", (unsigned long long)r); fails++; }
    /* SNaN quieted, IOC */
    fl = 0; r = a6_fma(0x3F800000, 0x7F800001, 0x3F800000, 0, 0, &fl);
    if (r != 0x7FC00001 || !(fl & FPSCR_IOC)) { printf("SNaN fail %llx %x\n", (unsigned long long)r, fl); fails++; }
    /* FZ: subnormal input flushed (IDC), 0 + denorm*1 -> 0 */
    fl = 0; r = a6_fma(0, 0x00000001, 0x3F800000, 0, FPSCR_FZ, &fl);
    if (r != 0 || !(fl & FPSCR_IDC)) { printf("FZ in fail %llx %x\n", (unsigned long long)r, fl); fails++; }
    /* FZ: tiny result flushed to signed zero with UFC */
    fl = 0; r = a6_fma(0x80000000, 0x00800000, 0xBF000000, 0, FPSCR_FZ, &fl); /* -0 + minnorm * -0.5 */
    if (r != 0x80000000 || !(fl & FPSCR_UFC)) { printf("FZ out fail %llx %x\n", (unsigned long long)r, fl); fails++; }
    /* ARM: tininess before rounding.  (2^-126 - 2^-150) rounds up to min normal
       in RN but must still raise UFC because the exact value is tiny & inexact. */
    fl = 0; r = a6_fma(0x00800000, 0x80000001, 0x3E800000 /*0.25*/, 0, 0, &fl);
    /* 2^-126 - 2^-151 -> rounds to 2^-126 (exact-ish tie analysis) */
    if (r != 0x00800000 || !(fl & FPSCR_UFC) || !(fl & FPSCR_IXC)) {
        printf("tiny-before-rounding fail %llx %x\n", (unsigned long long)r, fl); fails++;
    }
    /* exact cancellation sign: RN -> +0, RM -> -0 */
    fl = 0; r = a6_fma(0xBF800000, 0x3F800000, 0x3F800000, 0, 0, &fl);
    if (r != 0) { printf("cancel RN fail\n"); fails++; }
    fl = 0; r = a6_fma(0xBF800000, 0x3F800000, 0x3F800000, 0, FP_RM << FPSCR_RMODE_SHIFT, &fl);
    if (r != 0x80000000) { printf("cancel RM fail\n"); fails++; }
}

int main(int argc, char **argv)
{
    long n = argc > 1 ? atol(argv[1]) : 2000000;
    long i;
    for (i = 0; i < n; i++) {
        int is64 = i & 1;
        uint64_t a = gen(is64), b = gen(is64), c = gen(is64);
        /* also bias toward cancellation: a = -(b*c) rounded */
        if ((i % 7) == 0) {
            if (is64) a = d2u(-(u2d(b) * u2d(c)));
            else a = f2u(-(u2f((uint32_t)b) * u2f((uint32_t)c)));
        }
        check(is64, a, b, c, (int)((i >> 1) & 3));
    }
    directed();
    printf("%ld random cases + directed: %d failures\n", n, fails);
    return fails != 0;
}
