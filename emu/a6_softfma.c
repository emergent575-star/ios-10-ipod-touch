/*
 * a6_softfma.c - see a6_softfma.h
 *
 * Exact product (up to 106 bits) and addend are kept as 128-bit integers,
 * aligned with a sticky ("jam") bit, added/subtracted, then rounded once
 * into the destination format.  Tininess is detected before rounding, as on
 * ARM.
 */
#include "a6_softfma.h"

#ifndef A6_FMA_ARMV8_NAN_RULE
#define A6_FMA_ARMV8_NAN_RULE 1
#endif

typedef struct { uint64_t hi, lo; } u128;

static int clz64(uint64_t x)
{
    /* x != 0 */
    int n = 0;
    if ((x >> 32) == 0) { n += 32; x <<= 32; }
    if ((x >> 48) == 0) { n += 16; x <<= 16; }
    if ((x >> 56) == 0) { n += 8;  x <<= 8;  }
    if ((x >> 60) == 0) { n += 4;  x <<= 4;  }
    if ((x >> 62) == 0) { n += 2;  x <<= 2;  }
    if ((x >> 63) == 0) { n += 1; }
    return n;
}

static int clz128(u128 a)
{
    if (a.hi) return clz64(a.hi);
    if (a.lo) return 64 + clz64(a.lo);
    return 128;
}

static u128 mul64(uint64_t a, uint64_t b)
{
    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    u128 r;
    r.lo = (mid << 32) | (uint32_t)p00;
    r.hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return r;
}

static u128 shl128(u128 a, int n)
{
    u128 r;
    if (n == 0) return a;
    if (n >= 128) { r.hi = r.lo = 0; return r; }
    if (n >= 64) { r.hi = a.lo << (n - 64); r.lo = 0; return r; }
    r.hi = (a.hi << n) | (a.lo >> (64 - n));
    r.lo = a.lo << n;
    return r;
}

/* shift right, OR-ing every bit shifted out into bit 0 */
static u128 shr128_jam(u128 a, int n)
{
    u128 r;
    uint64_t sticky;
    if (n <= 0) return a;
    if (n >= 128) {
        r.hi = 0; r.lo = (a.hi | a.lo) ? 1 : 0;
        return r;
    }
    if (n >= 64) {
        int m = n - 64;
        sticky = a.lo | (m ? (a.hi << (64 - m)) : 0);
        r.lo = m ? (a.hi >> m) : a.hi;
        r.hi = 0;
    } else {
        sticky = a.lo << (64 - n);
        r.lo = (a.lo >> n) | (a.hi << (64 - n));
        r.hi = a.hi >> n;
    }
    r.lo |= (sticky != 0);
    return r;
}

static u128 add128(u128 a, u128 b)
{
    u128 r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo);
    return r;
}

static u128 sub128(u128 a, u128 b)
{
    u128 r;
    r.lo = a.lo - b.lo;
    r.hi = a.hi - b.hi - (a.lo < b.lo);
    return r;
}

static int cmp128(u128 a, u128 b)
{
    if (a.hi != b.hi) return a.hi < b.hi ? -1 : 1;
    if (a.lo != b.lo) return a.lo < b.lo ? -1 : 1;
    return 0;
}

/* ---------------------------------------------------------------------- */

enum { T_ZERO, T_FINITE, T_INF, T_QNAN, T_SNAN };

typedef struct {
    int ebits, fbits, bias;
    uint64_t emask;      /* exponent field mask (unshifted, all ones) */
    uint64_t fmask;      /* fraction mask */
    uint64_t qbit;       /* quiet bit */
    uint64_t signbit;
    uint64_t defnan;
} fmt_t;

static const fmt_t F32 = { 8, 23, 127, 0xFF, 0x7FFFFF, 1ull << 22, 1ull << 31,
                           0x7FC00000ull };
static const fmt_t F64 = { 11, 52, 1023, 0x7FF, 0xFFFFFFFFFFFFFull, 1ull << 51,
                           1ull << 63, 0x7FF8000000000000ull };

typedef struct {
    int type;
    int sign;
    uint64_t sig;   /* integer significand */
    int exp;        /* exponent of sig's LSB: value = sig * 2^exp */
} unp_t;

static unp_t unpack(const fmt_t *f, uint64_t bits, uint32_t ctrl, uint32_t *flags)
{
    unp_t u;
    uint64_t e = (bits >> f->fbits) & f->emask;
    uint64_t m = bits & f->fmask;
    u.sign = (bits & f->signbit) ? 1 : 0;
    u.sig = 0;
    u.exp = 0;
    if (e == 0) {
        if (m == 0) {
            u.type = T_ZERO;
        } else if (ctrl & FPSCR_FZ) {
            u.type = T_ZERO;
            *flags |= FPSCR_IDC;
        } else {
            u.type = T_FINITE;
            u.sig = m;
            u.exp = 1 - f->bias - f->fbits;
        }
    } else if (e == f->emask) {
        if (m == 0) u.type = T_INF;
        else u.type = (m & f->qbit) ? T_QNAN : T_SNAN;
    } else {
        u.type = T_FINITE;
        u.sig = m | (1ull << f->fbits);
        u.exp = (int)e - f->bias - f->fbits;
    }
    return u;
}

static uint64_t process_nan(const fmt_t *f, int type, uint64_t op,
                            uint32_t ctrl, uint32_t *flags)
{
    uint64_t r = op;
    if (type == T_SNAN) {
        r = op | f->qbit;
        *flags |= FPSCR_IOC;
    }
    if (ctrl & FPSCR_DN)
        r = f->defnan;
    return r;
}

static uint64_t fp_zero(const fmt_t *f, int sign)
{
    return sign ? f->signbit : 0;
}

static uint64_t fp_inf(const fmt_t *f, int sign)
{
    return (sign ? f->signbit : 0) | (f->emask << f->fbits);
}

static uint64_t fp_maxnormal(const fmt_t *f, int sign)
{
    return (sign ? f->signbit : 0) | ((f->emask - 1) << f->fbits) | f->fmask;
}

/* Round sign * sig * 2^exp (sig != 0) into format f. */
static uint64_t fp_round(const fmt_t *f, int sign, u128 sig, int exp,
                         uint32_t ctrl, uint32_t *flags)
{
    int rmode = (ctrl & FPSCR_RMODE_MASK) >> FPSCR_RMODE_SHIFT;
    int msb = 127 - clz128(sig);
    int E = exp + msb;                 /* unbiased exponent of the value */
    int emin = 1 - f->bias;
    int p = f->fbits + 1;
    int keep, shift, inexact, up = 0;
    uint64_t t, q, low2, bits;

    /* normalise so plenty of guard bits exist below the rounding point */
    if (msb < 124) {
        sig = shl128(sig, 124 - msb);
        exp -= 124 - msb;
        msb = 124;
    }

    if ((ctrl & FPSCR_FZ) && E < emin) {
        *flags |= FPSCR_UFC;
        return fp_zero(f, sign);
    }

    keep = (E >= emin) ? p : p - (emin - E);
    shift = msb + 1 - keep;            /* low bits to discard (>= 2 here) */
    {
        u128 tt = shr128_jam(sig, shift - 2);
        t = tt.lo;                     /* keep+2 <= 55 bits, fits */
    }
    low2 = t & 3;
    q = t >> 2;
    inexact = low2 != 0;

    switch (rmode) {
    case FP_RN: up = (low2 > 2) || (low2 == 2 && (q & 1)); break;
    case FP_RP: up = !sign && inexact; break;
    case FP_RM: up = sign && inexact; break;
    case FP_RZ: up = 0; break;
    }
    q += up;

    if (E >= emin) {
        int64_t biased = (int64_t)E + f->bias;
        if (biased >= (int64_t)f->emask)
            goto overflow;
        bits = ((uint64_t)(biased - 1) << f->fbits) + q;
        if (((bits >> f->fbits) & f->emask) == f->emask)
            goto overflow;
    } else {
        bits = q;                      /* subnormal (may round to min normal) */
        if (inexact)
            *flags |= FPSCR_UFC;
    }
    if (inexact)
        *flags |= FPSCR_IXC;
    return bits | (sign ? f->signbit : 0);

overflow:
    *flags |= FPSCR_OFC | FPSCR_IXC;
    switch (rmode) {
    case FP_RN: return fp_inf(f, sign);
    case FP_RP: return sign ? fp_maxnormal(f, 1) : fp_inf(f, 0);
    case FP_RM: return sign ? fp_inf(f, 1) : fp_maxnormal(f, 0);
    default:    return fp_maxnormal(f, sign);
    }
}

uint64_t a6_fma(uint64_t addend, uint64_t op1, uint64_t op2,
                int is64, uint32_t ctrl, uint32_t *flags)
{
    const fmt_t *f = is64 ? &F64 : &F32;
    unp_t A, X, Y;
    int inf1, inf2, zero1, zero2, infA, zeroA, infP, zeroP, signP;
    int rmode = (ctrl & FPSCR_RMODE_MASK) >> FPSCR_RMODE_SHIFT;

    if (!is64) {
        addend &= 0xFFFFFFFFu; op1 &= 0xFFFFFFFFu; op2 &= 0xFFFFFFFFu;
    }

    A = unpack(f, addend, ctrl, flags);
    X = unpack(f, op1, ctrl, flags);
    Y = unpack(f, op2, ctrl, flags);

    inf1 = X.type == T_INF;  zero1 = X.type == T_ZERO;
    inf2 = Y.type == T_INF;  zero2 = Y.type == T_ZERO;

    /* FPProcessNaNs3(addend, op1, op2): signalling first, in operand order */
    if (A.type == T_SNAN) return process_nan(f, A.type, addend, ctrl, flags);
    if (X.type == T_SNAN) return process_nan(f, X.type, op1, ctrl, flags);
    if (Y.type == T_SNAN) return process_nan(f, Y.type, op2, ctrl, flags);
    if (A.type == T_QNAN) {
        /* ARMv8 added "QNaN addend + inf*0 -> default NaN + IOC".  The A6
         * (Swift) is ARMv7/VFPv4 whose pseudocode just propagates the NaN. */
        if (A6_FMA_ARMV8_NAN_RULE && ((inf1 && zero2) || (zero1 && inf2))) {
            *flags |= FPSCR_IOC;
            return f->defnan;
        }
        return process_nan(f, A.type, addend, ctrl, flags);
    }
    if (X.type == T_QNAN) return process_nan(f, X.type, op1, ctrl, flags);
    if (Y.type == T_QNAN) return process_nan(f, Y.type, op2, ctrl, flags);

    infA = A.type == T_INF;  zeroA = A.type == T_ZERO;
    signP = X.sign ^ Y.sign;
    infP = inf1 || inf2;
    zeroP = zero1 || zero2;

    if ((inf1 && zero2) || (zero1 && inf2) || (infA && infP && A.sign != signP)) {
        *flags |= FPSCR_IOC;
        return f->defnan;
    }
    if ((infA && !A.sign) || (infP && !signP)) return fp_inf(f, 0);
    if ((infA && A.sign) || (infP && signP))   return fp_inf(f, 1);
    if (zeroA && zeroP && A.sign == signP)     return fp_zero(f, A.sign);

    {
        u128 sp, sa, sum;
        int ep, ea, e, sign;

        if (zeroP) { sp.hi = sp.lo = 0; ep = 0; }
        else { sp = mul64(X.sig, Y.sig); ep = X.exp + Y.exp; }
        if (zeroA) { sa.hi = sa.lo = 0; ea = 0; }
        else { sa.hi = 0; sa.lo = A.sig; ea = A.exp; }

        if (sp.hi == 0 && sp.lo == 0) {
            sum = sa; e = ea; sign = A.sign;
        } else if (sa.hi == 0 && sa.lo == 0) {
            sum = sp; e = ep; sign = signP;
        } else {
            /* normalise both so the MSB sits at bit 124 (3 bits headroom) */
            int np = clz128(sp) - 3, na = clz128(sa) - 3;
            sp = shl128(sp, np); ep -= np;
            sa = shl128(sa, na); ea -= na;
            if (ep >= ea) {
                sa = shr128_jam(sa, ep - ea); e = ep;
            } else {
                sp = shr128_jam(sp, ea - ep); e = ea;
            }
            if (A.sign == signP) {
                sum = add128(sp, sa); sign = signP;
            } else {
                int c = cmp128(sp, sa);
                if (c == 0) {
                    sum.hi = sum.lo = 0; sign = 0;
                } else if (c > 0) {
                    sum = sub128(sp, sa); sign = signP;
                } else {
                    sum = sub128(sa, sp); sign = A.sign;
                }
            }
        }
        if (sum.hi == 0 && sum.lo == 0)
            return fp_zero(f, rmode == FP_RM);
        return fp_round(f, sign, sum, e, ctrl, flags);
    }
}
