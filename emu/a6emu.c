/*
 * a6emu.c - armv7s-only instruction emulation for Cortex-A9 (see a6emu.h)
 *
 * Freestanding C (no libc), safe to link into a 32-bit XNU kernel blob.
 */
#include "a6emu.h"
#include "a6_softfma.h"

#ifndef A6EMU_STAT
a6emu_stats_t a6emu_stats;
#define A6EMU_STAT(field) (a6emu_stats.field++)
#endif

/* Shift-subtract division: the kernel blob must not depend on libgcc's
 * ___udivsi3 (and the A5 has no divide instruction, which is the point). */
static uint32_t udiv32(uint32_t n, uint32_t d)
{
    uint32_t q = 0, r = 0;
    int i;
    for (i = 31; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) { r -= d; q |= 1u << i; }
    }
    return q;
}

#define CPSR_T      (1u << 5)
#define CPSR_IT_LO  (3u << 25)      /* IT[1:0] */
#define CPSR_IT_HI  (0x3Fu << 10)   /* IT[7:2] */

/* ---------------------------------------------------------------- utils */

static int cond_pass(uint32_t cond, uint32_t cpsr)
{
    int n = (cpsr >> 31) & 1, z = (cpsr >> 30) & 1;
    int c = (cpsr >> 29) & 1, v = (cpsr >> 28) & 1;
    int r;
    switch (cond >> 1) {
    case 0: r = z; break;
    case 1: r = c; break;
    case 2: r = n; break;
    case 3: r = v; break;
    case 4: r = c && !z; break;
    case 5: r = n == v; break;
    case 6: r = (n == v) && !z; break;
    default: return 1;              /* AL (and 0b1111 handled by caller) */
    }
    if (cond & 1) r = !r;
    return r;
}

static uint32_t it_get(uint32_t cpsr)
{
    return ((cpsr >> 8) & 0xFC) | ((cpsr >> 25) & 3);
}

static uint32_t it_set(uint32_t cpsr, uint32_t it)
{
    cpsr &= ~(CPSR_IT_LO | CPSR_IT_HI);
    cpsr |= ((it & 0xFC) << 8) | ((it & 3) << 25);
    return cpsr;
}

static uint32_t it_advance(uint32_t it)
{
    if ((it & 7) == 0) return 0;
    return (it & 0xE0) | ((it << 1) & 0x1F);
}

/* ------------------------------------------------------------- classify */

enum { C_NONE = 0, C_DIV = 1, C_VFMA = 2, C_NFMA = 3 };

int a6emu_classify(uint32_t insn, int thumb)
{
    if (thumb) {
        if ((insn & 0xFFF0F0F0) == 0xFB90F0F0) return C_DIV;     /* SDIV T1 */
        if ((insn & 0xFFF0F0F0) == 0xFBB0F0F0) return C_DIV;     /* UDIV T1 */
        if ((insn & 0xFFB00E10) == 0xEEA00A00) return C_VFMA;    /* VFMA/VFMS T2 */
        if ((insn & 0xFFB00E10) == 0xEE900A00) return C_VFMA;    /* VFNMA/VFNMS T1 */
        if ((insn & 0xFF900F10) == 0xEF000C10) return C_NFMA;    /* VFMA/VFMS (ASIMD) T1, sz=0 */
    } else {
        uint32_t cond = insn >> 28;
        if ((insn & 0xFF900F10) == 0xF2000C10) return C_NFMA;    /* VFMA/VFMS (ASIMD) A1, sz=0 */
        if (cond == 0xF) return C_NONE;
        if ((insn & 0x0FF0F0F0) == 0x0710F010) return C_DIV;     /* SDIV A1 */
        if ((insn & 0x0FF0F0F0) == 0x0730F010) return C_DIV;     /* UDIV A1 */
        if ((insn & 0x0FB00E10) == 0x0EA00A00) return C_VFMA;    /* VFMA/VFMS A2 */
        if ((insn & 0x0FB00E10) == 0x0E900A00) return C_VFMA;    /* VFNMA/VFNMS A1 */
    }
    return C_NONE;
}

/* ------------------------------------------------------------- execute */

static int do_div(a6emu_gpr_t *g, uint32_t insn, int thumb)
{
    unsigned rd, rn, rm;
    int is_signed;
    uint32_t n, m, res;

    if (thumb) {
        rn = (insn >> 16) & 0xF;
        rd = (insn >> 8) & 0xF;
        rm = insn & 0xF;
        is_signed = ((insn >> 20) & 0xF) == 0x9;
        /* BadReg(): SP / PC operands are UNPREDICTABLE in Thumb (LR is fine) */
        if (rd == 13 || rd == 15 || rn == 13 || rn == 15 || rm == 13 || rm == 15)
            return 0;
    } else {
        rd = (insn >> 16) & 0xF;
        rm = (insn >> 8) & 0xF;
        rn = insn & 0xF;
        is_signed = ((insn >> 20) & 0xF) == 0x1;
        if (rd == 15 || rn == 15 || rm == 15) return 0;
    }
    n = g->r[rn];
    m = g->r[rm];
    if (m == 0) {
        res = 0;                                /* ARMv7-A: div by 0 -> 0 */
    } else if (is_signed) {
        int32_t sn = (int32_t)n, sm = (int32_t)m;
        if (sn == (int32_t)0x80000000 && sm == -1)
            res = 0x80000000u;                  /* overflow wraps */
        else {
            /* truncate toward zero, as ARM does */
            uint32_t an = sn < 0 ? 0u - (uint32_t)sn : (uint32_t)sn;
            uint32_t am = sm < 0 ? 0u - (uint32_t)sm : (uint32_t)sm;
            uint32_t q = udiv32(an, am);
            res = ((sn < 0) != (sm < 0)) ? 0u - q : q;
        }
    } else {
        res = udiv32(n, m);
    }
    g->r[rd] = res;
    if (is_signed) A6EMU_STAT(sdiv); else A6EMU_STAT(udiv);
    return 1;
}

static uint64_t vfp_get(const a6emu_vfp_t *v, unsigned idx, int dbl)
{
    if (dbl)
        return (uint64_t)v->s[2 * idx] | ((uint64_t)v->s[2 * idx + 1] << 32);
    return v->s[idx];
}

static void vfp_put(a6emu_vfp_t *v, unsigned idx, int dbl, uint64_t val)
{
    if (dbl) {
        v->s[2 * idx] = (uint32_t)val;
        v->s[2 * idx + 1] = (uint32_t)(val >> 32);
    } else {
        v->s[idx] = (uint32_t)val;
    }
}

#define FPSCR_FLAGS (FPSCR_IOC | FPSCR_DZC | FPSCR_OFC | FPSCR_UFC | FPSCR_IXC | FPSCR_IDC)

static int do_vfp_fma(a6emu_vfp_t *v, uint32_t insn)
{
    int dbl = (insn >> 8) & 1;
    int op = (insn >> 6) & 1;
    int negate_form = ((insn >> 20) & 3) == 1;     /* VFNMA / VFNMS */
    unsigned D = (insn >> 22) & 1, N = (insn >> 7) & 1, M = (insn >> 5) & 1;
    unsigned Vd = (insn >> 12) & 0xF, Vn = (insn >> 16) & 0xF, Vm = insn & 0xF;
    unsigned d, n, m;
    uint64_t sign = dbl ? (1ull << 63) : (1ull << 31);
    uint64_t a, x, y, r;
    uint32_t flags = 0;

    if (v->fpscr & (FPSCR_LEN_MASK | FPSCR_STRIDE_MASK))
        return 0;                                   /* short vectors: decline */

    if (dbl) { d = (D << 4) | Vd; n = (N << 4) | Vn; m = (M << 4) | Vm; }
    else     { d = (Vd << 1) | D; n = (Vn << 1) | N; m = (Vm << 1) | M; }

    a = vfp_get(v, d, dbl);
    x = vfp_get(v, n, dbl);
    y = vfp_get(v, m, dbl);

    if (!negate_form) {
        /* VFMA (op=0): d + n*m       VFMS (op=1): d + (-n)*m */
        if (op) x ^= sign;
    } else {
        /* VFNMA (op=1): -d + (-n)*m  VFNMS (op=0): -d + n*m */
        a ^= sign;
        if (op) x ^= sign;
    }
    r = a6_fma(a, x, y, dbl, v->fpscr, &flags);
    vfp_put(v, d, dbl, r);
    v->fpscr |= flags & FPSCR_FLAGS;
    A6EMU_STAT(vfp_fma);
    return 1;
}

static int do_neon_fma(a6emu_vfp_t *v, uint32_t insn)
{
    int op = (insn >> 21) & 1;
    int q = (insn >> 6) & 1;
    unsigned d = (((insn >> 22) & 1) << 4) | ((insn >> 12) & 0xF);
    unsigned n = (((insn >> 7) & 1) << 4) | ((insn >> 16) & 0xF);
    unsigned m = (((insn >> 5) & 1) << 4) | (insn & 0xF);
    unsigned lanes = q ? 4 : 2, i;
    uint32_t A[4], X[4], Y[4], flags = 0;
    /* StandardFPSCRValue(): AHP kept, DN=1, FZ=1, round to nearest */
    uint32_t ctrl = (v->fpscr & FPSCR_AHP) | FPSCR_DN | FPSCR_FZ;

    if (q && ((d | n | m) & 1))
        return 0;                                   /* UNDEFINED */
    for (i = 0; i < lanes; i++) {
        A[i] = v->s[2 * d + i];
        X[i] = v->s[2 * n + i];
        Y[i] = v->s[2 * m + i];
    }
    for (i = 0; i < lanes; i++) {
        uint32_t x = op ? (X[i] ^ 0x80000000u) : X[i];
        v->s[2 * d + i] = (uint32_t)a6_fma(A[i], x, Y[i], 0, ctrl, &flags);
    }
    v->fpscr |= flags & FPSCR_FLAGS;
    A6EMU_STAT(neon_fma);
    return 1;
}

/* -------------------------------------------------------------- driver */

int a6emu_step(a6emu_gpr_t *g, a6emu_vfp_t *v, a6emu_fetch16_fn fetch, void *ctx)
{
    uint32_t pc = g->r[15];
    int thumb = (g->cpsr & CPSR_T) != 0;
    uint16_t h1, h2;
    uint32_t insn, it = 0;
    int cls, pass, ok;

    if (fetch(ctx, pc, &h1) || fetch(ctx, pc + 2, &h2))
        return A6EMU_FAULT;

    if (thumb) {
        /* only 32-bit Thumb encodings are of interest */
        if ((h1 & 0xE000) != 0xE000 || (h1 & 0x1800) == 0) {
            A6EMU_STAT(declined);
            return A6EMU_NOT_HANDLED;
        }
        insn = ((uint32_t)h1 << 16) | h2;
    } else {
        insn = (uint32_t)h1 | ((uint32_t)h2 << 16);
    }

    cls = a6emu_classify(insn, thumb);
    if (cls == C_NONE) {
        A6EMU_STAT(declined);
        return A6EMU_NOT_HANDLED;
    }
    if ((cls == C_VFMA || cls == C_NFMA) && v == 0)
        return A6EMU_NOT_HANDLED;

    /* condition: ARM cond field or Thumb IT state */
    if (thumb) {
        it = it_get(g->cpsr);
        pass = (it & 0xF) ? cond_pass(it >> 4, g->cpsr) : 1;
    } else {
        pass = (cls == C_NFMA) ? 1 : cond_pass(insn >> 28, g->cpsr);
    }

    if (pass) {
        switch (cls) {
        case C_DIV:  ok = do_div(g, insn, thumb); break;
        case C_VFMA: ok = do_vfp_fma(v, insn); break;
        default:     ok = do_neon_fma(v, insn); break;
        }
        if (!ok) {
            A6EMU_STAT(declined);
            return A6EMU_NOT_HANDLED;
        }
    } else {
        A6EMU_STAT(cond_skipped);
    }

    g->r[15] = pc + 4;
    if (thumb && (it & 0xF))
        g->cpsr = it_set(g->cpsr, it_advance(it));
    return A6EMU_HANDLED;
}
