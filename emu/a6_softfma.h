/*
 * a6_softfma.h - correctly rounded fused multiply-add in pure integer code,
 * following the ARMv7/VFPv4 FPMulAdd() pseudocode (FPSCR rounding mode,
 * flush-to-zero, default-NaN and cumulative exception flags).
 *
 * No floating point unit, no __int128, no libc: usable inside a 32-bit
 * ARM kernel (Cortex-A9 / Apple A5 has VFPv3 without FMA).
 */
#ifndef A6_SOFTFMA_H
#define A6_SOFTFMA_H

#include <stdint.h>

/* FPSCR bits */
#define FPSCR_IOC   (1u << 0)
#define FPSCR_DZC   (1u << 1)
#define FPSCR_OFC   (1u << 2)
#define FPSCR_UFC   (1u << 3)
#define FPSCR_IXC   (1u << 4)
#define FPSCR_IDC   (1u << 7)
#define FPSCR_RMODE_SHIFT 22
#define FPSCR_RMODE_MASK  (3u << FPSCR_RMODE_SHIFT)
#define FPSCR_FZ    (1u << 24)
#define FPSCR_DN    (1u << 25)
#define FPSCR_AHP   (1u << 26)
#define FPSCR_LEN_MASK    (7u << 16)
#define FPSCR_STRIDE_MASK (3u << 20)

#define FP_RN 0
#define FP_RP 1
#define FP_RM 2
#define FP_RZ 3

/*
 * result = addend + op1 * op2, computed with a single rounding.
 *   is64    : 0 = binary32 (values in low 32 bits), 1 = binary64
 *   ctrl    : FPSCR value supplying DN / FZ / RMode
 *   flags   : cumulative exception bits are OR-ed into *flags
 * Negations needed for VFMS / VFNMA / VFNMS are done by the caller by
 * flipping sign bits of the inputs (exactly as the ARM pseudocode does).
 */
uint64_t a6_fma(uint64_t addend, uint64_t op1, uint64_t op2,
                int is64, uint32_t ctrl, uint32_t *flags);

#endif
