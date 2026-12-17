/*
 * a6emu.h - emulate the "armv7s" (Apple A6 / Swift) instructions that the
 * Apple A5 (Cortex-A9, plain armv7 + VFPv3 + NEON) does not implement.
 *
 * iOS 10 for the iPhone 5 is compiled for armv7s only.  On an A5 the
 * following instructions raise an Undefined Instruction exception:
 *
 *   SDIV / UDIV                       (ARM A1 and Thumb-2 T1 encodings)
 *   VFMA / VFMS / VFNMA / VFNMS .F32/.F64   (VFPv4 scalar, ARM + Thumb)
 *   VFMA / VFMS .F32 Dd/Qd            (Advanced SIMD v2, ARM + Thumb)
 *
 * a6emu_step() decodes the faulting instruction, performs it on the saved
 * register state, advances PC (and the Thumb IT state) and returns
 * A6EMU_HANDLED.  Anything else returns A6EMU_NOT_HANDLED and the normal
 * SIGILL / EXC_BAD_INSTRUCTION path should run.
 *
 * The register structs deliberately match XNU's 32-bit ARM
 *   struct arm_saved_state    { r[13], sp, lr, pc, cpsr, ... }
 *   struct arm_vfpsaved_state { r[64], fpscr, fpexc }
 * so the kernel hook can pass its pointers straight through.
 */
#ifndef A6EMU_H
#define A6EMU_H

#include <stdint.h>

typedef struct {
    uint32_t r[16];     /* r0..r12, sp, lr, pc (pc = faulting instruction) */
    uint32_t cpsr;
} a6emu_gpr_t;

typedef struct {
    uint32_t s[64];     /* s0..s63 == d0..d31 (little endian halves) */
    uint32_t fpscr;
} a6emu_vfp_t;

/* Fetch one halfword of instruction memory.  Return 0 on success. */
typedef int (*a6emu_fetch16_fn)(void *ctx, uint32_t addr, uint16_t *out);

enum {
    A6EMU_NOT_HANDLED = 0,
    A6EMU_HANDLED     = 1,
    A6EMU_FAULT       = 2   /* could not read the instruction */
};

/* Per-class counters, handy for /proc-style statistics in the kernel. */
typedef struct {
    uint32_t sdiv, udiv, vfp_fma, neon_fma, cond_skipped, declined;
} a6emu_stats_t;

#ifndef A6EMU_STAT
extern a6emu_stats_t a6emu_stats;
#endif

int a6emu_step(a6emu_gpr_t *gpr, a6emu_vfp_t *vfp,
               a6emu_fetch16_fn fetch, void *ctx);

/* Decode-only helper (used by the static scanner): returns a class id
 * (1 = div, 2 = VFP FMA, 3 = NEON FMA) or 0 if the word is not one of
 * the armv7s-only instructions.  'thumb32' words are hw1<<16 | hw2. */
int a6emu_classify(uint32_t insn, int thumb);

#endif
