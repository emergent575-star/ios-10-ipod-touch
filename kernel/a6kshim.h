/*
 * a6kshim.h - interface between the kernel shim blob and the patcher.
 *
 * The blob is position independent code linked at address 0 and copied into
 * an executable code cave of the iOS 9.3.5 (xnu-3248) iPod5,1 kernelcache.
 * It never references kernel symbols directly: the patcher fills
 * struct a6k_ksyms (symbol "_a6k_ksyms" in the blob, see build manifest)
 * with the addresses it found in the kernelcache, then wires:
 *
 *   sleh_undef prologue  -> _a6k_undef_tramp      (armv7s instruction emulation)
 *   sysent[A6K_SYS_ULOCK_WAIT]         -> _a6k_sys_ulock_wait
 *   sysent[A6K_SYS_ULOCK_WAKE]         -> _a6k_sys_ulock_wake
 *   sysent[A6K_SYS_GETENTROPY]         -> _a6k_sys_getentropy
 *   sysent[A6K_SYS_TERMINATE_PAYLOAD]  -> _a6k_sys_terminate_with_payload
 *   sysent[A6K_SYS_ABORT_PAYLOAD]      -> _a6k_sys_abort_with_payload
 *   sysent[488]                        -> _a6k_sys_renameatx_np
 *
 * iOS 9 has nsysent == 500, so the iOS 10 numbers >= 500 are remapped to
 * unused slots below 500; userland stubs are rewritten to match by
 * tools/syscall_remap.py.  tools/a6k_abi.json is the source of truth.
 */
#ifndef A6KSHIM_H
#define A6KSHIM_H

#include <stdint.h>

/* iOS 10 number  ->  slot used on the iOS 9 kernel (see tools/a6k_abi.json).
 * Slots 206-210 (old AppleTalk calls) are nosys in every configuration of
 * both xnu-3248 and xnu-3789 (several "free looking" slots such as 247-253
 * are only nosys when NFS / SysV IPC are configured out), and each fits in
 * a single ARM "mov r12, #imm", so patched stubs keep their size.  New calls we do
 * not implement (necp_open/necp_client_action/fclonefileat/fs_snapshot/
 * kdebug_typefilter) go to slot 8, an existing enosys slot: on iOS 9 an
 * unknown or "nosys" syscall raises SIGSYS and kills the process. */
#define A6K_SYS_ULOCK_WAIT          206     /* iOS 10: 515 */
#define A6K_SYS_ULOCK_WAKE          207     /* iOS 10: 516 */
#define A6K_SYS_GETENTROPY          208     /* iOS 10: 500 */
#define A6K_SYS_TERMINATE_PAYLOAD   209     /* iOS 10: 520 */
#define A6K_SYS_ABORT_PAYLOAD       210     /* iOS 10: 521 */
#define A6K_SYS_RENAMEATX_NP        488     /* same number, new arguments */
#define A6K_SYS_ENOSYS              8       /* existing enosys ("old creat") */

typedef void *proc_t;
typedef void *event_t;
typedef int  (*sy_call_t)(proc_t, void *uap, int32_t *retval);

/* XNU 32-bit ARM struct sysent (sy_arg_munge32 present: __BIGGEST_ALIGNMENT__ == 8) */
struct a6k_sysent {
    sy_call_t   sy_call;
    void       *sy_arg_munge32;
    int32_t     sy_return_type;
    int16_t     sy_narg;
    uint16_t    sy_arg_bytes;
};

/* Mutable state lives in a separate RW cave (kernel __TEXT is read-only). */
struct a6k_state {
    uint32_t magic;             /* 'A6KS' once initialised */
    volatile uint32_t init;     /* 0 = none, 1 = in progress, 2 = ready */
    void    *ul_grp;            /* lck_grp_t *  */
    void    *ul_mtx;            /* lck_mtx_t *  */
    void    *ul_pool;           /* IOMalloc'ed ull table */
    uint32_t ul_pool_exhausted;
    uint32_t emu_sdiv, emu_udiv, emu_vfp_fma, emu_neon_fma, emu_cond_skipped, emu_declined;
    uint32_t emu_faults;
    uint32_t sys_calls[8];
};

/*
 * Filled in by the patcher.  Function pointers carry the Thumb bit as
 * appropriate.  Order and size are ABI: the patcher writes by field name
 * from the manifest (tools/a6k_abi.json), never by guessing offsets.
 */
struct a6k_ksyms {
    uint32_t magic;                         /* 'A6KY' written by patcher */
    struct a6k_state *state;                /* RW cave, >= sizeof(struct a6k_state) */

    int   (*copyin)(uint32_t uaddr, void *kaddr, uint32_t len);
    int   (*copyout)(const void *kaddr, uint32_t uaddr, uint32_t len);
    proc_t (*current_proc)(void);
    int   (*proc_pid)(proc_t p);
    proc_t (*proc_find)(int pid);
    int   (*proc_rele)(proc_t p);
    void  (*proc_signal)(int pid, int sig);   /* KPI: find + psignal + rele */
    uint32_t (*kauth_getuid)(void);

    int   (*assert_wait)(event_t ev, int interruptible);
    int   (*assert_wait_timeout)(event_t ev, int interruptible, uint32_t interval, uint32_t scale);
    int   (*thread_block)(void *continuation);
    int   (*thread_wakeup_prim)(event_t ev, int one_thread, int result);
    void  (*disable_preemption)(void);       /* optional (may be NULL) */
    void  (*enable_preemption)(void);        /* optional (may be NULL) */

    void *(*IOMalloc)(uint32_t size);
    void *(*lck_grp_alloc_init)(const char *name, void *attr);
    void *(*lck_mtx_alloc_init)(void *grp, void *attr);
    void  (*lck_mtx_lock)(void *m);
    void  (*lck_mtx_unlock)(void *m);
    void  (*read_random)(void *buf, uint32_t len);

    /* original sysent handlers we chain to (0 if absent) */
    sy_call_t orig_renameat;                /* sysent[465] */
    sy_call_t orig_rename_ext;              /* sysent[488] on iOS 9 (CONFIG_SECLUDED_RENAME) */
    sy_call_t orig_rename;                  /* sysent[128] */
};

#endif
