/*
 * a6kshim.c - iOS 10 compatibility shim for the iOS 9.3.5 (xnu-3248) kernel
 * of the iPod touch 5 (iPod5,1 / N78AP, Apple A5).
 *
 * Built as ONE translation unit (it #includes the emulator sources) as
 * Thumb-2, soft-float, no libc.  See kernel/build.sh for why an ELF build
 * with -ffixed-r9 is ABI-compatible with the Apple-ABI kernel: no function
 * crossing the boundary takes 64-bit arguments, and r9 (volatile in Apple's
 * ABI, callee-saved in EABI) is never used by this code.
 *
 * Provides:
 *   - a6k_undef_tramp / a6k_undef_hook : armv7s instruction emulation from
 *     sleh_undef (SDIV/UDIV/VFMA/VFMS/VFNMA/VFNMS, NEON VFMA/VFMS)
 *   - ulock_wait / ulock_wake (xnu-3789 semantics, without priority
 *     inheritance) - mandatory: iOS 10 os_unfair_lock aborts on ENOSYS
 *   - getentropy, terminate_with_payload, abort_with_payload
 *   - renameatx_np (iOS 10 reused syscall 488 with new arguments)
 */
#include "a6kshim.h"

/* ------------------------------------------------------------------ */
/* patcher-filled symbol table: lives in __TEXT (read-only at runtime)  */

/* const: read-only, so -fropi addresses it PC-relative.
 * volatile: the compiler must never constant-fold the zero initialiser. */
#ifdef A6K_HOST_TEST            /* tests/test_ulock_host.c fills it at runtime */
#define A6K_KSYMS_CONST
#else
#define A6K_KSYMS_CONST const
#endif
__attribute__((used, aligned(4), section(".a6k_ksyms")))
A6K_KSYMS_CONST volatile struct a6k_ksyms a6k_ksyms;

#define K (*(A6K_KSYMS_CONST volatile struct a6k_ksyms *)&a6k_ksyms)
#define ST (K.state)

/* the emulator, with statistics redirected into the RW state */
#define A6EMU_STAT(field) __atomic_fetch_add(&ST->emu_##field, 1, __ATOMIC_RELAXED)
#include "../emu/a6_softfma.c"
#include "../emu/a6emu.c"

/* errno values (bsd/sys/errno.h) */
#define EPERM       1
#define ESRCH       3
#define EINTR       4
#define EIO         5
#define EFAULT      14
#define EINVAL      22
#define ENOMEM      12
#define ENOTSUP     45
#define ETIMEDOUT   60
#define ENOENT      2
#define EDOM        33

#define SIGABRT     6
#define SIGKILL     9

#define THREAD_WAITING      (-1)
#define THREAD_AWAKENED     0
#define THREAD_TIMED_OUT    1
#define THREAD_INTERRUPTED  2
#define THREAD_ABORTSAFE    2
#define KERN_NOT_WAITING    24
#define NSEC_PER_USEC       1000

#define AT_FDCWD            (-2)

/* bsd/sys/ulock.h (xnu-3789) */
#define UL_COMPARE_AND_WAIT             1
#define UL_UNFAIR_LOCK                  2
#define ULF_WAKE_ALL                    0x00000100
#define ULF_WAKE_THREAD                 0x00000200
#define ULF_WAIT_WORKQ_DATA_CONTENTION  0x00010000
#define ULF_NO_ERRNO                    0x01000000
#define UL_OPCODE_MASK                  0x000000FF
#define UL_FLAGS_MASK                   0xFFFFFF00
#define ULF_WAIT_MASK  (ULF_NO_ERRNO | ULF_WAIT_WORKQ_DATA_CONTENTION)
#define ULF_WAKE_MASK  (ULF_WAKE_ALL | ULF_WAKE_THREAD | ULF_NO_ERRNO)

#define A6K_STATE_MAGIC 0x534B3641u   /* 'A6KS' */

/* ------------------------------------------------------------------ */
/* undefined instruction hook                                           */

static int kfetch16(void *ctx, uint32_t addr, uint16_t *out)
{
    (void)ctx;
    return K.copyin(addr, out, 2) != 0;
}

/*
 * Called from a6k_undef_tramp with sleh_undef's arguments.
 * Returns non-zero if the instruction was emulated (sleh_undef must return
 * immediately), zero to continue into the original sleh_undef.
 */
__attribute__((used))
int a6k_undef_hook(void *arm_saved_state, void *arm_vfpsaved_state)
{
    a6emu_gpr_t *g = (a6emu_gpr_t *)arm_saved_state;
    int r;

    if ((g->cpsr & 0x1F) != 0x10)       /* user mode only */
        return 0;
    r = a6emu_step(g, (a6emu_vfp_t *)arm_vfpsaved_state, kfetch16, 0);
    if (r == A6EMU_FAULT)
        __atomic_fetch_add(&ST->emu_faults, 1, __ATOMIC_RELAXED);
    return r == A6EMU_HANDLED;
}

/*
 * Trampoline.  The patcher replaces the first bytes of sleh_undef with a
 * branch here, copies the displaced (position-independent) prologue
 * instructions into a6k_undef_displaced (NOP padded) and writes the
 * resume address (sleh_undef + displaced length, Thumb bit set) into
 * a6k_undef_resume.
 */
#if defined(__arm__)
__asm__(
    ".section .text.a6k_entry,\"ax\",%progbits\n"
    ".syntax unified\n"
    ".thumb\n"
    ".p2align 2\n"
    ".globl a6k_undef_tramp\n"
    ".type a6k_undef_tramp, %function\n"
    ".thumb_func\n"
    "a6k_undef_tramp:\n"
    "    push   {r0-r3, r12, lr}\n"
    "    bl     a6k_undef_hook\n"
    "    cmp    r0, #0\n"
    "    pop    {r0-r3, r12, lr}\n"
    "    it     ne\n"
    "    bxne   lr\n"
    "    .p2align 2\n"
    ".globl a6k_undef_displaced\n"
    "a6k_undef_displaced:\n"
    "    .short 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00, 0xbf00\n"
    "    .short 0xbf00, 0xbf00, 0xbf00, 0xbf00\n"     /* 24 bytes of room */
    "    ldr.w  pc, [pc, #0]\n"       /* PC reads as this insn + 4 == resume slot */
    ".globl a6k_undef_resume\n"
    "a6k_undef_resume:\n"
    "    .long  0\n"
    ".text\n"
);
#endif

/* ------------------------------------------------------------------ */
/* ulock                                                                */

#define UL_NBUCKET  512             /* power of two */
#define UL_NENT     4096            /* simultaneous distinct wait addresses */

struct ull {
    uint32_t pid;
    uint32_t addr;
    int32_t  nwaiters;
    uint16_t next;                  /* index, 0 = end */
    uint8_t  opcode;
    uint8_t  used;
};

struct ulpool {
    uint16_t bucket[UL_NBUCKET];
    uint16_t freehead;
    uint16_t pad;
    struct ull ent[UL_NENT];        /* ent[0] is the null sentinel */
};

static int a6k_ensure_init(void)
{
    struct a6k_state *st = ST;
    uint32_t s = st->init;
    if (s == 2) return 1;
    if (s == 0 && __sync_bool_compare_and_swap(&st->init, 0, 1)) {
        struct ulpool *pool;
        unsigned i;
        st->magic = A6K_STATE_MAGIC;
        st->ul_grp = K.lck_grp_alloc_init("a6k_ulock", 0);
        st->ul_mtx = st->ul_grp ? K.lck_mtx_alloc_init(st->ul_grp, 0) : 0;
        pool = st->ul_mtx ? (struct ulpool *)K.IOMalloc(sizeof(struct ulpool)) : 0;
        if (!pool) {
            __sync_synchronize();
            st->init = 3;               /* failed: ulock degrades to spinning */
            return 0;
        }
        for (i = 0; i < UL_NBUCKET; i++)
            pool->bucket[i] = 0;
        for (i = 0; i < UL_NENT; i++) {
            pool->ent[i].used = 0;
            pool->ent[i].nwaiters = 0;
            pool->ent[i].next = (i + 1 < UL_NENT) ? (uint16_t)(i + 1) : 0;
        }
        pool->freehead = 1;             /* skip sentinel */
        st->ul_pool = pool;
        __sync_synchronize();
        st->init = 2;
        return 1;
    }
    while ((s = st->init) == 1)
        ;                               /* another CPU is initialising (microseconds) */
    return s == 2;
}

static unsigned ul_hash(uint32_t pid, uint32_t addr)
{
    return ((addr >> 2) ^ (pid * 2654435761u) ^ (addr >> 13)) & (UL_NBUCKET - 1);
}

/* mutex held */
static struct ull *ull_get(uint32_t pid, uint32_t addr, int create)
{
    struct ulpool *pool = (struct ulpool *)ST->ul_pool;
    unsigned b = ul_hash(pid, addr);
    uint16_t i = pool->bucket[b];
    struct ull *u;

    while (i) {
        u = &pool->ent[i];
        if (u->pid == pid && u->addr == addr)
            return u;
        i = u->next;
    }
    if (!create)
        return 0;
    i = pool->freehead;
    if (!i) {
        __atomic_fetch_add(&ST->ul_pool_exhausted, 1, __ATOMIC_RELAXED);
        return 0;
    }
    u = &pool->ent[i];
    pool->freehead = u->next;
    u->pid = pid;
    u->addr = addr;
    u->nwaiters = 0;
    u->opcode = 0;
    u->used = 1;
    u->next = pool->bucket[b];
    pool->bucket[b] = i;
    return u;
}

/* mutex held; frees the entry once nobody waits on it */
static void ull_put(struct ull *u)
{
    struct ulpool *pool = (struct ulpool *)ST->ul_pool;
    unsigned b;
    uint16_t idx, *pp;

    if (u->nwaiters > 0)
        return;
    idx = (uint16_t)(u - pool->ent);
    b = ul_hash(u->pid, u->addr);
    for (pp = &pool->bucket[b]; *pp; pp = &pool->ent[*pp].next) {
        if (*pp == idx) {
            *pp = u->next;
            break;
        }
    }
    u->used = 0;
    u->pid = u->addr = 0;
    u->next = pool->freehead;
    pool->freehead = idx;
}

static int munge(uint32_t flags, int ret, int32_t *retval)
{
    if ((flags & ULF_NO_ERRNO) && ret != 0) {
        *retval = -ret;
        return 0;
    }
    return ret;
}

/* uap: [operation, addr, value_lo, value_hi, timeout_us] */
__attribute__((used))
int a6k_sys_ulock_wait(proc_t p, uint32_t *uap, int32_t *retval)
{
    uint32_t opcode = uap[0] & UL_OPCODE_MASK, flags = uap[0] & UL_FLAGS_MASK;
    uint32_t addr = uap[1], value = uap[2], timeout = uap[4], cur = 0;
    uint32_t pid;
    struct ull *u;
    int ret = 0, wr, cr;

    __atomic_fetch_add(&ST->sys_calls[0], 1, __ATOMIC_RELAXED);
    *retval = 0;
    if ((flags & ULF_WAIT_MASK) != flags) return munge(flags, EINVAL, retval);
    if (opcode != UL_COMPARE_AND_WAIT && opcode != UL_UNFAIR_LOCK)
        return munge(flags, EINVAL, retval);
    if (addr == 0 || (addr & 3)) return munge(flags, EINVAL, retval);
    if (!a6k_ensure_init()) {
        *retval = 1;                    /* spurious wakeup: caller re-checks */
        return 0;
    }

    pid = (uint32_t)K.proc_pid(p);
    K.lck_mtx_lock(ST->ul_mtx);
    u = ull_get(pid, addr, 1);
    if (!u) {
        K.lck_mtx_unlock(ST->ul_mtx);
        *retval = 1;                    /* table full: degrade to spinning */
        return 0;
    }
    u->nwaiters++;
    if (u->opcode == 0) {
        u->opcode = (uint8_t)opcode;
    } else if (u->opcode != opcode) {
        ret = EDOM;
        goto out_locked;
    }

    /* read under the lock; with preemption disabled vm_fault refuses to
     * page in, so a non-resident page yields EFAULT and userland retries
     * after touching it (same as xnu-3789) */
    if (K.disable_preemption) K.disable_preemption();
    cr = K.copyin(addr, &cur, 4);
    if (K.enable_preemption) K.enable_preemption();
    if (cr) { ret = cr; goto out_locked; }
    if (cur != value) goto out_locked;

    if (timeout)
        wr = K.assert_wait_timeout(u, THREAD_ABORTSAFE, timeout, NSEC_PER_USEC);
    else
        wr = K.assert_wait(u, THREAD_ABORTSAFE);
    K.lck_mtx_unlock(ST->ul_mtx);

    if (wr == THREAD_WAITING)
        wr = K.thread_block(0);
    switch (wr) {
    case THREAD_AWAKENED:   ret = 0; break;
    case THREAD_TIMED_OUT:  ret = ETIMEDOUT; break;
    default:                ret = EINTR; break;
    }
    K.lck_mtx_lock(ST->ul_mtx);

out_locked:
    *retval = --u->nwaiters;
    ull_put(u);
    K.lck_mtx_unlock(ST->ul_mtx);
    return munge(flags, ret, retval);
}

/* uap: [operation, addr, wake_value_lo, wake_value_hi] */
__attribute__((used))
int a6k_sys_ulock_wake(proc_t p, uint32_t *uap, int32_t *retval)
{
    uint32_t opcode = uap[0] & UL_OPCODE_MASK, flags = uap[0] & UL_FLAGS_MASK;
    uint32_t addr = uap[1];
    struct ull *u;
    int ret = 0, one;

    __atomic_fetch_add(&ST->sys_calls[1], 1, __ATOMIC_RELAXED);
    *retval = 0;
    if ((flags & ULF_WAKE_MASK) != flags) return munge(flags, EINVAL, retval);
    if (addr == 0) return munge(flags, EINVAL, retval);
    if ((flags & ULF_WAKE_THREAD) && (flags & ULF_WAKE_ALL)) return munge(flags, EINVAL, retval);
    if (!a6k_ensure_init()) return munge(flags, ENOENT, retval);

    K.lck_mtx_lock(ST->ul_mtx);
    u = ull_get((uint32_t)K.proc_pid(p), addr, 0);
    if (!u) {
        ret = ENOENT;
    } else if (opcode != UL_COMPARE_AND_WAIT && opcode != UL_UNFAIR_LOCK) {
        ret = EINVAL;
    } else if (opcode != u->opcode) {
        ret = EDOM;
    } else {
        /* ULF_WAKE_THREAD (directed wake by thread port) is approximated by
         * waking everybody: ulock waiters always tolerate spurious wakeups */
        one = !(flags & (ULF_WAKE_ALL | ULF_WAKE_THREAD));
        (void)K.thread_wakeup_prim(u, one, THREAD_AWAKENED);
    }
    K.lck_mtx_unlock(ST->ul_mtx);
    return munge(flags, ret, retval);
}

/* ------------------------------------------------------------------ */
/* getentropy(void *buf, size_t size)                                   */

__attribute__((used))
int a6k_sys_getentropy(proc_t p, uint32_t *uap, int32_t *retval)
{
    uint8_t buf[256];
    uint32_t size = uap[1];
    int r;
    unsigned i;
    (void)p;
    __atomic_fetch_add(&ST->sys_calls[2], 1, __ATOMIC_RELAXED);
    *retval = 0;
    if (size > sizeof(buf)) return EIO;
    K.read_random(buf, size);
    r = K.copyout(buf, uap[0], size);
    for (i = 0; i < sizeof(buf); i++)
        ((volatile uint8_t *)buf)[i] = 0;
    return r;
}

/* ------------------------------------------------------------------ */
/* terminate_with_payload(pid, ns, code64, payload, size, reason, flags64)
 * abort_with_payload(ns, code64, payload, size, reason, flags64)        */

__attribute__((used))
int a6k_sys_terminate_with_payload(proc_t p, uint32_t *uap, int32_t *retval)
{
    int pid = (int)uap[0];
    proc_t t;
    __atomic_fetch_add(&ST->sys_calls[3], 1, __ATOMIC_RELAXED);
    *retval = 0;
    if (pid <= 0) return EINVAL;
    if (pid != K.proc_pid(p) && K.kauth_getuid() != 0) return EPERM;
    t = K.proc_find(pid);
    if (!t) return ESRCH;
    K.proc_rele(t);
    K.proc_signal(pid, SIGKILL);
    return 0;
}

__attribute__((used))
int a6k_sys_abort_with_payload(proc_t p, uint32_t *uap, int32_t *retval)
{
    (void)uap;
    __atomic_fetch_add(&ST->sys_calls[4], 1, __ATOMIC_RELAXED);
    *retval = 0;
    /* libsystem unmasked SIGABRT before calling us and falls back to
     * terminate_with_payload(getpid()) if this ever returns */
    K.proc_signal(K.proc_pid(p), SIGABRT);
    return 0;
}

/* ------------------------------------------------------------------ */
/* renameatx_np(fromfd, from, tofd, to, flags)  (syscall 488 in iOS 10)  */

__attribute__((used))
int a6k_sys_renameatx_np(proc_t p, uint32_t *uap, int32_t *retval)
{
    int fromfd = (int)uap[0], tofd = (int)uap[2];
    uint32_t flags = uap[4];
    uint32_t a[4];
    __atomic_fetch_add(&ST->sys_calls[5], 1, __ATOMIC_RELAXED);
    *retval = 0;
    if (flags != 0)
        return ENOTSUP;         /* RENAME_SWAP / RENAME_EXCL: no iOS 9 equivalent */
    if (fromfd == AT_FDCWD && tofd == AT_FDCWD && K.orig_rename) {
        a[0] = uap[1]; a[1] = uap[3];
        return K.orig_rename(p, a, retval);
    }
    if (!K.orig_renameat)
        return ENOTSUP;
    a[0] = uap[0]; a[1] = uap[1]; a[2] = uap[2]; a[3] = uap[3];
    return K.orig_renameat(p, a, retval);
}

/* ------------------------------------------------------------------ */
/* kmod start/stop for the host kext whose __TEXT we occupy.  The
 * patcher points kmod_info->start/stop here and empties the kext's
 * constructor sections, so loading it registers no classes: it then
 * never qualifies for autounload, and as a loaded kext its memory is
 * never flushed (see docs/KERNEL_PATCHES.md).                         */
__attribute__((used))
int a6k_kmod_start(void *ki, void *data) { (void)ki; (void)data; return 0; }

__attribute__((used))
int a6k_kmod_stop(void *ki, void *data) { (void)ki; (void)data; return 0; }
