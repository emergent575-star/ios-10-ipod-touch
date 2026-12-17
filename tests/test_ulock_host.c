/*
 * Host stress test for the shim's ulock_wait / ulock_wake.
 *
 * The real kernel/a6kshim.c is compiled on the host; the XNU primitives it
 * calls (assert_wait, thread_block, thread_wakeup_prim, lck_mtx, copyin...)
 * are emulated with pthreads, with XNU's semantics: assert_wait() queues the
 * thread immediately, so a wakeup between assert_wait() and thread_block()
 * is not lost.
 *
 * Workloads:
 *   1. Drepper "mutex2" futex mutex (UL_COMPARE_AND_WAIT), N threads
 *   2. libplatform-style os_unfair_lock (UL_UNFAIR_LOCK, NOWAITERS bit,
 *      "retval > 0 means other waiters remain")
 *   3. error paths: EINVAL, EFAULT, ENOENT, EDOM, ETIMEDOUT
 * and finally checks that every ull table entry was returned to the pool.
 */
#define A6K_HOST_TEST 1
#include "../kernel/a6kshim.c"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------ fake user address space */
static _Alignas(64) uint32_t user_mem[1024];
#define UADDR(i) ((uint32_t)(0x1000 + 4 * (i)))   /* user address of user_mem[i] */
static uint32_t *uptr(uint32_t uaddr) { return &user_mem[(uaddr - 0x1000) / 4]; }

static int m_copyin(uint32_t uaddr, void *kaddr, uint32_t len)
{
    if (uaddr < 0x1000 || uaddr + len > 0x1000 + sizeof(user_mem)) return EFAULT;
    __atomic_load(uptr(uaddr), (uint32_t *)kaddr, __ATOMIC_SEQ_CST);
    return 0;
}
static int m_copyout(const void *k, uint32_t u, uint32_t len) { (void)k; (void)u; (void)len; return 0; }

/* ------------------------------------------------ fake XNU wait queues */
struct waiter {
    void *event;
    int state;              /* 0 idle, 1 waiting, 2 woken */
    int result;
    struct timespec deadline;
    int has_deadline;
    pthread_cond_t cv;
};
#define MAXT 64
static struct waiter waiters[MAXT];
static pthread_mutex_t wq_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int my_slot = -1;
static int nslots;

static struct waiter *me(void)
{
    if (my_slot < 0) {
        pthread_mutex_lock(&wq_lock);
        my_slot = nslots++;
        pthread_cond_init(&waiters[my_slot].cv, NULL);
        pthread_mutex_unlock(&wq_lock);
    }
    return &waiters[my_slot];
}

static int m_assert_wait(event_t ev, int intr)
{
    struct waiter *w = me();
    (void)intr;
    pthread_mutex_lock(&wq_lock);
    w->event = ev; w->state = 1; w->has_deadline = 0;
    pthread_mutex_unlock(&wq_lock);
    return THREAD_WAITING;
}

static int m_assert_wait_timeout(event_t ev, int intr, uint32_t interval, uint32_t scale)
{
    struct waiter *w = me();
    uint64_t ns = (uint64_t)interval * scale;
    (void)intr;
    pthread_mutex_lock(&wq_lock);
    w->event = ev; w->state = 1; w->has_deadline = 1;
    clock_gettime(CLOCK_REALTIME, &w->deadline);
    w->deadline.tv_sec += ns / 1000000000ull;
    w->deadline.tv_nsec += ns % 1000000000ull;
    if (w->deadline.tv_nsec >= 1000000000) { w->deadline.tv_sec++; w->deadline.tv_nsec -= 1000000000; }
    pthread_mutex_unlock(&wq_lock);
    return THREAD_WAITING;
}

static int m_thread_block(void *cont)
{
    struct waiter *w = me();
    int r;
    (void)cont;
    pthread_mutex_lock(&wq_lock);
    while (w->state == 1) {
        if (w->has_deadline) {
            if (pthread_cond_timedwait(&w->cv, &wq_lock, &w->deadline) == ETIMEDOUT && w->state == 1) {
                w->state = 2; w->result = THREAD_TIMED_OUT;
            }
        } else {
            pthread_cond_wait(&w->cv, &wq_lock);
        }
    }
    r = w->result;
    w->state = 0; w->event = NULL;
    pthread_mutex_unlock(&wq_lock);
    return r;
}

static unsigned wake_rr;
static int m_thread_wakeup_prim(event_t ev, int one, int result)
{
    int i, woke = 0;
    pthread_mutex_lock(&wq_lock);
    for (i = 0; i < nslots; i++) {
        int j = (int)((wake_rr + (unsigned)i) % (unsigned)nslots);   /* no favouritism */
        if (waiters[j].state == 1 && waiters[j].event == ev) {
            waiters[j].state = 2; waiters[j].result = result;
            pthread_cond_signal(&waiters[j].cv);
            woke++;
            if (one) break;
        }
    }
    wake_rr++;
    pthread_mutex_unlock(&wq_lock);
    return woke ? 0 : KERN_NOT_WAITING;
}

static pthread_mutex_t ul_mutex = PTHREAD_MUTEX_INITIALIZER;
static void m_lock(void *m) { (void)m; pthread_mutex_lock(&ul_mutex); }
static void m_unlock(void *m) { (void)m; pthread_mutex_unlock(&ul_mutex); }
static void *m_grp(const char *n, void *a) { (void)n; (void)a; return (void *)1; }
static void *m_mtx(void *g, void *a) { (void)g; (void)a; return (void *)2; }
static void *m_iomalloc(uint32_t sz) { void *p = malloc(sz); memset(p, 0xA5, sz); return p; }
static void m_noop(void) {}
static int m_proc_pid(proc_t p) { return (int)(uintptr_t)p; }
static void m_read_random(void *b, uint32_t n) { memset(b, 0x42, n); }

static struct a6k_state state;

static void setup(void)
{
    struct a6k_ksyms *k = (struct a6k_ksyms *)&a6k_ksyms;
    k->state = &state;
    k->copyin = m_copyin;
    k->copyout = m_copyout;
    k->proc_pid = m_proc_pid;
    k->assert_wait = m_assert_wait;
    k->assert_wait_timeout = m_assert_wait_timeout;
    k->thread_block = m_thread_block;
    k->thread_wakeup_prim = m_thread_wakeup_prim;
    /* the n78 kernel exports no preemption KPI: run with them NULL */
    k->disable_preemption = NULL;
    k->enable_preemption = NULL;
    (void)m_noop;
    k->IOMalloc = m_iomalloc;
    k->lck_grp_alloc_init = m_grp;
    k->lck_mtx_alloc_init = m_mtx;
    k->lck_mtx_lock = m_lock;
    k->lck_mtx_unlock = m_unlock;
    k->read_random = m_read_random;
}

/* ------------------------------------------------ userland side */
#define PROC ((proc_t)(uintptr_t)77)

static int ulock_wait(uint32_t op, uint32_t addr, uint32_t value, uint32_t timeout)
{
    uint32_t uap[5] = { op, addr, value, 0, timeout };
    int32_t rv = 0;
    int e = a6k_sys_ulock_wait(PROC, uap, &rv);
    if (op & ULF_NO_ERRNO) return rv;
    return e ? -e : rv;
}

static int ulock_wake(uint32_t op, uint32_t addr, uint32_t wake_value)
{
    uint32_t uap[4] = { op, addr, wake_value, 0 };
    int32_t rv = 0;
    int e = a6k_sys_ulock_wake(PROC, uap, &rv);
    if (op & ULF_NO_ERRNO) return rv;
    return e ? -e : rv;
}

static volatile int failures;
#define FAIL(...) do { printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; } while (0)

/* --- 1. Drepper mutex2 on UL_COMPARE_AND_WAIT --- */
static void m2_lock(uint32_t ua)
{
    uint32_t *p = uptr(ua), c = 0;
    if (__atomic_compare_exchange_n(p, &c, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    if (c != 2) c = __atomic_exchange_n(p, 2, __ATOMIC_ACQUIRE);
    while (c != 0) {
        int r = ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, ua, 2, 0);
        if (r < 0 && r != -EINTR && r != -EFAULT) FAIL("m2 wait returned %d", r);
        c = __atomic_exchange_n(p, 2, __ATOMIC_ACQUIRE);
    }
}
static void m2_unlock(uint32_t ua)
{
    uint32_t *p = uptr(ua);
    if (__atomic_fetch_sub(p, 1, __ATOMIC_RELEASE) != 1) {
        __atomic_store_n(p, 0, __ATOMIC_RELEASE);
        int r = ulock_wake(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, ua, 0);
        if (r < 0 && r != -ENOENT && r != -EINTR) FAIL("m2 wake returned %d", r);
    }
}

/* --- 2. os_unfair_lock clone (libplatform-126 algorithm) --- */
#define NOWAITERS 1u
static void ul_lock(uint32_t ua, uint32_t self)    /* self has NOWAITERS bit set */
{
    uint32_t *p = uptr(ua), cur = 0;
    if (__atomic_compare_exchange_n(p, &cur, self, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    uint32_t options = 0;
    for (;;) {
        cur = __atomic_load_n(p, __ATOMIC_RELAXED);
        if (cur == 0) {
            uint32_t newv = options ? (self & ~NOWAITERS) : self;
            if (__atomic_compare_exchange_n(p, &cur, newv, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            continue;
        }
        uint32_t waitv = cur & ~NOWAITERS;
        if (cur & NOWAITERS) {
            if (!__atomic_compare_exchange_n(p, &cur, waitv, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                continue;
        }
        int r = ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, ua, waitv, 0);
        if (r < 0) {
            if (r != -EINTR && r != -EFAULT) FAIL("unfair wait returned %d", r);
        } else if (r > 0) {
            options = 1;                /* other waiters remain: keep contended */
        } else {
            options = 0;
        }
    }
}
static void ul_unlock(uint32_t ua, uint32_t self)
{
    uint32_t *p = uptr(ua);
    uint32_t cur = __atomic_exchange_n(p, 0, __ATOMIC_RELEASE);
    if ((cur | NOWAITERS) != self) FAIL("unlock of lock not owned (%x vs %x)", cur, self);
    if (!(cur & NOWAITERS)) {
        int r = ulock_wake(UL_UNFAIR_LOCK | ULF_NO_ERRNO, ua, 0);
        if (r < 0 && r != -ENOENT && r != -EINTR) FAIL("unfair wake returned %d", r);
    }
}

#define NTHREADS 32
#define ITERS 40000
static long counter_a, counter_b;

static void *worker(void *arg)
{
    int id = (int)(intptr_t)arg, i;
    uint32_t self = ((uint32_t)(id + 1) << 8) | NOWAITERS;
    for (i = 0; i < ITERS; i++) {
        m2_lock(UADDR(0));
        { volatile int spin; for (spin = 0; spin < 50; spin++) ; }   /* widen the window */
        counter_a++;
        if ((i & 255) == 0) sched_yield();
        m2_unlock(UADDR(0));

        ul_lock(UADDR(16), self);
        counter_b++;
        if ((i & 511) == 0) usleep(1);
        ul_unlock(UADDR(16), self);
    }
    return NULL;
}

static void *watchdog(void *arg)
{
    (void)arg;
    sleep(120);
    printf("FAIL: watchdog fired - deadlock / lost wakeup\n");
    exit(2);
}

static unsigned free_entries(void)
{
    struct ulpool *pool = (struct ulpool *)state.ul_pool;
    unsigned n = 0;
    uint16_t i = pool->freehead;
    while (i) { n++; i = pool->ent[i].next; }
    return n;
}

int main(void)
{
    pthread_t t[NTHREADS], wd;
    int i, r;
    struct timespec a, b;

    setup();
    pthread_create(&wd, NULL, watchdog, NULL);

    /* --- error paths --- */
    if ((r = ulock_wait(UL_COMPARE_AND_WAIT, 0, 0, 0)) != -EINVAL) FAIL("null addr -> %d", r);
    if ((r = ulock_wait(UL_COMPARE_AND_WAIT, UADDR(1) + 1, 0, 0)) != -EINVAL) FAIL("misaligned -> %d", r);
    if ((r = ulock_wait(7, UADDR(1), 0, 0)) != -EINVAL) FAIL("bad opcode -> %d", r);
    if ((r = ulock_wait(UL_COMPARE_AND_WAIT | 0x400, UADDR(1), 0, 0)) != -EINVAL) FAIL("bad flags -> %d", r);
    if ((r = ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, 0x900000, 0, 0)) != -EFAULT) FAIL("efault -> %d", r);
    user_mem[1] = 5;
    if ((r = ulock_wait(UL_COMPARE_AND_WAIT, UADDR(1), 4, 0)) != 0) FAIL("value mismatch -> %d", r);
    if ((r = ulock_wake(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, UADDR(1), 0)) != -ENOENT) FAIL("wake nobody -> %d", r);
    clock_gettime(CLOCK_MONOTONIC, &a);
    if ((r = ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, UADDR(1), 5, 20000)) != -60 /* Darwin ETIMEDOUT */)
        FAIL("timeout -> %d", r);
    clock_gettime(CLOCK_MONOTONIC, &b);
    if ((b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec) < 15000000L) FAIL("timed out too early");
    if (free_entries() != UL_NENT - 1) FAIL("pool leak after error paths: %u", free_entries());

    /* --- stress --- */
    for (i = 0; i < NTHREADS; i++) pthread_create(&t[i], NULL, worker, (void *)(intptr_t)i);
    for (i = 0; i < NTHREADS; i++) pthread_join(t[i], NULL);
    if (counter_a != (long)NTHREADS * ITERS) FAIL("mutex2 counter %ld", counter_a);
    if (counter_b != (long)NTHREADS * ITERS) FAIL("unfair counter %ld", counter_b);
    if (free_entries() != UL_NENT - 1) FAIL("pool leak after stress: %u free", free_entries());

    printf("ulock: %d threads x %d iterations x 2 lock types; waits=%u wakes=%u; "
           "pool exhausted=%u; %d failures\n",
           NTHREADS, ITERS, state.sys_calls[0], state.sys_calls[1],
           state.ul_pool_exhausted, failures);
    return failures != 0;
}
