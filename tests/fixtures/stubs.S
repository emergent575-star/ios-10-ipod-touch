/* libsyscall SYS.h DO_SYSCALL shapes, ARM mode, plus a Thumb movw stub */
.syntax unified
.text
.arm
.align 2
.globl ___ulock_wait
___ulock_wait:            /* 515 = 0x203: mov #0x200 ; orr #3 */
    mov   r12, #0x200
    orr   r12, r12, #3
    svc   #0x80
    bxcc  lr
    b     _cerror
.globl ___ulock_wake
___ulock_wake:            /* 516 = 0x204: single rotated mov */
    mov   r12, #516
    svc   #0x80
    bxcc  lr
    b     _cerror
.globl _getentropy
_getentropy:              /* 500 */
    mov   r12, #500
    svc   #0x80
    bxcc  lr
    b     _cerror
.globl ___abort_with_payload
___abort_with_payload:    /* 521 = 0x209 */
    mov   r12, #0x200
    orr   r12, r12, #9
    svc   #0x80
    bxcc  lr
    b     _cerror
.globl _write
_write:                   /* 4: must be left alone */
    mov   r12, #4
    svc   #0x80
    bxcc  lr
    b     _cerror
.globl ___kdebug_typefilter
___kdebug_typefilter:     /* 177 */
    mov   r12, #177
    svc   #0x80
    bx    lr
.globl _cerror
_cerror:
    bx    lr
.thumb
.thumb_func ___terminate_with_payload
.globl ___terminate_with_payload
___terminate_with_payload:   /* 520 via Thumb movw */
    movw  r12, #520
    svc   #0x80
    bx    lr
