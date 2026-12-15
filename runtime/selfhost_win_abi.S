/* Windows x64 -> Judecca. The callback uses SysV integer registers, R12
 * context and two result registers. Keep Microsoft's extra nonvolatiles.
 */
    .text
    .globl selfhost_win_call
    .seh_proc selfhost_win_call
selfhost_win_call:
    pushq %rdi
    .seh_pushreg %rdi
    pushq %rsi
    .seh_pushreg %rsi
    pushq %r12
    .seh_pushreg %r12
    pushq %r13
    .seh_pushreg %r13
    subq $168, %rsp
    .seh_stackalloc 168
    .irp reg,6,7,8,9,10,11,12,13,14,15
    movaps %xmm\reg, (\reg-6)*16(%rsp)
    .seh_savexmm %xmm\reg, (\reg-6)*16
    .endr
    .seh_endprologue

    movq %rcx, %r13
    movq %rdx, %r10
    movq %r8, %r12
    movq 0(%r9), %rdi
    movq 8(%r9), %rsi
    movq 16(%r9), %rdx
    movq 24(%r9), %rcx
    call *%r10
    movq %rax, 0(%r13)
    movq %rdx, 8(%r13)

    .irp reg,6,7,8,9,10,11,12,13,14,15
    movaps (\reg-6)*16(%rsp), %xmm\reg
    .endr
    addq $168, %rsp
    popq %r13
    popq %r12
    popq %rsi
    popq %rdi
    ret
    .seh_endproc
