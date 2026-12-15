    .text
    .globl abi_test_entry
    .seh_proc abi_test_entry
abi_test_entry:
    pushq %rbx
    .seh_pushreg %rbx
    .seh_endprologue
    leaq (%rsi,%rdx), %rbx
    addq %rcx, %rbx
    movq %rdi, %rsi
    movq %r12, %rdi
    call judecca_native_bytes_new
    movq %rbx, %rdx
    pxor %xmm6, %xmm6
    popq %rbx
    ret
    .seh_endproc
