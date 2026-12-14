/* SysV x86-64. Caller supplies a 16-byte-aligned top of stack.
 * Save the regular stack pointer in a callee-saved register.
 * No harness frame on the painted stack except the callback return address. */
.text
.globl lat_on_stack
.type lat_on_stack, @function
lat_on_stack:
    pushq %r12
    movq %rsp, %r12
    movq %rdi, %rsp
    movq %rdx, %rdi
    call *%rsi
    movq %r12, %rsp
    popq %r12
    ret
.size lat_on_stack, .-lat_on_stack

/* Check that the paint scan observes exactly 4096 bytes including the call. */
.globl lat_stack_probe
.type lat_stack_probe, @function
lat_stack_probe:
    subq $4088, %rsp
    movb $0, (%rsp)
    addq $4088, %rsp
    movl $1, %eax
    ret
.size lat_stack_probe, .-lat_stack_probe

.section .note.GNU-stack,"",@progbits
