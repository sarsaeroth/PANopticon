/* SysV -> Windows x64 call thunk.
 *
 * The recovered image is mapped at its preferred base with every section
 * byte-for-byte, so the ORIGINAL machine code is present and callable. But it
 * expects the Microsoft convention -- arguments in rcx, rdx, r8, r9, with 32
 * bytes of shadow space reserved by the caller -- while a C call from Linux
 * puts them in rdi, rsi, rdx, rcx. Calling it directly silently passes the
 * wrong values in the wrong registers.
 *
 *   unsigned long long win64_call(void *fn, a0, a1, a2, a3);
 *      in  (SysV):  rdi=fn  rsi=a0  rdx=a1  rcx=a2  r8=a3
 *      out (MS)  :  rcx=a0  rdx=a1  r8=a2   r9=a3
 */
    .text
    .globl win64_call
    .type  win64_call, @function
win64_call:
    push %rbp
    mov  %rsp, %rbp
    mov  %rdi, %r10           /* fn */
    mov  %rcx, %rax           /* a2, before rcx is overwritten */
    mov  %r8,  %r11           /* a3, before r8 is overwritten */
    mov  %rsi, %rcx           /* a0 -> rcx */
                              /* a1 is already in rdx */
    mov  %rax, %r8            /* a2 -> r8  */
    mov  %r11, %r9            /* a3 -> r9  */
    sub  $32, %rsp            /* shadow space the callee may write */
    and  $-16, %rsp           /* MS ABI wants 16-byte alignment at the call */
    call *%r10
    mov  %rbp, %rsp
    pop  %rbp
    ret
    .size win64_call, .-win64_call
    .section .note.GNU-stack,"",@progbits

/* Windows x64 -> SysV trampoline.
 *
 * The other direction. A rebuilt function is compiled for Linux and takes its
 * arguments in rdi/rsi/rdx/rcx; the original program's call sites pass them in
 * rcx/rdx/r8/r9. To substitute recovered code INTO the original image, the
 * patched entry has to convert on the way in.
 *
 * The target is loaded into r11 by the patch stub before jumping here.
 */
    .globl win64_to_sysv
    .type  win64_to_sysv, @function
win64_to_sysv:
    push %rbp
    mov  %rsp, %rbp
    mov  %rcx, %rax           /* a0 */
    mov  %rdx, %r10           /* a1 -- save before rdx is overwritten */
    mov  %r9,  %rcx           /* a3 -> rcx */
    mov  %r8,  %rdx           /* a2 -> rdx */
    mov  %r10, %rsi           /* a1 -> rsi */
    mov  %rax, %rdi           /* a0 -> rdi */
    and  $-16, %rsp
    call *%r11
    mov  %rbp, %rsp
    pop  %rbp
    ret
    .size win64_to_sysv, .-win64_to_sysv
