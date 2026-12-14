/* Multiboot entry, flat GDT, IDT stubs for #GP (13) and the timer (0x40). */
    .section .multiboot
    .align 4
    .long 0x1BADB002
    .long 0
    .long -(0x1BADB002)

    .section .text
    .globl _start
_start:
    cli
    lgdt gdt_desc
    ljmp $0x08, $1f
1:  mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov %ax, %fs
    mov %ax, %gs
    mov $stack_top, %esp
    call main
2:  cli
    hlt
    jmp 2b

/* #GP: count it, skip the 2-byte RDMSR/WRMSR that faulted. */
    .globl gp_stub
gp_stub:
    popl gp_err
    pushl %eax
    movl 4(%esp), %eax
    movl %eax, gp_eip
    popl %eax
    incl gp_count
    addl $2, (%esp)
    iret

    .globl timer_stub
timer_stub:
    incl timer_count
    movl $0, 0xfee000b0
    iret

    .section .data
    .align 8
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
gdt_desc:
    .word gdt_desc - gdt - 1
    .long gdt

    .section .bss
    .align 16
    .space 16384
stack_top:
