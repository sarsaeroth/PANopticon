/*
 * Multiboot entry -> long mode -> kmain().
 *
 * QEMU's -kernel path enters a multiboot image in 32-bit protected mode with
 * paging off, so everything below is the standard climb into long mode: build
 * identity page tables, enable PAE + LME, turn on paging, load a 64-bit GDT.
 * Nothing here is SVM-specific; the interesting part is in main.c.
 */
    .set MB_MAGIC,  0x1BADB002
    .set MB_FLAGS,  0x0
    .set MB_CHECK,  -(MB_MAGIC + MB_FLAGS)

    .section .multiboot, "a"
    .align 4
    .long MB_MAGIC
    .long MB_FLAGS
    .long MB_CHECK

    .section .bss, "aw", @nobits
    .align 4096
pml4:   .skip 4096
pdpt:   .skip 4096
pd:     .skip 4096          /* 512 * 2MiB = 1GiB identity map */
    .align 16
    .skip 16384
stack_top:

    .section .text
    .code32
    .globl _start
_start:
    cli
    movl $stack_top, %esp

    /* Identity-map the first 1 GiB with 2 MiB pages. */
    movl $pdpt, %eax
    orl  $0x3, %eax                 /* P | RW */
    movl %eax, pml4

    movl $pd, %eax
    orl  $0x3, %eax
    movl %eax, pdpt

    xorl %ecx, %ecx
1:  movl %ecx, %eax
    shll $21, %eax                  /* index * 2MiB */
    orl  $0x83, %eax                /* P | RW | PS */
    movl %eax, pd(,%ecx,8)
    movl $0, pd+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jb 1b

    /* CR4.PAE */
    movl %cr4, %eax
    orl  $(1 << 5), %eax
    movl %eax, %cr4

    movl $pml4, %eax
    movl %eax, %cr3

    /* EFER.LME | EFER.NXE */
    movl $0xC0000080, %ecx
    rdmsr
    orl  $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* CR0.PG | CR0.PE */
    movl %cr0, %eax
    orl  $((1 << 31) | (1 << 0)), %eax
    movl %eax, %cr0

    lgdt gdt64_ptr
    ljmp $0x08, $long_entry

    .code64
long_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    movq $stack_top, %rsp
    call kmain
2:  hlt
    jmp 2b

    .section .rodata
    .align 16
gdt64:
    .quad 0
    .quad 0x00AF9A000000FFFF        /* 0x08: 64-bit code, DPL0 */
    .quad 0x00CF92000000FFFF        /* 0x10: data */
gdt64_end:
gdt64_ptr:
    .word gdt64_end - gdt64 - 1
    .quad gdt64
