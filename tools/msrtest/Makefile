# Freestanding 32-bit multiboot kernel: no libc, no PIC, no SSE.
CFLAGS  = -m32 -ffreestanding -fno-pic -fno-stack-protector -mno-sse -O1 -Wall
LDFLAGS = -m elf_i386 -T linker.ld

all: msrtest.elf

msrtest.elf: boot.o main.o linker.ld
	$(LD) $(LDFLAGS) --no-warn-rwx-segments -o $@ boot.o main.o

boot.o: boot.S
	$(CC) $(CFLAGS) -c $< -o $@

main.o: main.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f *.o msrtest.elf

.PHONY: all clean
