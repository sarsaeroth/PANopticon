# Freestanding: no libc, no PIC, no red zone (we take #VMEXITs on this stack),
# and no SSE (we never enable it, and gcc will happily emit it otherwise).
CFLAGS  = -ffreestanding -fno-pic -fno-stack-protector -mno-red-zone \
          -mno-mmx -mno-sse -mno-sse2 -mcmodel=small -O1 -Wall -Wextra
LDFLAGS = -nostdlib -no-pie -T linker.ld

all: svmtest32.elf

# QEMU's multiboot loader insists on a 32-bit ELF container. The code is
# fixed-address at 1MiB, so the 64-bit image converts cleanly.
svmtest32.elf: svmtest.elf
	objcopy -O elf32-i386 $< $@

svmtest.elf: boot.o main.o linker.ld
	$(CC) $(LDFLAGS) -o $@ boot.o main.o -lgcc

boot.o: boot.S
	$(CC) $(CFLAGS) -c $< -o $@

main.o: main.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f *.o svmtest.elf svmtest32.elf

.PHONY: all clean
