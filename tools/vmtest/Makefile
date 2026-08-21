CFLAGS = -O1 -g -fno-inline -fno-stack-protector -no-pie

all: vm_switch vm_indirect vm_hard

vm_switch: vm.c
	$(CC) $(CFLAGS) -o $@ $<

vm_indirect: vm.c
	$(CC) $(CFLAGS) -DVM_DISPATCH_INDIRECT -o $@ $<

# The hard variant is built to be a fair target rather than a readable one:
# inlining on, so the vPC codec does not appear as a conveniently-named call,
# and symbols stripped. -fno-inline on the easy variants is deliberate -- they
# exist to be legible.
vm_hard: vm.c
	$(CC) -O2 -g0 -fno-stack-protector -no-pie -DVM_HARD -o $@ $<
	strip $@

clean:
	rm -f vm_switch vm_indirect vm_hard

.PHONY: all clean
