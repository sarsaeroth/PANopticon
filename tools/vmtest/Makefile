# Static, because the analysis guest is Ubuntu 18.04 (glibc 2.27) while these
# are built on 26.04 (glibc 2.34+). Static also removes dynamic-loader and PLT
# noise from the traces, which is welcome.
CFLAGS  = -O1 -g -fno-inline -fno-stack-protector -no-pie -static
HARDCFLAGS = -O2 -g0 -fno-stack-protector -no-pie -static

TIGRESS_ENV = x86_64:Linux:Gcc:4.6

all: vm_switch vm_indirect vm_hard payload_plain

vm_switch: vm.c
	$(CC) $(CFLAGS) -o $@ $<

vm_indirect: vm.c
	$(CC) $(CFLAGS) -DVM_DISPATCH_INDIRECT -o $@ $<

# Built to be a fair target rather than a readable one: inlining on so the vPC
# codec is not a conveniently-named call, and symbols stripped.
vm_hard: vm.c
	$(CC) $(HARDCFLAGS) -DVM_HARD -o $@ $<
	strip $@

payload_plain: payload.c
	$(CC) $(CFLAGS) -o $@ $<

# Tigress target. Generated separately because it needs TIGRESS_HOME set;
# `make tigress` regenerates the C, then builds both variants.
tigress: payload_virt payload_virt_stripped

payload_virt.c: payload.c
	tigress --Environment=$(TIGRESS_ENV) --Transform=Virtualize \
	        --Functions=compute --out=$@ $<

payload_virt: payload_virt.c
	$(CC) $(CFLAGS) -o $@ $<

payload_virt_stripped: payload_virt.c
	$(CC) $(HARDCFLAGS) -o $@ $<
	strip $@

clean:
	rm -f vm_switch vm_indirect vm_hard payload_plain \
	      payload_virt payload_virt_stripped

.PHONY: all clean tigress
