# Static, because the analysis guest is Ubuntu 18.04 (glibc 2.27) while these
# are built on 26.04 (glibc 2.34+). Static also removes dynamic-loader and PLT
# noise from the traces, which is welcome.
CFLAGS  = -O1 -g -fno-inline -fno-stack-protector -no-pie -static
HARDCFLAGS = -O2 -g0 -fno-stack-protector -no-pie -static

TIGRESS_ENV = x86_64:Linux:Gcc:4.6

all: vm_switch vm_indirect vm_hard vm_hard_sym vm_antitaint payload_plain

vm_switch: vm.c
	$(CC) $(CFLAGS) -o $@ $<

vm_indirect: vm.c
	$(CC) $(CFLAGS) -DVM_DISPATCH_INDIRECT -o $@ $<

# Built to be a fair target rather than a readable one: inlining on so the vPC
# codec is not a conveniently-named call, and symbols stripped.
vm_hard: vm.c
	$(CC) $(HARDCFLAGS) -DVM_HARD -o $@ $<
	strip $@

# Identical codegen to vm_hard, symbols kept. vm_hard is the honest target;
# this is the one we derive label/sample addresses from, so the measurement is
# reproducible instead of depending on an ad-hoc build.
vm_hard_sym: vm.c
	$(CC) $(HARDCFLAGS) -DVM_HARD -o $@ $<

# vm_hard plus an implicit-flow copy on the vPC store path. Unstripped: taint
# needs no symbols, but we need them to know where to label and sample.
vm_antitaint: vm.c
	$(CC) $(HARDCFLAGS) -DVM_HARD -DVM_ANTITAINT -o $@ $<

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

# The two taint-experiment targets. Both are gitignored (generated), so these
# rules are the record of how they were produced -- without them the results in
# README.md cannot be reproduced from a clean checkout.
#
# NOTE: regenerating may shift addresses. tools/taintlab/taint_result.py
# hardcodes compute/dispatch/post_call and the constant offsets, so re-derive
# them with nm/objdump after any change to Tigress version or flags.
tigress-taint: v333 at_pc

# Control: Virtualize alone.
v333.c: payload.c
	tigress --Environment=$(TIGRESS_ENV) --Transform=Virtualize \
	        --Functions=compute --out=$@ $<

# Hardened: implicit-flow anti-taint on the payload's variables, THEN
# virtualisation. Order matters -- Virtualize runs last and swallows the
# anti-taint machinery into the bytecode, which is why the emitted C contains
# no counting loops and the bytecode array grows from 178 to 2514 bytes.
at_pc.c: payload.c
	tigress --Environment=$(TIGRESS_ENV) \
	        --Transform=InitImplicitFlow --Functions=main \
	        --Transform=AntiTaintAnalysis --Functions=compute \
	          --AntiTaintAnalysisKinds=vars \
	          --LocalVariables='compute:r0,r1,r2,acc' \
	          --AntiTaintAnalysisImplicitFlow='(single counter_int)' \
	        --Transform=Virtualize --Functions=compute \
	        --out=$@ $<

v333: v333.c
	$(CC) $(CFLAGS) -o $@ $<

at_pc: at_pc.c
	$(CC) $(CFLAGS) -o $@ $<

# AntiTaintAnalysis variants, one per implicit-flow primitive, WITHOUT
# Virtualize -- so the transform is measured on its own rather than composed
# with virtualisation as in at_pc. Inputs come from payload3.c's global seed[]
# so there is one labelable region in every variant.
#
# TIGRESS_ENV alone is not enough here: the timing kinds need InitEntropy, and
# nearly all of them need libc symbols that payload3.c declares by hand because
# CIL cannot parse glibc headers.
#
# -Wno-incompatible-pointer-types: gcc 14 rejects Tigress's qsort comparator.
ATFLAGS = $(CFLAGS) -Wno-incompatible-pointer-types -Wno-builtin-declaration-mismatch
ATKINDS = counter_int counter_float bitcopy_loop bitcopy_unrolled file_write

antitaint: at_none $(addprefix at_,$(ATKINDS))
	@python3 ../taintlab/symmap.py at_none $(addprefix at_,$(ATKINDS))

at_none: payload3.c
	$(CC) $(ATFLAGS) -o $@ $< -lm -lpthread

at_%.c: payload3.c
	tigress --Environment=$(TIGRESS_ENV) \
	        --Transform=InitEntropy --Functions=main \
	        --Transform=InitImplicitFlow --Functions=main \
	          --InitImplicitFlowKinds=$* --InitImplicitFlowHandlerCount=4 \
	        --Transform=AntiTaintAnalysis --Functions=compute \
	          --AntiTaintAnalysisKinds=vars \
	          --LocalVariables='compute:r0,r1,r2,acc' \
	          --AntiTaintAnalysisImplicitFlow='(single $*)' \
	        --out=$@ $< -lm -lpthread

at_%: at_%.c
	$(CC) $(ATFLAGS) -o $@ $< -lm -lpthread

# Channel inventory: one binary per implicit-flow laundering channel. These are
# hand-written rather than tool-generated on purpose -- the point is to
# enumerate the CHANNELS an obfuscator can use, so that detection and repair do
# not depend on recognising Tigress, VMProtect or anything else in particular.
LDCHANS = none count bitcopy table switch scaled bitserial bitkill file pipe

launder: $(addprefix ld_,$(LDCHANS))
	@python3 ../taintlab/symmap.py $(addprefix ld_,$(LDCHANS))

ld_%: launder.c
	$(CC) $(CFLAGS) -DLD_$(shell echo $* | tr a-z A-Z) -o $@ $<

# Same channels without the volatile barriers, to see which ones gcc folds back
# into a data move. docs/anti-taint.md: counter_int is undone this way while
# still paying full runtime cost, so fold-susceptibility is a property of the
# channel worth measuring separately from whether the channel works at all.
ldfold_%: launder.c
	$(CC) $(CFLAGS) -DLD_$(shell echo $* | tr a-z A-Z) -DLD_NO_VOLATILE -o $@ $<

clean:
	rm -f vm_switch vm_indirect vm_hard vm_hard_sym vm_antitaint payload_plain \
	      $(addprefix ld_,$(LDCHANS)) at_none \
	      payload_virt payload_virt_stripped

.PHONY: all clean tigress tigress-taint antitaint launder
