/*
 * A minimal virtualised program, with ground truth we control by construction.
 *
 * Phase 0 asks whether taint answers devirtualisation questions -- specifically
 * "which native value is the virtual PC" and "which handler touches which
 * virtual register". Those are checkable only if we already know the answers,
 * which is why the first target is written rather than found. If dataflow
 * cannot recover the vPC from 200 lines we designed, it will not recover it
 * from Tigress or VMProtect.
 *
 * GROUND TRUTH (the answers a devirtualiser should produce):
 *
 *   virtual PC        `vpc` in run() -- the induction variable indexing prog[]
 *   bytecode          `prog[]`, the argument to run(); this is what gets tainted
 *   virtual registers `vreg[VREGS]` in run()
 *   dispatch          switch on prog[vpc] (VM_DISPATCH_SWITCH) or an indirect
 *                     computed goto (VM_DISPATCH_INDIRECT) -- selected at build
 *                     time, because dispatch style is the main structural
 *                     variable in the devirtualisation literature
 *   handlers          OP_* below; each reads/writes a documented vreg set
 *
 * Deliberately NOT obfuscated beyond virtualisation: no packing, no encrypted
 * sections, no anti-debug. Adding those would confound the one question being
 * asked.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define VREGS 8

/* opcode          operands              effect                     */
enum {
    OP_HALT = 0, /*  -                    stop                       */
    OP_LDI,      /*  r, imm32             vreg[r] = imm              */
    OP_MOV,      /*  rd, rs               vreg[rd] = vreg[rs]        */
    OP_ADD,      /*  rd, ra, rb           vreg[rd] = ra + rb         */
    OP_MUL,      /*  rd, ra, rb           vreg[rd] = ra * rb         */
    OP_XOR,      /*  rd, ra, rb           vreg[rd] = ra ^ rb         */
    OP_JNZ,      /*  r, target            if vreg[r] != 0 vpc=target */
    OP_DEC,      /*  r                    vreg[r] -= 1               */
    OP_OUT,      /*  r                    accumulate vreg[r]         */
    OP_NOP,      /*  -                    (padding, to add handlers) */
};

/* Reads a 32-bit little-endian immediate out of the bytecode stream. */
static uint32_t imm32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * The interpreter. `vpc` is the virtual program counter -- the value a
 * devirtualiser has to identify. It is an ordinary local with no distinguishing
 * name at the machine level; the only thing marking it out is its dataflow
 * relationship to prog[].
 */
#if defined(VM_HARD)
/*
 * VM_HARD: the vPC is never held in a register in the clear.
 *
 * The easy variants keep it in a register that a purely structural rule finds
 * immediately -- "the register indexing the load that feeds the dispatch,
 * bounds-checked against the length". Real virtualising protectors do not leave
 * it that exposed: the counter lives in memory, obfuscated, decoded on each
 * fetch and re-encoded after. Structure then shows a memory slot being mangled,
 * not an induction variable.
 */
#define VPC_KEY 0x5bf03a91u
static inline size_t vpc_get(volatile uint32_t *slot)
{
    return (size_t)((*slot ^ VPC_KEY) - 0x1234u);
}
static inline void vpc_put(volatile uint32_t *slot, size_t v)
{
    *slot = ((uint32_t)v + 0x1234u) ^ VPC_KEY;
}
/*
 * VM_ANTITAINT adds an implicit-flow copy on the store path, mirroring
 * Tigress's counter_int primitive: the value is moved by counting, so the
 * destination has a *control* dependency on the source and no data dependency.
 * Semantically out == v; for taint, nothing flows.
 *
 * This exists to attack the result reported in README.md. The vPC there became
 * tainted because a virtual branch takes its target from the bytecode. If that
 * assignment is routed through a counting copy, standard taint should lose it,
 * and the untainted->tainted transition should not happen.
 *
 * volatile on both locals, because `while (i < v) { out++; i++; }` is exactly
 * the kind of loop a compiler folds to `out = v` -- which would silently
 * reintroduce the data dependency and make the experiment a no-op. The
 * generated code is checked for a real loop.
 */
static inline uint32_t implicit_copy(uint32_t v)
{
    volatile uint32_t out = 0;
    volatile uint32_t i = 0;
    while (i < v) {
        out = out + 1;
        i = i + 1;
    }
    return out;
}

#define VPC_STATE  volatile uint32_t vpc_state
#define VPC_INIT() vpc_put(&vpc_state, 0)
#define VPC_GET()  vpc_get(&vpc_state)
#if defined(VM_ANTITAINT)
#define VPC_SET(v) vpc_put(&vpc_state, implicit_copy((uint32_t)(v)))
#else
#define VPC_SET(v) vpc_put(&vpc_state, (v))
#endif
#else
#define VPC_STATE  size_t vpc_state
#define VPC_INIT() (vpc_state = 0)
#define VPC_GET()  (vpc_state)
#define VPC_SET(v) (vpc_state = (v))
#endif

/*
 * The interpreter. The virtual program counter is what a devirtualiser has to
 * identify: an ordinary value with no distinguishing name at the machine level,
 * marked out only by its dataflow relationship to prog[].
 *
 * `pc` below is the decoded counter for the current step. It is deliberately
 * NOT named vpc: an earlier revision called it that while VPC_GET() expanded to
 * the enclosing `vpc`, producing `size_t vpc = vpc;` -- self-initialisation,
 * undefined behaviour. It happened to produce the right answer until -static
 * changed code generation, and was caught only because all targets are required
 * to agree on 0x59d4c3ff.
 */
uint32_t run(const uint8_t *prog, size_t len)
{
    uint32_t vreg[VREGS];
    uint32_t acc = 0;
    VPC_STATE;

    VPC_INIT();
    memset(vreg, 0, sizeof(vreg));

    for (;;) {
        size_t pc = VPC_GET();
        uint8_t op;

        if (pc >= len) {
            return acc;
        }
        op = prog[pc];

#if defined(VM_DISPATCH_INDIRECT)
        /* Computed-goto dispatch: no switch table for a decompiler to read. */
        static void *tbl[] = {
            &&h_halt, &&h_ldi, &&h_mov, &&h_add, &&h_mul,
            &&h_xor,  &&h_jnz, &&h_dec, &&h_out, &&h_nop,
        };
        if (op >= sizeof(tbl) / sizeof(tbl[0])) {
            return acc;
        }
        goto *tbl[op];

    h_halt: return acc;
    h_ldi:  vreg[prog[pc + 1]] = imm32(&prog[pc + 2]); VPC_SET(pc + 6); continue;
    h_mov:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]];   VPC_SET(pc + 3); continue;
    h_add:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]] + vreg[prog[pc + 3]];
            VPC_SET(pc + 4); continue;
    h_mul:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]] * vreg[prog[pc + 3]];
            VPC_SET(pc + 4); continue;
    h_xor:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]] ^ vreg[prog[pc + 3]];
            VPC_SET(pc + 4); continue;
    h_jnz:  if (vreg[prog[pc + 1]] != 0) { VPC_SET(imm32(&prog[pc + 2])); }
            else { VPC_SET(pc + 6); } continue;
    h_dec:  vreg[prog[pc + 1]] -= 1; VPC_SET(pc + 2); continue;
    h_out:  acc = acc * 31u + vreg[prog[pc + 1]]; VPC_SET(pc + 2); continue;
    h_nop:  VPC_SET(pc + 1); continue;
#else
        /* Switch dispatch: the common case, and the easier one to recover. */
        switch (op) {
        case OP_HALT: return acc;
        case OP_LDI:  vreg[prog[pc + 1]] = imm32(&prog[pc + 2]); VPC_SET(pc + 6); break;
        case OP_MOV:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]];   VPC_SET(pc + 3); break;
        case OP_ADD:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]] + vreg[prog[pc + 3]];
                      VPC_SET(pc + 4); break;
        case OP_MUL:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]] * vreg[prog[pc + 3]];
                      VPC_SET(pc + 4); break;
        case OP_XOR:  vreg[prog[pc + 1]] = vreg[prog[pc + 2]] ^ vreg[prog[pc + 3]];
                      VPC_SET(pc + 4); break;
        case OP_JNZ:  if (vreg[prog[pc + 1]] != 0) { VPC_SET(imm32(&prog[pc + 2])); }
                      else { VPC_SET(pc + 6); } break;
        case OP_DEC:  vreg[prog[pc + 1]] -= 1; VPC_SET(pc + 2); break;
        case OP_OUT:  acc = acc * 31u + vreg[prog[pc + 1]]; VPC_SET(pc + 2); break;
        case OP_NOP:  VPC_SET(pc + 1); break;
        default: return acc;
        }
#endif
    }
}

/*
 * Payload: a counted loop that folds a value, so the result depends on every
 * iteration and a wrong devirtualisation produces a wrong number.
 *
 *   r0 = 7; r1 = 5; r2 = 10 (counter)
 *   do { r0 = r0*r1 ^ r2; out r0; r2-- } while (r2)
 *   halt
 */
static const uint8_t program[] = {
    OP_LDI, 0, 0x07,0,0,0,
    OP_LDI, 1, 0x05,0,0,0,
    OP_LDI, 2, 0x0a,0,0,0,
    /* loop @18 */
    OP_MUL, 0, 0, 1,
    OP_XOR, 0, 0, 2,
    OP_OUT, 0,
    OP_DEC, 2,
    OP_JNZ, 2, 18,0,0,0,
    OP_HALT,
};

int main(void)
{
    uint32_t r = run(program, sizeof(program));
    printf("result=0x%08x\n", r);
    return 0;
}
