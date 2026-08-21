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
 * The easy variants keep vpc in a register that a purely structural rule finds
 * immediately -- "the register indexing the load that feeds the dispatch,
 * bounds-checked against the length". Real virtualising protectors do not leave
 * it that exposed: the counter lives in memory, obfuscated, and is decoded on
 * each fetch and re-encoded after. Structure then shows a memory slot being
 * mangled, not an induction variable.
 *
 * This exists so the Phase 0 comparison is fair. If dataflow adds nothing over
 * structural heuristics, that should be demonstrated against a target that
 * defeats the structural heuristic, not one that does not.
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
#define VPC       vpc_get(&vpc_slot)
#define VPC_SET(v) vpc_put(&vpc_slot, (v))
#else
#define VPC       vpc
#define VPC_SET(v) (vpc = (v))
#endif

uint32_t run(const uint8_t *prog, size_t len)
{
    uint32_t vreg[VREGS];
    uint32_t acc = 0;
#if defined(VM_HARD)
    volatile uint32_t vpc_slot;
    vpc_put(&vpc_slot, 0);
#else
    size_t vpc = 0;
#endif

    memset(vreg, 0, sizeof(vreg));

    while (VPC < len) {
        size_t vpc = VPC;          /* decoded copy, live only within the step */
        uint8_t op = prog[vpc];

#if defined(VM_DISPATCH_INDIRECT)
        /* Computed-goto dispatch: no switch table for a decompiler to read. */
        static void *tbl[] = {
            &&h_halt, &&h_ldi, &&h_mov, &&h_add, &&h_mul,
            &&h_xor,  &&h_jnz, &&h_dec, &&h_out, &&h_nop,
        };
        if (op >= sizeof(tbl) / sizeof(tbl[0])) {
            break;
        }
        goto *tbl[op];

    h_halt: return acc;
    h_ldi:  vreg[prog[vpc + 1]] = imm32(&prog[vpc + 2]); vpc += 6; continue;
    h_mov:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]];   vpc += 3; continue;
    h_add:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]] + vreg[prog[vpc + 3]];
            vpc += 4; continue;
    h_mul:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]] * vreg[prog[vpc + 3]];
            vpc += 4; continue;
    h_xor:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]] ^ vreg[prog[vpc + 3]];
            vpc += 4; continue;
    h_jnz:  if (vreg[prog[vpc + 1]] != 0) { vpc = imm32(&prog[vpc + 2]); }
            else { vpc += 6; } continue;
    h_dec:  vreg[prog[vpc + 1]] -= 1; vpc += 2; continue;
    h_out:  acc = acc * 31u + vreg[prog[vpc + 1]]; vpc += 2; continue;
    h_nop:  vpc += 1; continue;
#else
        /* Switch dispatch: the common case, and the easier one to recover. */
        switch (op) {
        case OP_HALT: return acc;
        case OP_LDI:  vreg[prog[vpc + 1]] = imm32(&prog[vpc + 2]); VPC_SET(vpc + 6); break;
        case OP_MOV:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]];   VPC_SET(vpc + 3); break;
        case OP_ADD:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]] + vreg[prog[vpc + 3]];
                      VPC_SET(vpc + 4); break;
        case OP_MUL:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]] * vreg[prog[vpc + 3]];
                      VPC_SET(vpc + 4); break;
        case OP_XOR:  vreg[prog[vpc + 1]] = vreg[prog[vpc + 2]] ^ vreg[prog[vpc + 3]];
                      VPC_SET(vpc + 4); break;
        case OP_JNZ:  if (vreg[prog[vpc + 1]] != 0) { VPC_SET(imm32(&prog[vpc + 2])); }
                      else { VPC_SET(vpc + 6); } break;
        case OP_DEC:  vreg[prog[vpc + 1]] -= 1; VPC_SET(vpc + 2); break;
        case OP_OUT:  acc = acc * 31u + vreg[prog[vpc + 1]]; VPC_SET(vpc + 2); break;
        case OP_NOP:  VPC_SET(vpc + 1); break;
        default: return acc;
        }
#endif
    }
    return acc;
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
