/* Prelude for angr-decompiled functions (written against Vanguard, applies to any angr output).
 *
 * The decompiler emits pseudo-C: correct in structure, but leaning on VEX
 * helpers and MSVC intrinsics that have no declaration, plus a few type names
 * that are angr's rather than C's. Measured over a 500-function sample, those
 * undeclared symbols alone account for most of the compile failures, so the
 * cheapest possible step toward "source you can actually build" is to declare
 * them rather than to touch the emitter.
 *
 * These bodies are stubs with the right SHAPE, not the right semantics. They
 * make a translation unit parse and link so the structure can be inspected and
 * diffed; a behaviourally equivalent build needs real implementations of
 * _ccall (VEX condition codes) and the port-I/O intrinsics.
 */
#ifndef VGDECOMP_PRELUDE_H
#define VGDECOMP_PRELUDE_H

typedef unsigned __int128 uint128_t;
/* angr lifts AVX/AVX-512 registers to these. No compiler has a 256- or 512-bit
 * integer, so model them as storage of the right size: enough for the recovered
 * code to declare and move them, not enough to do arithmetic on them. */
typedef struct { unsigned long long q[4]; } uint256_t;
typedef struct { unsigned long long q[8]; } uint512_t;
typedef void *           HANDLE;
typedef unsigned long long UIntPtr;
typedef char             Char;
typedef void *           Goto;

/* VEX helpers the decompiler leaves as calls. _ccall computes condition codes
 * from the lazy-flags triple; _INSERT is a bitfield splice. Both are variadic
 * here because the decompiler emits them with varying arity.
 *
 * WRITTEN OUT IN FULL, and not as `_ccall()`. An empty parameter list used to
 * mean "unspecified arguments"; in C23 it means "no parameters", and gcc 15
 * defaults to -std=gnu23. So the original declarations turned every call site
 * into `too many arguments to function '_ccall'; expected 0, have 5` -- 290
 * errors in a 65-function sample -- and the prelude had been quietly failing at
 * its one job since the compiler moved. Any compile-rate figure measured with
 * the old header under gcc >= 14 is understated. */
extern unsigned long long _ccall(...);
extern unsigned long long _INSERT(...);

/* Emitted where a block ends in an instruction angr could not lift. Their
 * presence marks a decompilation gap, so they are kept visible rather than
 * silently elided. */
/* The protector's indirect dispatch. angr emits `goto <expression>;`, which is
 * not C. Routing it through a declared, undefined helper keeps the computed
 * target in the source and lets the rest of the function be checked -- the same
 * bargain as the jumpkind stubs below. See tools/decomp/cgoto.py. */
extern void __computed_goto(unsigned long long);

/* Emitted where angr recovered a statement's shape but not its value -- it
 * prints a literal `...`. A translation unit containing this call is TYPE-
 * CORRECT, NOT RECOVERED: the value was never determined. See gapstub.py. */
extern unsigned long long __undecompiled(void);

extern void __unsupported_jumpkind_Ijk_NoDecode(void);
extern void __unsupported_jumpkind_Ijk_Privileged(void);
extern void __unsupported_jumpkind_Ijk_SigSEGV(void);
extern void __unsupported_jumpkind_Ijk_SigTRAP(void);
extern void __unsupported_jumpkind_Ijk_EmWarn(void);

/* MSVC intrinsics. */
extern void __debugbreak(void);
extern void __outbyte(unsigned short, unsigned char);
extern void __outword(unsigned short, unsigned short);
extern void __outdword(unsigned short, unsigned int);
extern unsigned char  __inbyte(unsigned short);
extern unsigned short __inword(unsigned short);
extern unsigned int   __indword(unsigned short);
extern unsigned long long __ROR__(...);   /* see the C23 note above */
extern unsigned long long __ROL__(...);   /* see the C23 note above */
extern int __CFADD__(...);   /* see the C23 note above */
extern unsigned long long atomic_exchange(...);   /* see the C23 note above */
extern long long syscall(...);   /* see the C23 note above */

#endif
