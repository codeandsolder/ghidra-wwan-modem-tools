# Extended arithmetic semantics

The scalar register and signed-16-bit-immediate forms of add/sub/addx/subx
now model 32-bit modular arithmetic and a logical carry/borrow condition.
Signed division uses signed quotient and remainder; unsigned division uses
unsigned quotient and remainder. Both return the quotient in a0l and the
remainder in a0h.

## Independent evidence

The MediaTek MS15E30-GNU compiler and C libraries are available in the
[Android CCU BSP at e4a5ae219d82502e7ad32d7d13caab6d1728b340](https://github.com/mtk-watch/android_ccu_tool/tree/e4a5ae219d82502e7ad32d7d13caab6d1728b340/md32ccu).
The compiler executable SHA-256 is
8ba468043b971168cfd25156a950c8b8a4315f5402d6b17e20ee5088a2daf2af.
The objdump executable SHA-256 is
ad768602af6c62049ae5338ce390bb4799e6f8c4a78488f64d58b14b4dc4ab04.

The compiler's named operand/result tables identify a one-bit AC condition:
addc/subc produce it, while addx/subx consume and produce it. Both register
and immediate forms have these dependencies. Architecture metadata names AC
independently of AN, AZ and AV.

Independently compiled original C functions, using
`ccmd32 -proc MS15E30-GNU -cmode -S -O arithmetic-probe.c`, establish
the following lowering (the arithmetic often occupies the two delay
instructions of a return):

| C operation | Low-word operation | High-word operation |
| --- | --- | --- |
| unsigned long long addition | add | addx |
| unsigned long long subtraction | sub | subx |
| increment | add #1 | addx #0 |
| decrement | add #-1 | addx #-1 |

Signed C division/remainder lower directly to sdiv followed by reading a0l
or a0h, respectively. Unsigned C operations similarly use udiv. The direct
C lowering establishes truncation toward zero for ordinary signed operands.
Vendor libc llabs and lldiv corroborate multiword carry/borrow behavior;
intervening branches and loads preserve the condition.

The generated machine-code snippets of these original C probes are included
in the packaged emulator fixture, with independent numeric expectations.

## Variable extension and rotation

The same compiler directly lowers the original C expression
`(x << (32 - n)) >> (32 - n)` (signed x) to register-controlled xtd.
For defined shift counts this is sign extension of the low n bits,
including identity at n=32. The compiler also lowers signed char/short
casts to xtd16 with widths 8/16. The vendor assembler accepts immediate
width 0 but rejects width 32, so immediate zero is decoded with an opaque
result rather than incorrectly assuming that it encodes 32. Register
widths outside 1..32 are likewise opaque.

The vendor builtins __builtin_md32_rol and __builtin_md32_ror fold constants
as well as lowering variable operands directly to rol/ror. For example,
the compiler produces these constants from source 0x81234567:

| Operation | Count | Folded result |
| --- | ---: | --- |
| rol | 1 | 0x02468acf |
| rol | 32 | 0x81234567 |
| ror | 33 | 0xc091a2b3 |
| rol | -1 | 0xc091a2b3 |

Thus rotates use the low five count bits, unlike the bit-set, clear,
toggle, and test builtins whose constant-folded results for index 32,
33 or -1 leave the source unchanged (test returns zero). This corroborates
the existing non-wrapping bit-operation model.

The compiler's MS15E30-GNU instruction-form tables identify srx as a
result of the ordinary compact add16, full-width add/sub, xtd, rol/ror,
and logical operations. The specialized carry-producing addc/subc
compiler forms select only full-width instructions. A full-SR compiler
clobber does not establish the numeric value or preservation of individual
flags; in particular this is not sufficient to assign a physical AC bit or
conclude that compact add/sub can start a carry chain.

## Field operations and packed extrema

The MS15E30-GNU compiler (silicon revision 3.0) folds the public
`md32_fxtu`, `md32_fxts` and `md32_fup` intrinsics. A matrix of all
32 widths and 32 positions, with three input pairs for each operation
(9,216 original constant-expression functions), confirmed the following:

- Valid unsigned extraction returns the selected low-order field;
  signed extraction sign-extends that field.
- Width zero returns zero for unsigned extraction. Signed extraction
  returns the sign extension of the bit just below the position, or zero
  at position zero.
- If width plus position exceeds 32, extraction returns zero and
  insertion preserves the original destination.
- Otherwise insertion replaces exactly the selected bits with the low
  bits of the source; width zero preserves the destination. The immediate
  form uses its unsigned eight-bit source.

Compiler lowering of variable operands to the actual instructions, including
the eight-bit immediate FUP, confirms the operand order. These boundary
rules are applied to the vendor-compatible RAKE profile; the separate SCQ16
field encoding retains its previously recovered behavior.

The `md32_maxd` and `md32_mind` intrinsics fold each signed 16-bit lane
independently: for inputs 0x80007fff and 0x7fff8000, the extrema are
0x7fff7fff and 0x80008000 respectively. Variable inputs lower to
maxd16/mind16, including paired returns. Full-width and compact forms
snapshot both operands before writing either lane, so an aliased
destination cannot corrupt the upper lane. Scalar results are modeled;
condition-code effects remain open.

The full-width OSL computes `a | (b << n)`. All 32 encoded shifts with
four distinct operand pairs (128 compiler-folded cases) agree; ordinary C
shifted-OR expressions also lower directly to OSL. The MS15E30-GNU
compiler form tables distinguish OSL16 (first input tied to the
destination, second independent restricted register and unsigned four-bit
immediate) from OSL32 (three independent operands and five-bit immediate).
Specifically, `osl_0_opnds` contains `rl32_opnd_1`, `rl32_opnd` and
`uimm4_opnd`, with `rl32_opnd` as its register result. The assembly
template is `osl16 %r1,%r2,%r3`. Therefore the compact RAKE form models
`destination |= source << count`. The assembler verifies the compact
and paired encodings; the compiler's ordinary C probes still select the
full-width form. The SCQ16 compact form remains unimplemented.

## Scalar control and memory dataflow

CLB now uses a scalar leading-zero count after conditional sign inversion,
preserving the inherited count of contiguous sign bits including the sign
bit. The previous implementation branched directly to the next instruction,
which skipped hardware-loop endpoint bookkeeping. A packaged regression
reproduced premature exit after the first iteration before the fix. Tests
exercise every leading-run length and both signs in both profiles.

Original pointer-increment C probes compile to all five compact
post-modified load forms (signed/unsigned byte, signed/unsigned halfword,
and word). Large displacements compile to full-width post-modified
word loads and byte/halfword/word stores. Distinct destination/base
registers receive the loaded value and the incremented original base.
The same input and destination register is accepted by the assembler,
but the writeback priority is not established by the compiler probes.
Both full-width and compact loads explicitly identify this encoding by
register index, snapshot the original address, and retain the loaded
value and prospective updated address through `post_load_alias_unknown`.
This avoids the previous incorrect loaded-value-plus-displacement
calculation. Tests cover both profiles, both instruction widths, negative
and positive displacements, memory preservation on load, narrow stores,
source/base aliasing on stores, and paired issue.

The vendor compiler names the RL instruction `readlink`: its input table
contains an address register and memory dependency, and its result table
contains a register and memory dependency. Original C load/save probes
produce `rl r1,(r3)` followed by a use of r1. The RAKE implementation
preserves the address and result through an opaque `linked_read_unknown`
operation, rather than inventing reservation or memory-ordering semantics.

The corresponding CW compiler operation (`constore`) describes an
address, a value and memory dependency as inputs, and a register and
memory dependency as results. The assembly template omits the result:
`cw %r2,(%r1)`. The compiler emitted contradictory result-register
usage: an original retry loop tests the explicit value register, while
a direct return/add probe uses r1 without moving the value-register
result. Neither establishes the physical status destination or success
polarity. CW remains explicitly unimplemented.

Rounding probes with `md32_rnds` and `md32_rndu` emitted instructions
even for constant inputs and controls (including zero, 31, 32 and
negative values), so the compiler does not provide a numerical
constant-folding oracle for those operations. Their signedness and
operands are retained in the existing opaque operations; the packed
control interpretation, ties and saturation are unresolved.

## Remaining hardware-specific uncertainties

AC is modeled as a separate normalized logical condition: carry for addition
and borrow for subtraction. The physical bit mapping of AC in the full SR
register, polarity across mixed add/sub chains, and interactions with explicit
SR writes or interrupt-state restoration have not been independently recovered.
The ordinary compact and paired arithmetic forms are unchanged; the
compiler's broad SR clobber metadata does not establish their individual
condition side effects. Other status-producing instructions, including
logical, extension and rotate operations, currently model only the
scalar result.

Division by zero and signed INT_MIN / -1 are routed to an opaque
division_exception_unknown operation with dividend, divisor, and signedness,
rather than inventing a saturated result, trap, or flag update. The vendor
simulator launchers in this BSP reference executables not included in the
public distribution. No silicon execution is claimed.

The regression covers boundary operands, negative immediates, aliased
destinations, multiword overflow and borrow, vendor-generated delayed-return
chains, signed/unsigned quotient and remainder, exceptional userop dispatch, all defined sign-extension widths, and rotations
across negative, zero and oversized counts with aliased destinations.
