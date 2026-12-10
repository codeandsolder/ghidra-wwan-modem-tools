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

## Remaining hardware-specific uncertainties

AC is modeled as a separate normalized logical condition: carry for addition
and borrow for subtraction. The physical bit mapping of AC in the full SR
register, polarity across mixed add/sub chains, and interactions with explicit
SR writes or interrupt-state restoration have not been independently recovered.
The ordinary compact and paired arithmetic forms are unchanged; their
condition side effects are not established by the compiler's full-width
carry-producing forms.

Division by zero and signed INT_MIN / -1 are routed to an opaque
division_exception_unknown operation with dividend, divisor, and signedness,
rather than inventing a saturated result, trap, or flag update. The vendor
simulator launchers in this BSP reference executables not included in the
public distribution. No silicon execution is claimed.

The regression covers boundary operands, negative immediates, aliased
destinations, multiword overflow and borrow, vendor-generated delayed-return
chains, signed/unsigned quotient and remainder, and exceptional userop dispatch.
