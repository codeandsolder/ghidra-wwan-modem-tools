# microMIPS system-instruction analysis fixes

This patch targets the Ghidra MIPS language source
`Ghidra/Processors/MIPS/data/languages/mipsmicro.sinc`.
The original source SHA-256, verified in Ghidra 12.1.2 DEV and 12.2 PUBLIC, is
`16ded40b6a54e516f399895090f0cde5cd2cb61c0575186e436412bee888e507`.

Apply only to a separate, independently writable Ghidra installation, not
a shared system installation. From the repository root:

```sh
patch -d "$GHIDRA/Ghidra/Processors/MIPS/data/languages" -p0 \
    < tooling/ghidra-micromips/micromips-system-operands.patch
for spec in mips32le mips32be mips64le mips64be mips32R6le mips32R6be; do
    "$GHIDRA/support/sleigh" \
      "$GHIDRA/Ghidra/Processors/MIPS/data/languages/$spec.slaspec"
done
```

The patch fixes missing selector exports in CP0, SYNC and BC2 operations,
CP0 register-number operands, transfer widths, writes to GPR zero,
DI/EI prior-status results and status changes, and exception/debug return
control flow. CP0 and LL reservation hardware side effects remain explicit
userops, not a complete hardware emulator.

Regression checks use an independently implemented mock CP0 behind these
userops and assert architectural state and branch destinations. Use a fresh
scratch directory and absolute paths:

```sh
mkdir -p "$SCRATCH"
dd if=/dev/zero of="$SCRATCH/zeros.bin" bs=4096 count=1
for endian in LE BE; do
  for width in 32 64; do
    "$GHIDRA/support/analyzeHeadless" "$SCRATCH" "test-$endian-$width" \
      -import "$SCRATCH/zeros.bin" -processor "MIPS:$endian:$width:micro" \
      -noanalysis -scriptPath "$PWD/tooling/ghidra-micromips" \
      -postScript VerifyMicroMipsSystemOperands.java
  done
done
```

Expected results: 101 cases per 32-bit configuration, 137 per 64-bit
configuration (476 total). Both R6 language specs also compile.

## Retained procedure descriptors

For stripped linked MIPS ELFs, use the packaged
`RecoverMipsElfProcedures.java` as a pre-analysis script. It uses .pdr
entries to establish procedure starts and ISA mode before ordinary flow
analysis, rejects invalid and ambiguous records, and does not erase
conflicting existing disassembly. It does not interpret frame masks
or invent function names. It is independent of the SLEIGH patch.

Run the mixed-mode fixture against an unmodified or patched Ghidra:

```sh
java core/src/test/java/mtk_mddb/core/MipsPdrFixture.java "$SCRATCH/mixed.elf"
"$GHIDRA/support/analyzeHeadless" "$SCRATCH" pdr-fixture \
  -import "$SCRATCH/mixed.elf" -noanalysis \
  -scriptPath "$PWD/mediatek/ghidra_scripts;$PWD/mediatek/ci/ghidra_scripts" \
  -preScript RecoverMipsElfProcedures.java \
  -postScript VerifyMipsElfProcedures.java
```

The fixture contains two microMIPS routines and one conventional MIPS
routine, a duplicate, an invalid frame register, an unmapped address and
conflicting mode records. Expect MIPS_PDR_FIXTURE_PASS.

Validated on a stock PowerVR microAptiv AP firmware image: all 263 .pdr
entries recovered, including the formerly misdecoded function at
0xc0015bbc. No proprietary firmware is included.
