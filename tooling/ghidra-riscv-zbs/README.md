# Ghidra RISC-V Zbs P-code repair

Ghidra 12.2's RV32 bit-manipulation include recognizes the old draft names
`sbset`, `sbclr`, `sbinv` and `sbext` (plus immediate forms), but has
unimplemented P-code. This causes control flow truncation on ordinary
ratified Zbs instructions found in RTL8922A baseband MCU firmware.

The patch implements the eight ratified operations at the correct RV32/RV64
encoding widths. It is an offline analysis-tool patch, not a firmware patch.
It changes no firmware bytes. The affected Ghidra source is
`Ghidra/Processors/RISCV/data/languages/riscv.rv32b.sinc` (Ghidra, Apache-2.0).
The checked base file SHA-256 is
`5fb264ddd1a07d04c76e07e445e7c8de95d5377e8fb41051a6a5efbdcc7fab43`.

Apply only to an independent, non-hardlinked Ghidra installation. From
that installation's root, substitute an absolute path for PATCH_DIR:

```sh
patch -d Ghidra/Processors/RISCV/data/languages -p0 < "$PATCH_DIR/riscv-zbs.patch"
for name in riscv.ilp32d riscv.lp64d andestar_v5; do
    support/sleigh "Ghidra/Processors/RISCV/data/languages/$name.slaspec"
done
```

The test exercises each register/immediate instruction, zero/high/masked
bit indices, destination/source aliasing, writes to x0, and three input
values. Use a fresh scratch directory and run from the patched installation:

```sh
dd if=/dev/zero of="$SCRATCH/zeros.bin" bs=4096 count=1
for width in 32 64; do
    support/analyzeHeadless "$SCRATCH" "ZbsTest$width" \
        -import "$SCRATCH/zeros.bin" -loader BinaryLoader \
        -processor "RISCV:LE:$width:default" -noanalysis \
        -scriptPath "$PATCH_DIR" -postScript VerifyRiscvZbs.java
done
```

Expected per-width result: `ZBS_PASS RV32 instruction_cases=108 value_cases=324`
(or RV64). The regression was validated on all three available RTL8922A
BBMCU builds: no recovered instruction retains UNIMPLEMENTED P-code after
the patch. Native decompiler failures remain in certain large firmware
functions; register/firstpass simplification can still succeed, and no
claim is made that this patch fixes those unrelated optimizer failures.
