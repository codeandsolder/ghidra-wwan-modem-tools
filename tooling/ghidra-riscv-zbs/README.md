# Ghidra RISC-V P-code repairs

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
patch -d Ghidra/Processors/RISCV/data/languages -p0 < "$PATCH_DIR/riscv-rvc-zero.patch"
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
the patch. The separate compressed-destination repair fixes another defect exposed by
the Zbs implementation. Compressed writes to x0 used a constant-space
destination instead of a discarded temporary, causing malformed P-code
and a native crash in Funcdata::calcNZMask. The repair uses initialized
temporaries for compressed x0 destinations and routes c.lui through the
same destination handling. It does not modify firmware or disable
optimizer passes.

Affected Ghidra 12.2 inputs and original SHA-256:

- riscv.table.sinc: e6daf6670dd419a404d752b1fc7b4de3b021938dbe78e08dd9473269a6e21a63
- riscv.rvc.sinc: b01f8c3ed38005724c2d410701fbe5f64c7743f5a14dce228914ba3c7707df4b

Run VerifyRiscvCompressedZero.java using the same raw-binary setup with
fresh project names. Expected result: RVC_ZERO_PASS for each width,
18 instruction cases per width. The test checks discarded writes and
ordinary destinations for compressed add, load-immediate, shift, move
and upper-immediate operations, including negative immediates, and
rejects constant-space P-code outputs. All 15 targeted firmware functions
decompile after both repairs, including the five previously crashing
functions.
