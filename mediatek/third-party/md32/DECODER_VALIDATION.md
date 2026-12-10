# Independent MD32 decoder validation

The RAKE profile uses the vendor MS15E30-GNU decoder as a differential
oracle. SCQ16 has different encodings and must not be forced to match it.

The pinned executables are from the publicly distributed MediaTek BSP
in [mtk-watch/android_ccu_tool](https://github.com/mtk-watch/android_ccu_tool/tree/e4a5ae219d82502e7ad32d7d13caab6d1728b340).
No vendor binary is redistributed. SHA-256 verification is mandatory
in the comparison tool.

The [Ghidra-Rare MD32](https://github.com/aleph-void/AV-Ghidra-SLEIGH-MediaTek-MD32)
fork supplies useful independent reference material and validation ideas.
The [radare2 MD32 extension](https://github.com/radareorg/radare2-extras/tree/c27f81b50b4229ae439a859d6334b40333269453/md32)
was used as a separate oracle and to identify the vendor form-table layout.
No LGPL implementation code is incorporated into this Apache-derived
processor model.

## Reproduction

Build the Linux MediaTek package and provide the pinned vendor assembler
and objdump in a dedicated tools directory. Run from the repository root:

```sh
uv run --no-project python mediatek/ci/md32-decode-oracle.py \
  --ghidra /path/to/ghidra_12.2_PUBLIC \
  --extension mediatek/dist/mtk-mddb-tools-0.4.0-ghidra-12.2-linux64.zip \
  --java /path/to/java25/bin/java \
  --tools /path/to/vendor-binutils \
  --report /path/to/report --mode exhaustive --count 4096
```

Each word is decoded in an isolated ELF section at address zero by
vendor objdump. Ghidra parses the same bytes with a fresh RAKE context,
without requiring the following bytes to form a valid delayed instruction.
The comparison retains instruction lengths, validity and operand text;
only presentation differences are normalized. The exhaustive corpus covers
every possible initial halfword, deterministic random samples and all
154 full-width vendor forms with fixed-mask boundary and random operands.
It is not an exhaustive enumeration of all 32-bit words. Both-invalid
cases are counted separately from matching valid instructions.

The 100-case targeted fixture is independently matched before inclusion
in regular packaged Ghidra smoke tests. To investigate a discrepancy,
use `--recheck /path/to/report/differences.jsonl` rather than running the
entire corpus repeatedly. The report retains individual words and both
decodes. Any mismatch fails the tool unless `--report-only` is requested.

## USIP structural boundaries

The external radare2 packet decoder, compiled and executed separately,
agrees with 7,760 of 7,836 named MT8766 transfer candidates on source,
target and transfer type. The other 76 remain unresolved by that
comparison. This is cross-decoder evidence, not execution on silicon.

The recovered packet terminator and eight-halfword bound were checked
against function-start symbols in both resident images. Across 445,391
complete structural packets, 7,834 named transfer candidates start a
packet and two are interior words. Our symbol-correlated scanner now
removes such interior matches while retaining candidates in unknown
regions. It does not infer operation-slot ownership or create executable
code from the raw evidence.

The newer external SCQ16 profile did not match the MT6761/MT8766
SCQ16 vector encoding. It is not a replacement for the local profile.
