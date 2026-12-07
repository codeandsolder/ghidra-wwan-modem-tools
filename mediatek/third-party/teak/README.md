Vendored Teak processor specification and generator from
https://github.com/aleph-void/AV-Ghidra-SLEIGH-CEVA-TeakLite
at 32d05a51a3e4a3bda7f2a642eafc4a3d7b794fba. Original MIT
licenses and upstream credits are retained. The generated SLEIGH files are
in ../../data/languages. To regenerate from the pinned encoding table:
`uv run --no-project python -B tools/gen_teak.py ../../data/languages`
(from this directory).
The MediaTek-specific language ID and processor spec avoid the Nintendo
default symbols, RAM/MMIO layout, and language-ID collision. The encoding table is retained; MediaTek-specific arithmetic and flow
semantics are refined below. The exact core variant, ABI and hardware
register semantics remain provisional. The upstream block
repeat limitation also applies here.

MediaTek adaptation: delayed return instructions now execute two fetched words
before transferring control (RETD, RETID, RETIDC). This is supported by the
OakDSPCore instruction manual and by MT6761 return-slot stores and arithmetic.
Both one two-word and two single-word forms are tested in packaged Ghidra.
Other interrupt/context-switch semantics remain provisional.


Accumulator-width adaptation: MT6761 navigation decoding sign-extends packed
4-bit soft symbols using +28/-32 and +1/+31/-32 shifts. These sequences
produce independent signed nibbles with 36-bit Oak arithmetic, not the
original 40-bit Nintendo model. The same shift idiom is present in all 19
distinct surveyed images with corroborated resident navigation-decoder calls.
Use a 36-bit accumulator in a sign-extended five-byte Ghidra container.
ALU carry/overflow, shifting, rotation, normalization, extension transfers
and product accumulation use the corrected width. Tests include 512 exhaustive
soft-symbol pairs and independent arithmetic boundaries. SAT/SATA polarity
and full interrupt and address-generation semantics remain provisional;
the new width is a firmware-supported inference, not a silicon measurement.
