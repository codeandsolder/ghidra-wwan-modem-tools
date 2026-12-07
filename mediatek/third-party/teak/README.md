Vendored Teak processor specification and generator from
https://github.com/aleph-void/AV-Ghidra-SLEIGH-CEVA-TeakLite
at 32d05a51a3e4a3bda7f2a642eafc4a3d7b794fba. Original MIT
licenses and upstream credits are retained. The generated SLEIGH files are
in ../../data/languages. To regenerate from the pinned encoding table:
`uv run --no-project python tools/gen_teak.py ../../data/languages`
(from this directory).
The MediaTek-specific language ID and processor spec avoid the Nintendo
default symbols, RAM/MMIO layout, and language-ID collision. The instruction
semantics are unchanged; actual MediaTek DSP ABI, exact core variant and
hardware register semantics still require verification. The upstream block
repeat limitation also applies here.

MediaTek adaptation: delayed return instructions now execute two fetched words
before transferring control (RETD, RETID, RETIDC). This is supported by the
OakDSPCore instruction manual and by MT6761 return-slot stores and arithmetic.
Both one two-word and two single-word forms are tested in packaged Ghidra.
Other interrupt/context-switch semantics remain provisional.
