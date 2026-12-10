# MediaTek MDDB command-line tools

Extract and query Catcher/META MDDB EDB files with Java 25, without Ghidra.
The CLI and MediaTek Ghidra extension use the same CATD/DATAI decoder,
RocksDB reader, and schema library in `core/`.

From the repository root:

```sh
./gradlew --no-daemon check :cli:installDist
cli/build/install/mtk-mddb-cli-linux64/bin/mtk-mddb extract modem.EDB -o out
cli/build/install/mtk-mddb-cli-linux64/bin/mtk-mddb query modem.EDB IQ_DUMP
```

Use `--keep-datai` to retain the original decompressed DATAI section.
Extraction produces a new directory containing the original files in
`rocksdb/`, DATAA.bin, and a SHA-256 JSON manifest. Existing directories are
not overwritten. The reader bounds each decompressed section at 512 MiB
and the LZMA dictionary at 128 MiB.

Build distributable ZIPs with `./gradlew :cli:distZip`. The directory and
ZIP names include the selected platform (linux64, win64, osx); Windows uses
the generated .bat launcher. Use `-ProcksdbPlatform=<platform>` for cross-packaging.
The ZIP contains all runtime libraries; Java 25 is required.

See [MediaTek extension documentation](../mediatek/README.md) for format notes,
database schema, and firmware analysis workflows.

## MediaTek connectivity firmware

Inspect uncompressed mt76 Wi-Fi RAM, Wi-Fi ROM patch, or Bluetooth patch
containers with `mtk-mddb connac ram firmware.bin`, `mtk-mddb connac wifi-patch
firmware.bin`, or `mtk-mddb connac bt-patch firmware.bin`. JSON reports the
original file offsets, load addresses, raw flags and section sizes. These
formats are independent of MDDB. Encrypted payloads are not decoded.

- `tv-pkg <firmware.pkg>`: index a structurally valid new MediaTek television PKG.
- `tv-extract <firmware.pkg> <entry-index> <new-output-file>`: extract a
  clear payload, including the supported segmented LZ4/zero layout; encrypted
  and unsupported compression records are not decoded.

## MediaTek GNSS DSP images

`mtk-mddb gnss-dsp libmnl.so` scans for the observed three-branch boot-vector
layout, reporting candidate container file offsets, payload word counts, DSP
word load/entry addresses, and additive keys. Identical images at distinct
offsets are retained. The scan is a structural heuristic, not chip identification.
Each candidate includes recognized routine entry addresses and navigation-bit
alignment layouts (logical context count, first DATA page, block-repeat end,
arithmetic call targets, validity variant and optional modulo-10 phase folding).
These are firmware-visible context layouts, not physical correlator counts.

`mtk-mddb gnss-dsp-extract libmnl.so 0x19d2ce decoded.bin` decodes an explicitly
selected image to little-endian 16-bit words, without overwriting existing files.
The header is four little-endian words: payload word count, load word address,
entry word address, additive key. Subtract the key modulo 65536 from every
payload word, including operands. Import the decoded bytes as a Teak/Oak-family
word-addressed DSP image at the reported load address using an appropriate
processor extension. The example offset is specific to one MT6761 library.

## Legacy LTED databases

Older CATD firmware archives (including MT6761/MT8766) may contain an LTED v2
DATAA database instead of a RocksDB DATAI archive. Use `lted-info` to enumerate
validated sections, `lted-extract` to extract the expanded LTED file, and
`lted-query <input> <text> [limit]` to search indexed NUL-terminated ASCII
leaf values. Matches preserve section group/slot, physical page and record
numbers, and absolute decompressed offsets. Both CATD and extracted LTED
inputs are accepted. Indirect records and other binary schemas are not decoded. In Ghidra, run
QueryLegacyMddb or QueryLegacyMddbTraces.

`lted-traces <input> <text> [limit]` resolves legacy group-12 trace
definitions, format strings, and parameter descriptors by their indexed
page/record references. Pass an empty string to enumerate all definitions.
The three parameter metadata words and the definition's size/module words
are retained as raw values; their complete semantics are not yet known.

## MediaTek modem DSP containers

`mtk-mddb modem-dsp md1dsp` indexes the observed GFH/DSP! three-group
USIP/RAKE/SCQ16 container, verifies logical XOR32 checksums, and reports
physical chunk extents, destination fields, bootstrap transfers, and the
vector and instruction XOR masks. The instruction mask differs at the first byte
of each aligned 32-bit word; resident vectors retain the original mask. The parser supports the observed strided
BRP/FEC overlays as well as contiguous sections. Unknown layouts are rejected.

`mtk-mddb modem-dsp-extract md1dsp USIP 2 brp.bin` extracts a selected
logical section, removing storage gaps and, for encoded RAKE/SCQ16 code,
applying the validated mask. Existing output files are not overwritten.

`mtk-mddb modem-dsp-vectors md1dsp 0` enumerates recognized relative interrupt
branches in USIP resident image 0 (or 1). The reset instruction and other
unverified encodings are intentionally omitted. This is not a full DSP ISA
decoder; destination fields are preserved rather than assumed to be universal
physical addresses.

`mtk-mddb modem-dsp-accessors md1dsp 1` recognizes complete USIP
shared-configuration accessor forms using cross-ISA evidence from matching
MT6761-family MIPS and USIP functions. Results give resident byte offsets,
instruction-form extents, member offsets and record strides (zero for a fixed
member). The scanner does not assert a runtime base address, argument width,
or general USIP instruction semantics. Match against the firmware's DSP symbols
before interpreting results.

`mtk-mddb modem-dsp-flow md1dsp 1` scans halfword-aligned resident data
for recovered forward/backward USIP direct call and jump forms. It reports
the raw instruction word, image-relative source, kind and signed target
offset. The recovered displacement combines a biased 12-bit page field
with an even 12-bit low field and redundant sign checks. This is a
candidate scan, not a disassembler: matches may be embedded in other
instructions or data, and target offsets may fall outside the image.
Correlate with independently mapped function symbols and executable regions.
The same decoder is used for recognized vector jumps; the separate reset
encoding remains unresolved.

Append a matching resident DSP symbol dump to classify candidates by
structural packet boundaries:
`mtk-mddb modem-dsp-flow md1dsp 1 dsp-symbols.txt`.
The output includes packet/range counts, rejected interior candidates and
the boundary classification of each retained symbol-target transfer.
Recovery starts at independently mapped function symbols, uses the high
bit of the final halfword as a packet terminator (at most eight units),
and stops at malformed or incomplete packets until the next known start.
Unknown boundaries are retained as evidence, not treated as verified code.


`mtk-mddb modem-dsp-diagnostics md1dsp 1` recognizes the complete shared
DDL status-query form (five cross-ISA anchors, local data addresses) and
candidate direct SST trace endpoint instructions. The latter distinguish
four core/thread channels, start, 8/16/32-bit payload and end operations.
The encoded endpoint field is not asserted to be a physical MMIO address;
other trace forms and unclassified endpoint values are omitted.

The diagnostic scan also recognizes two observed inlined SST start forms
and six-byte linked register-transfer candidates. Each transfer preserves
both raw instruction halfwords, the encoded Cxxx source operand, and the
matching four-bit value selector. These patterns are found in named
diagnostic and CUIF routines on both cores. The decoder does not yet know
the underlying base-register values, physical addresses, or transfer width.

## MIPS16e reference candidates

`mtk-mddb mips16-refs md1rom 0x880 0x15410 0x9f000000 le jal 0x903cb93c`
finds direct JAL candidates in a halfword-aligned mapped file range.
The end offset is exclusive; the virtual start corresponds to the first
file byte in that range. Use `jalx` for mode-switching calls or `lui`
with an upper immediate shifted left 16 bits (e.g. `0xa8440000`).
Both little-endian (`le`) and big-endian (`be`) halfwords are supported.
Results report file offsets, mapped addresses, instruction form and value.
This is a candidate scan, not instruction-boundary recovery: correlate
with disassembly, mapped executable spans and symbols. The example
uses the relocated ISPRAM0 segment of one MT6761-family modem build.


## Legacy MediaTek FM ASIP evidence

`mtk-mddb fm-asip <image.bin> <execution-word-address|coefficients>` parses
the inclusive little-endian 16-bit word-address range and reports a provisional
linear instruction-boundary/control-flow index or the legacy eight-slot
coefficient hook table. Storage and execution addresses are separate.
For MT6628 ROM use execution base `0`; for verified MT6627/28/30/31 legacy
patches use `0x4000` (storage header begins at `0x2000`). Coefficient mode
preserves the control/version words and all slots, including inactive or
duplicate entries. The index is not a full ISA decoder or reachable-code
analysis: unclassified words are not assigned invented semantics, and
targets outside the supplied image are explicitly reported.
