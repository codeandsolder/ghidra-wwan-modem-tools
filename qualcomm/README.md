# VnaolteFirmware Ghidra extension

Java support for ingesting the firmware formats encountered while turning cellular modems into RF instrumentation.

## Filesystems

- **Sierra CWE** (`sierracwe`) — parses the 400-byte Sierra component header, nested `SPKG`/`BOOT`/`MODM`/`APPL` containers, and zlib-compressed leaves.
- **Wide YAFFS2** (`yaffswide`) — reconstructs logical files from raw NAND pages using the 4096-byte data + 160-byte OOB geometry used by SWI9X30C firmware. This exists because stock Ghidra assumes 2048+64 YAFFS geometry.
- **Legacy Android boot** (`androidbootlegacy`) — handles the classic pre-`header_version` Android boot header where offset `0x28` is `dt_size`.
- **Qualcomm QCDT** (`qcdt`) — exposes each unique DTB from Qualcomm device-tree tables and records all selector tuples referring to it.

Together the EM7455 image can be browsed as:

```text
SWI9X30C_02.38.00.00.cwe
├── MODM/DSP2.yaffs2/image/modem.mdt + modem.bNN
├── MODM/TZON.elf
├── MODM/QRPM.elf
└── APPL/APPS.bootimg
    ├── kernel.bin
    └── dt.img
        └── dtb/*.dtb
```

Qualcomm executable loading is intentionally delegated to **[QDig/QualcommLoaders](https://github.com/NerdTIV/QDig)**, which already handles split `modem.mdt + .bNN` images and Hexagon correctly on Ghidra 12.1+.

## Analyzers

`VNAOLTE Qualcomm q6zip Decompressor` runs before disassembly. It recognizes DLPager q6zip RX segments structurally, infers dictionary sizes from the self-consistent absolute pointer table, scores dictionary order and lookback width by page decode quality, and maps reconstructed executable pages at modem-declared runtime addresses. DLPager descriptors are matched by invariants rather than one fixed struct layout: the packed start must name the candidate segment, any excluded tail must fit within one page, and a nearby unmapped runtime range must exactly match the decoded page count. If sampled dictionary layouts are nearly tied, the plausible candidates are rescored across the complete image before choosing. No modem addresses or known compression parameters are hard-coded.

The regression corpus currently covers Sierra EM7455/MDM9x35, Quectel EG25-G/MDM9607, Telit LN920, and negative q6zip cases on newer Quectel/Telit images. For SWI9X30C/MDM9635 the recovered mapping is `0x0559a000..0x05dfb000 -> 0xd0000000..0xd0eb3000`, with 3,763 virtual pages. The exact EM7455 image decodes 3,762 full 4096-byte pages plus one terminal 4092-byte page, which is padded to the modem-declared runtime extent.

`VNAOLTE Qualcomm zlib Debug Overlay` recognizes several structurally validated Qualcomm debug payloads. Older images use 16-byte source/line/format records validated by resolving both pointers; SDX55-class images can instead carry a dense NUL-terminated diagnostic string pool. A third observed form has a valid, complete raw DEFLATE body inside an RFC1950-looking wrapper with a stale/nonstandard Adler-32 trailer; that fallback is accepted only when raw DEFLATE reaches its final block and consumes the body exactly. Damaged/truncated bodies still fail closed. RF-interest strings/records are bookmarked.

`VNAOLTE Qualcomm CLADE Mapping` does not attempt proprietary CLADE decompression. When firmware contains a self-consistent compressed/runtime tuple, it annotates the full mapping. When a generation only self-identifies a high-entropy block next to literal `.clade.comp` metadata, it annotates that packed region and explicitly leaves the runtime mapping unresolved. CLADE support strings alone are not enough to guess a block.

The exact cross-vendor expectations and fixture hashes are recorded in [`docs/PACKED_REGRESSION_MATRIX.md`](docs/PACKED_REGRESSION_MATRIX.md).

`VNAOLTE Qualcomm RF Triage` consumes QDig's recovered Qualcomm debug-descriptor comments after reference analysis. It follows descriptor xrefs back to containing functions, adds `VNAOLTE:*` function tags, creates `VNAOLTE/RF` analysis bookmarks, and preserves source-file/line/message evidence in repeatable function comments. It does not guess function names.

Current topics include FBRx, VSWR/S11, IQ/sample capture, couplers/RFFE, XPT/DPD, WTR3925, and FTM RF-test code.

## WLAN diagnostic dictionaries

`ImportQualcommWlanDebug.java` reads Qualcomm WLAN UTF-8 `Data.msc` (version,
numeric log ID, argument types, source file, line, and format), including
multiline records. It locates 16-byte little-endian descriptor arrays indexed
by log ID and validates every declared entry against the pointed-to source
filename, source line and complete NUL-terminated format. Argument-count words
are recorded independently of dictionary type strings. The report links
validated descriptor addresses to direct instruction references and containing
functions without inventing symbols. It also recovers exact decoded 32-bit
immediate candidates corroborated by COPY p-code (e.g. Hexagon extended
immediates with no Ghidra reference). The reference_kind column distinguishes
these candidates from existing Ghidra references; neither proves a log call. The dictionary SHA-256 accompanies its
version because different radios can ship different dictionaries with the
same version.

For nested signed WLAN UserPD ELFs, import the complete inner ELF with the
native Ghidra ELF loader; this preserves virtual addresses and segment
permissions. Do not treat the outer MDT wrapper as executable code.

After ordinary analysis, run:

```sh
analyzeHeadless /path/to/projects wifi -process radio.elf -noanalysis \
  -postScript ImportQualcommWlanDebug.java /path/to/Data.msc /path/to/report.tsv
```

When the external dictionary is unavailable, pass `--embedded` instead of its
path. This mode requires a complete file-backed read-only range of 16-byte
records, with independently mapped UTF-8 source and format strings, plausible
line/argument-count words and multiple distinct source files. It reports
structural evidence and array ordinals, not externally verified IDs. Dictionary
version, SHA-256 and argument-type strings remain empty. Both modes retain the
evidence kind in the report.


Default annotation creates the 16-byte `/Qualcomm/WLAN/wlan_diagnostic_descriptor`
structure at previously undefined descriptor locations, and defines complete UTF-8
strings at their validated pointers, leaving existing code/data intact. Corroborated
immediates receive analysis data references on previously unreferenced operands;
the TSV still identifies them as immediate candidates on reruns. Functions containing diagnostic references receive source-candidate tags;
the tags identify evidence from source files, not recovered compiler symbols.
Hexagon predicated assignments are corroborated against packet-ending p-code.

Append `--recover-code` to additionally disassemble previously undefined,
complete Hexagon packets containing an immediate extender compatible with
a validated descriptor address. Only decoded scalar operands corroborated by
p-code are reported as immediate candidates. This is a targeted code-recovery
heuristic, not a complete control-flow analysis; it does not invent function
boundaries or replace existing instructions/data.

Append `--report-only` for a non-mutating TSV export (no disassembly, typing,
comments or tags). The report retains multiple fully validated table copies
and unresolved references. Use the dictionary shipped with the exact firmware
image; a shared version number alone does not identify it.

For deeper Hexagon function recovery, run the companion script after
ordinary analysis and diagnostic packet recovery:

```sh
analyzeHeadless /path/to/projects wifi -process radio.elf -noanalysis \
  -postScript RecoverQualcommHexagonFlows.java /path/to/ownership.tsv --apply
```

It disassembles undefined destinations of known decoded flows and seeds missing
direct-call entries. A multi-source graph propagation over decoded non-call
edges extends existing functions only into uniquely attributable instructions;
shared or unreachable blocks are reported separately. Existing function bodies
are fixed seeds and are never removed or merged. Omit `--apply` to report
ownership on the current decoded graph without modifying the program.
For computed jumps, run the switch recovery pass before rerunning flow
ownership:

```sh
analyzeHeadless /path/to/projects wifi -process radio.elf -noanalysis \
  -postScript RecoverQualcommHexagonSwitches.java /path/to/switches.tsv --apply \
  -postScript RecoverQualcommHexagonFlows.java /path/to/ownership.tsv --apply
```

The switch pass decompiles functions containing unresolved computed jumps,
uses recovered case labels and destinations, and accepts only complete tables
with mapped executable packet-start targets. Existing definitions and flow
references are left intact; new edges use ANALYSIS provenance. Omit
`--apply` for a non-mutating report. Computed jumps outside known functions
are counted separately. Reported load-table spans retain base, element width
and element count from the decompiler. Use `--function <hex-entry>` for focused
analysis. No guessed table lengths or executable pointer sweeps are used.

Address-taken entries can be recovered after the switch pass:

```sh
analyzeHeadless /path/to/projects wifi -process radio.elf -noanalysis \
  -postScript RecoverQualcommHexagonEntries.java /path/to/entries.tsv --apply \
  -postScript RecoverQualcommHexagonFlows.java /path/to/ownership.tsv --apply
```

This seeds previously unowned decoded packet starts with an actual
`allocframe` instruction and aligned file-backed non-executable pointer
evidence. Known incoming flow targets and overlapping bodies are excluded.
The optional `--frame-entries` also accepts decoded frame packets immediately
following a decoded unconditional terminal or jump, without incoming flow;
these weaker candidates have a separate evidence label. With `--recover-packets`
and `--apply`, the pass first decodes fully undefined candidate packets whose
raw normal/duplex frame-allocation encoding agrees with the native decoder.
The optional `--code-addresses` also seeds frame packets referenced by
decoded absolute or PC-relative register materializations, corroborated against
packet p-code (including predicated writes committed at the packet end).
Comparison operands and direct branch destinations alone are not materializations.
The TSV records the evidence location and its kind for each entry.
No mode replaces existing function bodies. Omit `--apply` to report without mutation.

Rerun the WLAN diagnostic importer afterwards to refresh function evidence.

## Utility scripts

- `ListCweTree.java` — recursively verifies container/filesystem recognition.
- `ExportEm7455Dsp.java` — exports the reconstructed DSP `/image` tree for tools that expect sibling `.mdt/.bNN` files.
- `RunVnaolteQ6zip.java` — explicitly reconstructs q6zip runtime pages on an existing Hexagon program (normally automatic).
- `RunVnaolteRfTriage.java` — explicitly runs the RF analyzer on an existing project.
- `ProbeQualcommPacked.java` — generic no-analysis probe for q6zip, zlib/debug, and CLADE decisions on an arbitrary split Qualcomm modem image.
- `VerifyEm7455Packed.java` — no-analysis regression smoke for the known SWI9X30C EM7455 image; asserts q6zip runtime mapping, zlib overlay size, and recovered debug-bookmark count.
- `DumpVnaolteRfReport.java` — exports tagged functions as TSV.

- `FindAddressUses.java` — report direct references and nearby straight-line ARM MOVW/MOVT address constructions.
- `FindScalarUses.java` — report instruction scalar operands.
- `DisassembleRanges.java` — export bounded existing disassembly.
- `DecompileFunctions.java` — export selected function assembly, call edges and decompilation without clearing existing analysis.
- `GctRfSurvey.java` and `DumpGctPamProfiles.java` — GCT firmware command-table and RF evidence workflows; see [GDM7243 notes](docs/GCT_GDM7243_RF.md).

## Build

Ghidra 12.2 requires Java 25. The checked-in Gradle wrapper pins Gradle and its distribution checksum:

```sh
./gradlew :VnaolteFirmware:packageExtension --no-daemon -PghidraInstallDir=/path/to/ghidra_12.2_PUBLIC
```

## Exact EM7455 packed-segment smoke

After installing the extension and QDig loader, the known `SWI9X30C_02.38.00.00` DSP image can be verified without running the expensive normal analysis:

```sh
analyzeHeadless /tmp/ghidra-vnaolte packed-smoke \
  -import /path/to/modem.mdt \
  -noanalysis -postScript VerifyEm7455Packed.java
```

The verification must end with `EM7455_PACKED_VERIFY=PASS`.

## Continuous integration

CI uses Java 25 and the checked-in Gradle wrapper, pins the Ghidra 12.2 distribution by SHA-256, runs unit tests and verifies the packaged extension, including headless language and mapping smoke tests. Tagged releases publish the verified extension ZIP.

The five-firmware packed-format regression harness remains in `ci/run-packed-regression.sh`, but the modem images are intentionally not redistributed in this public repository. Maintainers with the hash-pinned fixture corpus can run it by setting `VNAOLTE_FIXTURE_ROOT` (and optionally `VNAOLTE_QCOM_LOADERS`) before invoking the script. Fixture hashes and expected outcomes are documented in `docs/PACKED_REGRESSION_MATRIX.md`.

### Unisoc / Spreadtrum firmware containers

Open a DHTB v1 or SCI1 image in the filesystem browser. DHTB exposes the
512-byte header, declared payload, recognized signature-header and certificate
ranges, and otherwise opaque trailing bytes. SCI1 exposes the directory, each
entry, and any declared 20-byte SHA-1 prefix separately. Unclaimed bytes are
always preserved as distinct regions. A DHTB-wrapped SCI1 or Android boot
image can be opened as a nested filesystem.

This is a read-only structural parser: it does not decrypt, verify signatures,
or infer the instruction set or load address. The format is based on the
SC9820E G4E stock image and publicly documented DHTB/SCI1 fields:
[spreadtrum_flash](https://github.com/ilyakurdyukov/spreadtrum_flash)
and [UniFlash-Core](https://github.com/Evarentha/UniFlash-Core).

SPRD v1 device tree tables are also supported: header and chipset/platform/revision
entries, FDT-sized payloads, per-entry padding and shared identical extents.
Reference format: https://github.com/Evarentha/unpack-sprd-dtb-python3.

### UNISOC Marlin and Marlin2 connectivity scatter loading

For the SC9820E G4E `Marlin2_17A_RLS1` connectivity image (`modem_wcn.img`),
import as raw `ARM:LE:32:Cortex` at address zero, and execute
`MapMarlinScatter.java` as a pre-analysis script. It recognizes the observed
startup variant, replays its ordered copy/decompression/zero operations, maps
separate SRAM code at its actual runtime addresses, and seeds the Cortex vectors.
The packed stream is staged before expansion; the temporary staging region is
later zeroed. Do not normalize `0x10000000` pointers to low addresses. Keep the
original raw file separately; this script replaces its source-only tail mapping
in a fresh import. Other scatter-loader codecs are not interchangeable.

For the older SC2331 `Marlin_15C_SS_W16.09.3` image, use `ARM:LE:32:v5t`
(raw at zero) and `MapMarlinScatter.java 0x8aad4`. Its ARM dispatcher switches
to Thumb for the same short-distance codec, with two direct packed streams
and twelve ordered scatter operations. Non-overwritten raw extents are
retained, including the second code/constant extent; all-zero raw gaps are
non-executable. ARM vector instruction tables are recognized and seeded;
optional arguments identify independently verified executable COPY destinations
(the SC2331 Thumb veneers at `0x8aad4`). The Cortex variant still uses the
original staged stream and separate executable SRAM mapping.

### Marlin RF synthesizer frequency grids

After runtime reconstruction, run `ReportMarlinRfGrids.java report.tsv` to
identify packed little-endian coarse/fractional synthesizer tables. The detector
checks ascending 1 MHz runs of at least eight entries on a 250 kHz nominal grid
within 2.3–2.6 GHz, using an exact integer half-LSB error bound. `--apply` adds
analysis labels at the table starts without replacing code or data. The
underlying `MarlinRfSynthesizer` utility supports configurable grid spacing,
step and frequency bounds, and encoding/decoding individual pairs.

The observed frequency equation for a 26 MHz reference is
`f_Hz = 39_000_000 * (coarse / 8 + fractional / 65536) / 64`,
with the low three coarse bits zero. Both reconstructed Marlin generations
contain byte-identical 95-entry (2401–2495 MHz) and 93-entry
(2401.25–2493.25 MHz) tables. G4E runtime addresses are `0xe8ed4` and
`0xe9050`; legacy SC2331 addresses are `0xa03e0` and `0x58d74` respectively.
The script discovers these without firmware-specific offsets. These are
numerical candidates, not an assertion of physical tuning range or accuracy.

### Marlin binary event trace

`ExportMarlinEventTrace.java blocks input.bin output.tsv` decodes an explicitly
aligned stream of 1024-byte Marlin firmware event blocks, each with a 20-byte
transport header and 251 little-endian 32-bit records (upper 16-bit event tag,
lower 16-bit value). The header checksum, type, length, and framing constants
are checked; unsigned sequence numbers and modulo-2^32 sequence distances are
exported without pretending to recover timestamps. A distance of one is
contiguous, but firmware producer overruns before sequence assignment can be
invisible. An invalid or partial block stops decoding. This is not a raw SRAM
ring snapshot reader: producer/consumer ownership must be resolved first.

`ExportMarlinEventTrace.java uart input.bin output.tsv` decodes four-byte
big-endian tag/value pairs from direct UART mode; there is no header or
checksum, so the input must already have correct record alignment. Both modes
preserve all values, including zero and unknown tags. The two formats were
verified using original instructions from G4E, Qin and Jio Marlin2 builds.

### Volatile memory-mapped peripheral regions

Run `MapVolatileMmio.java wifi_phy:70000000:70001000 wcn_sys:d0010000:d0011000`
after identifying hardware register address ranges. Each argument specifies a
unique block name and half-open hexadecimal address range in the default
address space. The script preflights all requested ranges, creates uninitialized
read/write non-executable volatile blocks, and can mark an existing exact
uninitialized, non-executable, non-mapped block volatile without changing its
other permissions. Partial overlaps, executable/initialized/mapped blocks,
and overlapping requested ranges are rejected. The ranges must be established
by the caller: ordinary RAM should not be marked volatile merely because it
contains descriptor or DMA buffers.

This prevents the decompiler from folding repeated peripheral accesses into a
single assignment. For example, on G4E Marlin2 `FUN_000291bc` the original
instructions write `0xf` then `0` to `0x700000a4`. Without the volatile mapping,
Ghidra 12.2 omits the first write; with the mapping both are retained. Apply
before decompilation and reopen any existing decompiler view. Indirect accesses
whose targets cannot be resolved statically still require instruction review.

### Hexagon absolute peripheral access evidence

Run `ReportQualcommHexagonMmio.java report.tsv 08a00000:08a00100 08a00b00:08a00b40`
after decoding the relevant instructions. Arguments are individual hexadecimal
addresses or half-open hexadecimal ranges in the default address space.
The read-only report distinguishes direct reads and writes (with byte widths)
from address materializations and arithmetic candidates. It matches decoded
address/scalar operands against p-code, including direct RAM varnodes and
operations deferred to the end of a Hexagon instruction packet. Both operand
and p-code instruction addresses are retained because packet-level evidence
does not uniquely identify an operation's originating instruction.
Function ownership is reported when available. Indirect register dataflow,
undecoded code, and accesses crossing a range boundary are not reconstructed;
materialization alone does not establish a hardware access.

Verified on MC8805 2014 and 2015 DSP2 images: each selected range report
contains 84 read, 6 write, 67 materialization and 1 arithmetic-candidate
rows, including the predicated navigation counter read at 0x41bcfe40
and 0x41bc20c4 respectively.

### Absolute MMIO register-write tables

Run `ReportMmioWriteTables.java report.tsv 8 8 4 70000000:70010000` after
reconstructing firmware runtime memory. Arguments are minimum record count,
minimum distinct target count, target alignment in bytes, and one or more
half-open hexadecimal MMIO address ranges. The read-only scanner supports
32-bit absolute address/value pairs in either program byte order and both
word-aligned record phases. Repeated and nonmonotonic targets are allowed.
Each TSV row reports the candidate start, record count, distinct target count,
record address, target, value, instruction overlap and reference count to the
candidate start. Overlapping candidates are preserved: address literal pools
can match, and adjacent logical tables can form one maximal run. Verify their
consumers before interpreting values or labeling them as register writes.

The example finds the G4E Marlin2 92-entry run at `0xe312c` and 10-entry run
at `0xe99d4`, alongside two overlapping candidates near `0x3cfc`/`0x3d00`.
It also finds the SC2331 96-entry run at `0x5a988` and 10-entry run at
`0xa11a4`. These ranges are caller-provided, not automatically inferred
peripheral mappings.

### ARM scatter-loaded modem RAM

`MapArmScatterImage.java` reconstructs initialized and zero-initialized RAM from
an ARM scatter table, including the verified MECP LZ stream and both absolute
and table-relative handler encoding. Import the original firmware at its
documented runtime base first, then supply the original image, runtime base,
table-offset anchor and independently identified decompress/copy/zero handler
addresses. Optional trailing destination addresses mark copied code executable.
The script rejects overlapping destinations and existing blocks; it does not
guess a table or mark arbitrary initialized data executable.

For the SC9820E G4E donor MECPV1.0, the verified arguments are:
`mecp.bin 0x8ac30000 0x8b68aabc 0x8b68aac4 0x8b68ab28 0x8b68ab44 0x0 0x400`.
The original decompressor produces 245844 bytes from 135421 input bytes;
the table includes three direct copy regions and seven zero-fill regions.

### Unisoc GNSS direct-address scatter RAM

For GNSS and GNSS-BD donor images, import at address zero using `ARM:LE:32:Cortex` and run `MapGnssScatter.java` as a pre-analysis script. The reset stub calls a Thumb scatter dispatcher with absolute table bounds. The script follows that call, validates dispatcher and handler signatures, restores initialized RAM with the shared short-distance/zero-fill or wide-distance decoder, and maps the zero-filled runtime areas including the high stack. Original file bytes overwritten by scatter loading (including diagnostic dictionaries) remain in non-executable overlays. Verified donor families: SC9820E G4E v1/v2, Qin and Jio, GPS and BeiDou images.

### ARM Thumb callback and dispatch tables

`RecoverArmThumbTables.java` audits explicit, independently established
32-bit little-endian Thumb pointer tables and optionally seeds missing function
entries without replacing existing functions, data, or known control-flow targets.
For each slot, the TSV records the original pointer (including the Thumb mode
bit), normalized instruction address, and before/after classification. `--apply`
also labels tables, creates data references to aligned targets, and attempts
recovery only in initialized executable memory. Null slots remain null.

Example for the reconstructed G4E Marlin2 image (after `MapMarlinScatter.java`):

```
RecoverArmThumbTables.java report.tsv --apply marlin_callback_run0:eb128:330 hci_ogf:eb650:9 marlin_callback_run1:eb700:2140 host_wifi_commands:db444:62
```

Omit `--apply` for read-only inspection. The table address is hexadecimal and
the slot count is decimal. Supply runtime-populated tables only after restoring
their proven initialization separately; the script never invents their contents.

### UNISOC MTC modem trace metadata

`MtcTraceDictionary` discovers source/line/format dictionaries in PE32
`mtcdbginfo.dll` files without loading or executing the Windows DLL.
It validates consecutive trace IDs, group markers, section mappings,
C-string extents and zero-initialized section tails; explicit table
extents can also be parsed strictly. The caller selects the string
encoding (GB18030 for the tested G4E donor).

`ImportUnisocMtcTrace.java` annotates direct trace calls with dictionary
source locations and formats. It only uses resolvable constants and
literal loads from a caller-specified immutable address interval.
Use debug metadata from the matching firmware version; a trace ID alone
is not sufficient to establish version compatibility. It preserves
existing comments and does not infer a function name from a log message.

Arguments: DLL, trace callee VA, zero-based ID argument index, immutable
literal start, immutable literal end (exclusive), optional charset.
For the G4E SC9820E MECP image: callee `0x8b2a2534`, argument `1`,
literal interval `0x8ac30000 0x8b7b2b60`.

For replayed or captured runtime-only tables, append a raw little-endian
snapshot path to the table specification: `name:hex-address:count:snapshot.bin`.
The file must contain exactly four bytes per slot, and the original table
range must already be mapped (initialized or uninitialized). Snapshot values
are treated as possible runtime targets: the script adds explicitly named
snapshot comments and references, never modifies table bytes or converts BSS
to initialized data. Multiple configurations can be supplied as separate
named snapshots of the same address range.

For several trace routines sharing the same ID argument, give their VAs
as a comma-separated list. Each caller is decompiled only once, with
bounded parallel workers; annotations are applied serially in deterministic
address order. Optional arguments after the encoding select worker count
(default 2, maximum 16) and per-function timeout in seconds (default 20).

### Guarded Thumb-2 switch recovery

`RecoverThumbBranchTables.java report.tsv [--apply]` discovers PC-relative
TBB/TBH tables from the existing Thumb listing. It proves a contiguous
single-entry fallthrough path from an immediate compare and unsigned
out-of-range branch, rejects changes to the index/condition flags or
intervening conditional instructions, and decodes each slot with the
instruction address plus four as the base (including halfword-aligned PC).
It checks executable destinations and existing code/data, adds explicit
computed jump references, disassembles case targets, and expands function
bodies only if no other function owns any of the expanded bytes. Dry-run
is the default. The report retains individual case slots (including repeated
destinations) and rejection reasons. Rerun after discovering new code.

### UNISOC SC9820E XDSP instruction RAM snapshots

`AnnotateUnisocXdspImage.java snapshot.bin normalized.bin references.tsv [--apply]`
accepts the little-endian bytes of the R5's observed 32-bit instruction-RAM
writes. It reverses the halfword order inside each 32-bit word and checks the
observed bootstrap or 16-entry vector-table signature. Sequential word
classification skips inferred extension words before examining opcodes.
F100/F140 with low three bits set (excluding F13F) are absolute jump/call
candidates. F0xx with low three bits set is a register-count repeat candidate,
not a jump; bits 5:3 select the count register. All 242 instances in 18
distinct donor images have forward endpoints (25 single-word bodies).
D0xx is an immediate-count repeat candidate, with a low-byte count field and
forward absolute word address in the low 15 bits of the second word. Preserve
the high bit rather than interpreting its semantics. All 841 occurrences
satisfy the forward-address constraint. Across both repeat families there
are 20 nested ranges and zero crossing ranges. The TSV distinguishes vectors,
absolute-transfer evidence and the two repeat kinds. Non-vector matches
remain inferred instruction boundaries, not an execution model.

First run the script without `--apply` to export the normalized bytes and TSV.
Import the normalized binary as `DATA:LE:64:default` (pointer16 compiler spec)
and run it again with `--apply` to annotate the byte-identical loaded image.
The labels use DSP word addresses, while Ghidra uses byte addresses.
References deliberately use DATA rather than CALL/JUMP: the processor ISA and
instruction boundaries outside the validated vector table are still unconfirmed.

### Ericsson BABE delta 2.1 firmware

The `ericssondelta` filesystem recognizes Ericsson delta 2.1 archives and the
observed signed BABE v2 wrapper containing the delta header at offset 0x670.
It uses the record table, six explicit compressed lengths per record and
bounded LZMA decoding (both length-terminated and end-marker streams).
The original decoded streams are exposed separately; primary streams larger
than 128 KiB also have an explicitly named reverse-block candidate.

For the Dell 5530 / Ericsson F3507g R1D06 updater
(`D5530_R1D06.exe`, PE .data raw offset 0x49000), carve the signed archive
from .data offset 0x2ba8 through 0x9c0196 (exclusive). Open this carved archive
as a filesystem in Ghidra. Record 0005, stream 0 is the access-processor
main image. The reverse-128k candidate has SHA-256
`fca241732c230ec7ee04fa01a009cdf1c9c7ed3a7b21f83a340e60545df1d27c`
and can be imported as ARM:LE:32:v5t at 0x48100000; the address mapping
was checked using absolute string references and GPS function decompilation.
Nine records and 54 streams were checked against an independent extractor,
yielding 22,428,330 bytes. The plugin does not verify signatures, assign
runtime addresses to other streams, or claim that arbitrary delta variants
use the same layout.

### XDSP command/action initializer correlation

`RecoverUnisocXdspCommands.java source.raw target.raw r5-pointers.bin host-base-hex report.tsv [--apply]`

The source and target are original R5-written instruction RAM snapshots.
The source may be a bootstrap that initializes stage-2 program word addresses
or a paging image that initializes its own addresses. Provide an independently
recovered little-endian R5 pointer array (one u32 host address per command)
and the host data-memory window base, as hexadecimal without 0x. Pointer
values equal to the base are treated as unused-command sentinels. The script
correlates the observed A200/address, optional A208/1, then three 7000/value/
CC06 store sequences with the pointer array. It reports candidates, including
unmapped triples in the table span, missing commands, and destination boundary
evidence. It does not simulate arbitrary DSP execution or infer a missing
command's target from a neighbor.

With --apply, load the normalized target as a byte-addressed little-endian DATA
program or zero-based experimental native XDSP program and annotate only targets preceded by F1B7/F1F7 or F237 0000. These
are candidate function boundaries, not native disassembly. Same-image stores
get DATA references; cross-image initializer operands do not get incorrect
references into the target image.

### XDSP inferred relative control flow

`RecoverUnisocXdspRelativeFlow.java snapshot.raw report.tsv [--apply]`

The current sequential model treats A000-A3FF, 7000-707F, 2A80-2AFF and
F237 as two-word families in addition to absolute transfer/repeat operands. E-family words outside those operands are relative transfer
candidates, with a signed nine-bit displacement in bits 11:3 and an
uninterpreted condition field in bits 2:0. The destination is the source
program word plus the displacement. Conflicting and out-of-image destinations
are reported but never applied. On the 18 distinct observed donor images,
7,617 candidates have no operand or range conflicts; alternative PC bases
do not satisfy that check. This script preserves the independent DATA-program
evidence view.


### Experimental native XDSP language

Import the normalized image at byte address zero using
`UNISOC_XDSP:LE:32:experimental` and compiler spec `default`. The
native language is compiled and packaged by the Gradle extension build,
and the packaged language is exercised by a headless smoke test.

`RecoverUnisocXdspNative.java snapshot.raw report.tsv [--apply]`

The script verifies the loaded bytes, every inferred instruction width and
direct branch destination before creating a linear candidate listing.
Native direct flow references use byte addresses (twice the program-word
address). Repeat endpoints receive DATA references, not control-transfer
edges. Vector entries are labeled; the command-table script can label
native destination programs as well. Use this explicitly partial language
with auto-analysis disabled until the semantics are better characterized.

Supported inferred mnemonics include F1-family jumps/calls/returns,
E-family relative branches, immediate/register repeats, register and direct
memory moves, and indirect loads/stores. In the 13 full images the same
ring-tail sequence matches the independently reconstructed R5 eight-slot
ring protocol: 808A (add R2 to R1), 654B (compare R1/R3), E011 (branch
when next index is below 8), 80CB (subtract R3 from R1), 6548 (compare
R1/R0), F1A7 (return when full), 8002 (add R2 to R0), C200 (set A0 from
R0), CC26 (store R4 through A0). This supports the ADD/SUB/CMP families,
C2/C3 special-register transfers, condition 4 equality and condition 1
less-than for positive indices. Subsequent CORDIC analysis establishes the
three-register ADD/SUB encoding (destination bits9:7, sources bits5:3 and
2:0, bit6 subtract); see below. Flags/pipeline timing, physical register
widths and the calling convention remain unknown. CMPX and system-register
bank names are candidate descriptions.

### Bitfield and wide-register recovery

The 2A80 family now decodes unsigned fields of the 20-bit GPR value:
bits 5:3 select destination, bits 2:0 source; the second word contains a
signed 7-bit shift (nonpositive for extraction) and width-minus-one in
bits 15:7. All 2,587 occurrences across the 18 distinct images have legal
ranges wholly inside 20 bits. 2A80/2AC0 represent 2,351/236 instances;
the latter now exposes an unsigned extraction candidate through an
explicit result-conversion userop. The comparison against positive
0xe0 after extracting the low eight bits in the original XDSP1 code
supports unsigned extraction, not unconditional sign extension.
All legal fields retain their source, position, width, candidate and
committed result. The precise alternate result and condition behavior
remain unresolved.
The AICH command-2 R5 packer at 0x8b2afd54 uses UBFX/BFI and halfword
stores matching the inferred extraction fields (time bits 3..18,
configuration low16 and bit16, signature low4 and Walsh word bits 4..19,
test bit0). Replaying original ARM pack instructions on 1,024 varied
inputs matched all 6,144 field extractions; 100 one-bit checks against
positive 1 further support the unsigned interpretation. BFXU has
result-only p-code and invalid field ranges retain the generic two-word
EXT2A instruction. LDI20 now writes the raw low20 value. The CI smoke
test executes actual generated p-code for all 210 legal bitfield ranges
with four input values each, preserving source registers where distinct.

Wide indirect families CAxx/CExx use the same address/mode fields as
C8xx/CCxx. Selector 4..7 denotes GPR pairs R01, R23, R45, R67; 906
consecutive immediate-pair initialization sequences all agree with this
mapping. Selectors 0..3 retain W0..W3 placeholders. The nine copies of
the 25-entry Q19 phasor table at local address 0x2411 reproduce all 450
signed 20-bit components exactly as truncations of
524287*cos/sin(90 degrees - k*1.008 degrees), k=-12..12. This supports
paired 20-bit values, but does not establish physical wide-memory
layout. Direct A080/A180, A078/A178 and A0F8/A1F8 variants are named
wide/alternate candidate memory transfers.

A3C0..A3C7 set inferred I/O address selectors X0..X7. F4xx/F6xx with
low3=7 are candidate I/O writes/reads, respectively; bits 8:6 select
the address register and bits 5:3 select the channel. The nearest
address setup within four instructions agrees for 1618/1633 writes
and 583/601 reads; nearby alternate memory stores/loads at 0xFFFE
support the data-latch interpretation. Pipeline latency and the actual
peripheral map are not established. These mnemonics have no executable
p-code yet.

Unknown opcodes use RAW16 or generic two-word forms and unimplemented
p-code. Conditional control flow uses opaque predicate userops and returns
use opaque target userops. The implemented BFXU and LDI20 semantics
cover register results only, not flags, timing or an architectural ABI.
This remains a disassembly and structural analysis language, **not an
execution model or reliable full decompiler**. The synthetic SP register
exists only to satisfy the compiler specification, not as a claim about
hardware. The vendor ISA identity is still unknown.
## Legacy ARM modem DIAG descriptors

`ExportQualcommLegacyDiag.java` scans file-backed, mapped 32-bit little-endian
ARM memory for the legacy 16-byte Qualcomm message descriptor layout:
packed source metadata (line in low 16 bits), an independent raw metadata
word, format pointer and source filename pointer. The two strings must resolve
independently to mapped, printable, NUL-terminated text and the source must
look like a C/C++/assembly source filename. The other metadata bits are
reported raw. This includes mixed RWX ELF scatter segments; no modem-specific
address or external dictionary is required.

The report distinguishes adjacent-record evidence from isolated structural
candidates, existing Ghidra instruction references, and raw ARM/Thumb
PC-relative literal-load candidates. A decoded literal is corroborated by
an instruction with the matching mode, width, and reference to the literal
pool entry. An undecoded opcode match is not proof of executable code or a
logging call. Both positive and negative ARM/Thumb-2 literal offsets are
supported. No functions are invented or renamed.

After importing a firmware image:

```sh
analyzeHeadless /path/to/projects modem -process amss.mbn -noanalysis \
  -postScript ExportQualcommLegacyDiag.java /path/to/diag.tsv
```

Append `--annotate` to add source/line/format comments to structurally adjacent
or decoded-reference-backed descriptor candidates, preserving existing code
and comments. Report-only is the default.

Validated on Lenovo Gobi 2000 AMSS/APPS ELF images (`7xwc48ww.exe`):
the legacy layout recovers `mc_tick.c` converged GPS clock report,
`mc_clock.c` frequency update, `cd_task.c` carrier-phase configuration,
and `lbs_pdapi_iface.c` external-time messages, including their literal
load sites. The scan does not require full program autoanalysis.

### Huawei MU736 / XMM6260 NGFF firmware

The `huaweixmm` filesystem recognizes the HWEW11.1 / XMM6260 update
container extracted from the HP hs3110 update wizard. It exposes the original
prefix, record headers, payloads and alignment padding without rewriting them.
Type 0x36 is the ARM11 main image; each record includes its variant ID.
The 12.500.00.09.1803 payload contains 36 records and four main variants
(0, 3, 4, 6).

Import the chosen main payload as ARM:LE:32:v6 at 0x61480000. Run
`MapArmScatterImage.java main.bin xmm6260 0x8010c 0x83ccc 0xffff0000`.
The script verifies the mapped source, discovers a unique scatter dispatcher
and validates the copy, zero and short-distance/zero-fill decompression
handlers by instruction signatures. Executable region addresses are explicit;
other initialized regions are treated as data. All four observed main variants
contain 13 initialization entries; the short-distance codec is distinct from
the wide-distance MECP codec. No signature validation or boot authorization
claim is made.
### XDSP address operations and static stores

The diagnostic register dump in all 13 full images stores W0..W3 and
R01/R23/R45/R67 consecutively, then 33 scalar registers. The save/restore
sequences corroborate 58xx mode 6 with distinct registers as MOV_R;
identical selectors are candidate INC_R (counter read/modify/write).
C8xx mode 7 is INDEX_A, not a memory load: the source index remains
available after the following mode-6 lookup. C0xx/C1xx with bit 3 clear
encodes an address-register selector in bits 2:0 and signed five-bit
adjustment in bits 8:4. Inverse adjustment sequences independently
corroborate the signed field. 5B00/5B40 families are AND_R/OR_R, supported
by peripheral bit-mask read/modify/write sequences. MOV_R, AND_R and
OR_R have result-only p-code. INC_R models its non-overflow result;
CLR_WIDE clears the recovered payload lanes. LDA, SET_A, GET_A, INDEX_A and ADD_ADDR
preserve logical address dataflow within the corroborated unsigned
16-bit address range. Address wrapping, signed index extension, and
out-of-range transfers are opaque rather than truncated. Low-half
LDI8 immediates (0..127) have exact result p-code; high-half values
retain their encoded immediate through an opaque sign-extension
operation. LDI_STEP models the observed steps 0 and 1 and preserves
other values through an opaque operation.

Scalar direct primary/alternate reads and writes preserve their
logical word address and source/result through distinct-domain
userops, not a guessed physical memory space. Mode-6 indirect scalar
transfers use the original address, then update the corresponding A
register by the corresponding I register (observed steps 0/1).
The corresponding wide transfers use separate two-lane logical
userops, preserving lane order without assuming physical word packing.
Modes 0..5 are inferred conditional transfers: 232 of the 244
non-mode-6 indirect transfer sites across 18 images have a comparison
within the preceding five instructions; 27 are immediately followed
by a branch with the same predicate. The original routines include
conditional stores to logical 0x6014 and 0x46c9 after an equality
comparison and conditional replacement of a previously loaded value.
The native p-code evaluates the same opaque predicate as the branch
and transfers only when it is true. Both outcomes pass the original
address, increment state, predicate, selector and access kind to an
opaque address-update operation; automatic modification on either
outcome remains unverified. Mode 7 scalar indexing retains its
previous semantics, while other mode-7 transfers remain unimplemented.
Wrapping, physical banks, and increment representations remain open.

### Peripheral address and latch dataflow

The X selector is a display name for the peripheral use of the
corresponding A address register, not independent register storage.
Across the 18-image corpus, 250 straight-line sequences contain an
`IO_ADDR Xn,base`, an `INDEX_A An,Rm` or `ADD_ADDR An,delta`,
and a subsequent `IO_READ/WRITE Xn,channel`, without intervening
address setup or control-flow instructions (180 reads, 70 writes).
Repeated writes also use explicit A increments between transactions.
Native `IO_ADDR` therefore assigns the logical A register, and
`IO_READ/WRITE` consumes the current indexed A value and channel.
Implicit pointer changes are retained by a separate opaque userop
with the original address, I state, channel and transfer direction.

The alternate direct logical word 0xfffe is the observed peripheral
data latch. Scalar and wide accesses at this address use a shared
opaque `IO_LATCH` state; writes feed the token consumed by peripheral
transactions and reads consume the token produced by them. This is
a dataflow representation, not a claim about physical latch width,
lane packing, channel semantics or transaction latency. The primary
logical address 0xfffe and other alternate addresses retain their
ordinary memory-domain operations. SET_SR/GET_SR preserve the raw
special-register selector and scalar input/output through opaque
operations, without assigning undocumented status or bank effects.

The optional original-sequence checks in
`VerifyXdspAddressDataflow.java` accept
`--io-pair <entry-word> <exclusive-end-word>`, `--ring-index <entry-word> <exclusive-end-word>` or
`--conditional-clear <entry-word> <exclusive-end-word>` (hexadecimal).
They execute the actual imported words under a test model that
preserves the peripheral address across an individual transaction and
uses the corroborated equality predicate. The paired I/O writes must
reach consecutive logical addresses 0x6348 and 0x6349; the conditional
clear must write zero to both destinations only on equality. This
tests the recovered dataflow, not physical hardware behavior.
The packaged smoke test exercises all scalar and wide selector pairs,
both predicate outcomes, logical memory domains, address boundaries,
opaque update results and every peripheral channel, without claiming
physical DSP execution.

`ExportUnisocXdspStaticStores.java snapshot.raw report.tsv [--annotate]`

Run on a normalized native XDSP program after the candidate listing is
created. The local constant propagation pass exports instruction-site
provenance, logical word addresses, primary/alternate domain, scalar
values or individual GPR-pair lanes, and raw repeat operands for
single-store repeat bodies. It resets at recognized branch targets,
unknown instructions and repeat boundaries. It does not merge paths,
assume sign extension of high-bit LDI8 immediates, infer a hardware bank
map, or unroll repeat counts. Only increment-register values 0 and 1
are propagated. Unknown lanes are explicitly retained as '?'. This is
a candidate store report, not a final data-memory snapshot or a
complete execution model. Optional comments preserve existing comments.

Across the G4E, Qin and Jio bootstrap images, nine 31-entry CQI
codebooks at logical 0x2cfb/0x2d1a/0x2d39 match 3GPP TS 25.212
Tables 15A and 15C exactly: the (20,5) code and the two five-bit
contributions to the (20,10) code. All 279 entries and 2,883 valid
dual-CQI combinations were checked against an independent matrix.
The three full XDSP0 stage-2 images contain the same consumer: it reads
I/O word 0x5203, selects single or composite CQI lookup, and in the
composite path obtains the second CQI from I/O word 0x5200. The two
partial codewords load W0 and W1, then opcode 0x67e1 combines them and
W0 is saved. The independent GF(2) reference supports XOR_WIDE W0,W1,
with destination bits 3:2 and source bits 1:0; diagonal encodings remain
CLR_WIDE aliases. Other selector pairs are extrapolations. The logical-payload p-code
models the bitwise result for both observed 20-bit lanes, without
claiming physical accumulator or flag semantics. The local static-store pass
propagates zero only for self-XOR or two known-zero accumulators.
The R5 CQI diagnostic reads host 0x60441518 and 0x60441520 corresponding
to DSP locals 0x4546 and 0x4548, independently supporting the D1 mapping
host=0x60440000+4*(local-0x4000).
Nine previously verified 25-entry Q19 phasor tables also match. The current
18-image corpus has 11,169 static-store candidate sites (135 repeat
records); all 152,572 inferred instruction lengths and flow edges remain
unchanged. There are 132,876 specific mnemonic candidates (87.09%),
not 87.09% verified execution semantics.


### XDSP CQI threshold grid and saturation arithmetic

`RecoverUnisocCqiThresholds.java report.tsv [--annotate]` searches
initialized little-endian ARM memory for the complete 56-entry rational
power-ratio grid, -29 through +26 dB, in 4-byte words. The upper and
lower ten-bit fields are numerator and denominator; every ratio must
match its nominal value within 0.004 dB. Scans are bounded in memory
and retain overlap across chunk boundaries. Optional annotation adds a
label, comment and dword array when no existing defined code or data
would be overwritten.

The observed R5 preparation routine (G4E 0x8b2aea54, Qin 0x8b2af4f8,
Jio 0x8b03ba40) takes signed offset -30..30, selects starting grid index
15 - trunc(offset/2), and packs 42 successive values (clamp upper index
to 55) between zero low20 boundary words. First word is all zero;
final word preserves its previous high12 bits. Command 26/action 3
copies the 44-word payload, with no ring enqueue. All 732 original
ARM preparation replays and Java packer outputs match; 61 additional
G4E replays cover the descriptor initializer and actual payload-copy
block without live MMIO. The exact table is at 0x8b6ee8b4 (G4E),
0x8b6f5a58 (Qin), 0x8b6e8c04 (Jio). The maximum numerical error is
0.003263 dB. The DSP-side comparator arithmetic and boundary-word
interpretation remain unresolved.

The final CQI clamp to [1,30] and 27 paired signed saturation sequences
(-4096..4095 and -16383..16383) corroborate MIN_R (6600..663f) and
MAX_R (6640..667f), destination bits5:3, source bits2:0. Their candidate
signed20 result p-code is tested across all register pairs and signed
boundary values (4608 cases, 137 operand checks including DEC_R).
58xx mode7 with middle field6 is DEC_R, supported by bidirectional
CQI search and repeat-count/one-bit test idioms. Native p-code
models ordinary signed20 decrement and retains opaque overflow and
condition effects. Static-store propagation
still resets on these instructions rather than assuming unverified
execution behavior. The full DSP multiplier, flags and pipeline
remain unknown.

### Wide arithmetic, lane transfers and shift selectors

The WCDMA CQI comparator decodes its packed ratio as two 10-bit fields,
then transfers the low parts of W1 and W0 to R4 and R5 respectively.
Words 2323 and 222a select candidate products W3=R4*R3 and W2=R5*R2;
the following 65fb comparison selects W3,W2 rather than R7,R3.
All three full bank0 stage-2 images contain the same helper. A separate
three-step product/compare decision (multipliers 3, 5 and 8) occurs
27 times across nine bank0 images and corroborates the multiplier fields.

- MUL_WIDE: 2000..233f with bits7:6 zero, destination bits9:8,
  scalar sources bits5:3 and bits2:0.
- CMP_WIDE: 65c3 with low2=3, wide selectors bits5:4 and bits3:2;
  other previously recognized CMPX encodings retain their generic form.
- GET_WIDE_LANE / SET_WIDE_LANE: 5c00..5c3f / 5d00..5d3f,
  scalar bits5:3, wide bits2:1, low/high selector bit0.
- MIN_WIDE / MAX_WIDE: 6700..670f / 6710..671f, wide selectors
  bits3:2 and bits1:0. Twenty-seven paired bounds sequences set
  (low,high)=(0x7ffff,0) and (0x80000,0xff), then clamp.
  These bounds support a low20/high-field interpretation; exact arithmetic
  width, overlap and lane extension remain unresolved. Later complex
  arithmetic shows that wide moves also carry two independent scalar data
  lanes; do not assume an invariant 28-bit physical representation.
- SET_SHIFT_I: 5e80..5eff, signed six-bit count and selector bit6.
  SET_SHIFT_R: 5f60..5f6f, scalar bits2:0 and selector bit3.
  SHIFT_R: 6000..60ff with bit1=0, destination bits7:5, source bits4:2,
  selector bit0. SHIFT_WIDE: 6400..643f with bit1=0, destination
  bits5:4, source bits3:2, selector bit0. Field packing, signed
  scaling and paired shift-count setup sequences support the layout.
- NEG_R: 583f plus register selector bits8:6. Twelve occurrences of
  MOV_R, NEG_R, MAX_R corroborate absolute-value construction.

These instruction fields were initially recovered as mnemonic/operand
constructors (754 operand/width checks). The numeric dataflow described
below now also exposes the corroborated ordinary arithmetic. Exact
fixed-point modes, physical guard width, saturation, flags and latency
are not assumed.
Across 18 distinct donor images, 11644 formerly generic sites gain
specific mnemonics and 561 CMPX sites gain corrected wide selectors,
with all 152572 boundaries/flows, 324 command records and 18 static
store reports unchanged. Specific mnemonic coverage is 145746/152572
(95.53%).

The cqiThd coefficient array at XDSP0 local words 41f6..41f9 contains
16077,15177,14328,13527 in all three bootstraps, matching
round(15.7*1024*10^(-0.025*i)) for i=0..3. Q10 scale is a candidate
interpretation supported by a dynamic shift count of -10 or -14;
exact product scaling is not yet resolved.

### CORDIC, three-operand ALU, MAC and cyclic counters

CORDIC vectoring at XDSP0 G4E word 1728..177e (PCH 1732..1788,
EPCH 1730..1786) uses 15 Q14 angle coefficients at local words
46a3..46b1, each exactly round(atan(2^-i)*16384). Nine images
initialize the table (135 exact coefficients); all nine full bank0
variants execute the same algorithm. The quadrant constant 0xc910
is round(pi*16384). A restricted inferred instruction model of the
original instruction words gives 9432 atan2 comparisons across all
nine images, maximum error 2.719 Q14 LSB (0.009508 degrees) for the
tested normal-range inputs. This validates mathematical consistency,
not actual hardware execution.

- ADD_R / SUB_R use all words 8000..83ff: destination bits9:7,
  source A bits5:3, source B bits2:0, subtract bit6. The prior
  two-operand interpretation is superseded, including all 1023
  formerly recognized sites. For signed20 non-overflow inputs,
  result p-code is implemented; overflow is an opaque userop and
  flags/latency remain unspecified. The CI fixture tests all 1024
  selector combinations and 4096 non-overflow cases.
- MOVcc: 58xx/59xx low3 0..5, destination bits8:6 and source5:3.
  CORDIC and conditional-copy sequences corroborate shared comparison
  predicates 0 gt, 1 lt, 2 ge, 3 le, 4 eq, 5 ne. P-code uses the
  same predicate as conditional branches, now consuming an explicit
  logical condition-state token (not a physical flags register).
  Existing low3 6/7 families remain distinct.
- ADD_WIDE / SUB_WIDE: high byte 68/69, destination bits7:6,
  left operand5:4, right operand3:2, mode1:0. Mode0 CORDIC
  shifts right operand by shift selector0 before addition/subtraction;
  mode3 is unshifted in sum-of-squares accumulation. Modes1/2 and
  overflow behavior are unresolved.
- MOV_WIDE: 5a00..5a3f, destination5:3 and source2:0, selectors
  W0..3 / R01,R23,R45,R67. NEG_WIDE exact self forms 5e06,
  5e2e,5e56,5e7e, supported by quadrant and absolute-value sequences.
- MAC_WIDE / MSUB_WIDE: bits15:13=0, bits7:6=0, destination9:8,
  accumulator12:11, scalar sources5:3 and 2:0, subtract bit10.
  Nine identical complex dot-product sequences and nine complex
  rotation helpers corroborate the independent destination/accumulator
  selectors. Unscaled integer multiply is supported by address
  computations (base+R4*R6+1, 50*index) and Q19 rounding.
- INC_MOD: 2a40..2a7f, cyclic-increment candidate. Destination5:3,
  modulus source2:0. Used by cyclic counters including 1280, 150,
  15, 10 and 5, and fixed-size indexing. Six original XDSP0 variants
  use modulus 10 on the persistent index at 0x4750, then store through
  0x4744+index and 0x676d+index (G4E word 370a..3716). The independent
  bitfield flag at 0x474e (G4E word 0318) immediately follows the ten-word
  buffer, so an inclusive endpoint would corrupt it. The ordinary
  result is (value+1) modulo modulus for a nonnegative index strictly
  below a positive signed20 modulus. Zero modulus, negative and
  already out-of-range operands retain opaque results. The packaged
  test checks two full cycles for representative moduli, and the
  original ring-index sequence replay tests every valid starting
  index and both buffers.

Complex rotation helper at G4E 4c74..4c80 (nine variants) uses
W0=0x40000 as rounding bias and shift count -19. Let a=low(W2),
b=high(W2), c=R3, d=R2. Its candidate low output is
(a*c+b*d+2^18)>>19 and high output is (b*c-a*d+2^18)>>19.
Original instruction words interpreted by a restricted integer model
match independent complex multiplication for 30375 cases across
nine routines and 25 independently regenerated Q19 phasors; maximum
rounding error <0.5 scalar LSB. Exact product representation,
physical wide lane packing, saturating behavior and timing are still
unknown. Do not equate the mathematical model with actual DSP execution.

The v6 regression adds 5665 specific mnemonic sites (including
1323 conditional moves), corrects 1023 existing ALU operand sites,
and reaches 151411/152572 (99.24%). All original instruction locations,
lengths, control-flow edges, 324 command records, and 18 static-store
reports remain identical. Packaged-language CI adds 4104 operand
checks and 4096 scalar result tests.

### Division, normalization and destructive bit scans

The 6740 and 6780 families are separate 20-bit bit-scan operations.
Rounded division occurs in all 13 full images (G4E bank0 stage2 word
07fb..0822, paging 07f3..081a, bank1 stage2 2b34..2b5b, EPCH
1ce8..1d0f). It computes R4=floor((W1+floor(W0/2))/W0) for
nonnegative numerator, positive divisor and fitting signed20 quotient.
The original words use two 20-bit lanes, high at bit 20. They scan
each upper lane and, on a negative scan result, scan the low lane
and add 20. Difference of leading-zero counts gives the first shift,
then a register repeat does count+1 restoring-division iterations.
The SUB_R result supplies the subsequent RETcc predicate across a
register move, supporting ALU comparison state and move preservation
in this path; exact flags and timing remain unspecified.

- CLZ_NZ20: high10=0x19d (6740..677f), destination bits5:3,
  source2:0. For nonzero low20 input returns 20-bit_length(input).
  Zero returns -1 (20-bit 0xfffff). The independent normalization
  helper, G4E stage2 20fb..2108, chooses shift=−max(0,bit_length(W0)-19)
  using bound 0x7ffff at local 23ca and CLZ(high)-21 for nonzero
  upper lane. Zero upper lane uses shift -1 above the bound.
  These corroborate the leading-zero convention and negative
  sentinel; result-only p-code implemented, flags unspecified.
- NEXT_BIT_R: high10=0x19e (6780..67bf), same selectors. In distinct
  register cases returns the ordinary LSB-based index of a set bit
  and removes it from the source mask; negative sentinel when empty.
  Nine masked-maximum routines (G4E stage2 4cca..4ce2) iterate
  two 16-bit masks at 40de/40df, looking up array 22c5 and retaining
  the maximum. All selected indices are visited exactly once.
  LSB-first and MSB-first selection both reproduce the routine;
  priority, exact empty sentinel, and alias behavior remain opaque.
  P-code removes the selected bit and returns its index for distinct
  registers with a nonempty mask. A single set bit determines its
  index exactly; a multi-bit mask uses an opaque selection userop.
  Empty and aliased encodings preserve their unresolved result
  through separate userops rather than selecting a convenient order.
- XOR_R (5b80..5bbf) uses the same scalar selectors as AND/OR.
  Three rising-edge paths at 241e (Qin 241f) implement
  previous ^= current; current &= previous, with saved unmodified
  current. Self-XOR clearing and field toggles corroborate the family.
- AND_WIDE / OR_WIDE (67c0..67cf / 67d0..67df), dst3:2, src1:0.
  Twenty-four bank1 read/modify/write paths preserve low 17 bits
  (W1 &= 0x1ffff), OR a new field shifted left 17 into W0 and write
  through the I/O latch. This establishes operand order and candidate
  wide bitwise operations. NOT_R self-selector forms 5f00,5f09,...
  5f3f and NOT_WIDE self-selector forms 5f40,5f45,5f4a,5f4f are
  supported by mask clearing. Other complement encodings unresolved.
- Conditional scalar self-moves (109 previously named MOVcc sites)
  are INCcc, not no-ops. Boolean construction from zero, bounded
  counters and repeat idioms corroborate. The non-overflow result
  semantics of INC_R, DEC_R, NEG_R and INCcc are now modeled, with
  unknown predicates and overflow opaque. Conditional wide nonself
  copies (5e00..5e7f, dest6:5, src4:3, cond2:0=0..5) are MOV_WIDEcc
  candidates; same-selector forms are separately named WIDE_SELFcc
  without assigning a semantic result.

Restricted models interpret original normalized instruction words:
43,316 rounded divisions across 13 routines, 9,345 normalizations
across three, 5,256 masked-max cases across nine (both scan orders),
3,192 field-update tests across 24 sites, 12 rising-edge truth table
cases. Alternate 19-bit/16-bit lane splits, MSB index in place of CLZ,
and exact rather than inclusive repeat count fail respectively
442, 1287, 1417 and 1157 sampled cases. These are mathematical
consistency tests, not actual DSP execution. Positive arithmetic
and complex operations support a 40-bit payload interpretation,
but physical guard width, saturation-mode behavior, sign extension
of high lane and R5 aperture packing remain unresolved. In particular
the older 0xff upper-lane negative clamp must not be interpreted as
a universal signed28 representation. The native language represents the two logical 20-bit payload lanes
in separate 32-bit host slots, not a physical 64-bit accumulator.
Selectors W0..W3 have their own logical storage; R01/R23/R45/R67
alias the actual scalar register storage in both directions. Wide
copy, conditional nonself copy, lane transfer, clear, complement and
bitwise operations model only the recovered payload. Conditional
self-operation retains its input, predicate and opaque result.
Direct primary/alternate and mode-6 indirect wide transfers retain
logical word address, ordered lane payload and post-modification
through separate userops. This is not a physical wide-memory
serialization format.

### Native numeric dataflow and normal-range replay

The two logical shift controls SH0 and SH1 retain signed six-bit
immediate counts and representable signed20 register counts. Larger
register counts are opaque rather than truncated to six bits. Wide
MUL/MAC/MSUB use signed20 integer multiplication; ADD/SUB mode 0
scales the right operand through SH0 and mode 3 does not. NEG_WIDE
and SHIFT_WIDE expose the corresponding signed arithmetic. A 128-bit
intermediate prevents accidental truncation of the candidate result.

Numeric interpretation of a wide payload and conversion of the result
back to payload are explicit userops, not a claim about a physical
40-bit accumulator. `xdsp_wide_number` receives the payload and selector;
`xdsp_wide_result` receives the full candidate, destination selector and
operation kind (0 multiply, 1 MAC, 2 MSUB, 3 add, 4 subtract, 5 shift,
6 negate). Unknown ADD/SUB modes and shift counts preserve their inputs
through separate userops. Wide min/max, comparison state and
register/immediate repeat effects likewise retain explicit opaque
dataflow.

Scalar SHIFT_R uses the selected signed shift count. Positive counts
shift left: all bits of an unsigned field that fits the twenty-bit
payload, or a signed product that fits signed20, are retained. The
original field-packing sequence at G4E XDSP0 word 00cd..00d5 masks
a four-bit input, shifts it left by sixteen and ORs the resulting
high nibble into a twenty-bit word. This corroborates packing into
the sign bit rather than signed saturation there. Negative counts
shift nonnegative operands right, truncating discarded low bits;
original population-count and division sequences corroborate this
ordinary case. For negative operands shifted right, overflowing left
shifts, or unresolved shift counts, the result stays opaque with its
original operands. Both paths feed the committed payload into the
logical condition-state transition. The packaged test checks both
banks, all register aliases, the complete six-bit count domain plus
out-of-range controls, field packing and signed/unsigned boundaries
against arbitrary-precision arithmetic. Repeat constructors preserve raw count, endpoint and flag
without inventing control-flow edges.

### Explicit condition-state dataflow

The native p-code uses a synthetic `COND_STATE` token for the shared
comparison/condition dependency. Scalar and wide comparisons return
a new token from the previous state and ordered operands. The
condition-producing candidates (scalar add/subtract, increment,
decrement, negate, AND/OR/XOR, bitfield extraction, scalar and wide
shifts, wide add/subtract, and executed conditional increment)
pass the previous token, raw opcode, original operands and actual
committed result to opaque state-transition operations. Wide arithmetic
also passes both shift controls. This permits either preservation or
replacement of the earlier condition state without guessing flags.
The operands are captured before an aliased destination write. The
special-register read and write operations also preserve explicit
dependencies on the logical condition state.

All conditional branch/call/return, move and indirect-transfer
constructors consume that same token. Ordinary moves and immediate
loads preserve it.
This is a partial logical dependency model:
additional state effects, exact status-register mapping, flag timing
and interrupt restoration are not yet established. In the 18-image
survey, conditional sites include comparisons and arithmetic
predecessors: 7,753 scalar comparisons, 567 wide comparisons, 394
decrements and 98 scalar subtracts as the nearest candidate producer
within eight instructions without crossing a control-flow boundary.
These are contextual counts rather than proofs of flag writes.
For example, the original OR/sign-extension sequence at G4E XDSP0
14b8..14bc consumes the earlier comparison across a logical OR;
the alternate-bitfield/equality branch at XDSP1 1b00..1b03
similarly may consume an earlier condition. The transition userop
must permit preservation, not always replace the token with result
sign/zero.

The packaged condition regression exercises both opaque state
preservation and replacement, all register aliases and predicates,
overflow result propagation, legal alternate field ranges and cyclic
increment boundaries. The legacy result-only fixtures now use the
modern PcodeEmulator with an explicitly condition-preserving test bus.
The original division replay consumes the ALU condition transition
through the native p-code rather than inspecting the just-executed
opcode in its control loop.

### Call continuation dataflow

Ordinary CALL and taken CALLcc transfer control to the decoded absolute
target and pass the previous synthetic CALL_STATE, exact byte-addressed
continuation (inst_next) and target to the opaque xdsp_call_enter
operation. RET and taken RETcc invoke xdsp_call_leave with the current
state and consume its combined return address and successor token.
The return address occupies bits 0..31 of the operation result and
the next logical token bits 32..95; this is a p-code userop interface,
not a physical stack-entry encoding. Untaken conditional calls and
returns leave the token untouched. Interrupt returns remain separate
opaque operations; no physical return-stack capacity, link register,
interrupt restoration or argument ABI is inferred.

The packaged emulator tests execute actual nested calls and returns,
all six predicates with negative/zero/positive comparisons, exact
continuations and state preservation on untaken paths. Its opaque
call bus implements a logical LIFO continuation model, not an
architectural stack. The optional original-image replay
`--call-return <entry-word> <callee-word>` checks the actual CALL/RET
sequence and a leaf RET in the original G4E, Jio and Qin XDSP0
variants; addresses are hexadecimal word addresses.

`VerifyXdspNumericDataflow.java` executes native p-code with an independent
normal-range signed40 payload interpretation. It checks full-width
mathematical candidates, selector aliases, out-of-range results,
unresolved modes and raw repeat operands. Its optional original-routine
replay accepts `--complex <entry-word>`, or `--cordic`, `--divide`,
`--normalize <entry-word> <end-word> [random-cases]` with hexadecimal word
addresses, on an imported normalized image. The `--popcount` mode uses
the same arguments, with the end word denoting the final store (execution
stops immediately before it). Its two independent eight-bit input words
at logical 0x40de/0x40df are compared against Java's population count,
and both inclusive immediate-repeat loops are replayed. The scalar shift
fallback is forbidden in original arithmetic-routine replay, so the
division and population-count results depend on native SHIFT_R p-code. For branch/repeat replay,
the test harness supplies the previously corroborated comparison and
inclusive repeat behavior, and the known table/constants. These are
test hypotheses rather than native flag, memory or loop implementations.
The original Q19 complex helpers agree with independent rounded complex
multiplication on 30,375 cases across nine images. Native branch/repeat
replay also passes 9,432 CORDIC cases (nine variants; maximum error
2.694 Q14 LSB), 17,251 rounded divisions (13 variants) and 3,345
normalizations (three variants). These counts refer to the deterministic
boundary and seeded random inputs used in the p-code replay, separate
from the larger earlier restricted-model sweeps. Physical accumulator
representation, saturation, guard bits, and exceptional behavior remain
unresolved.

The packaged smoke test executes all register pair selectors and
lane selectors, distinct and aliased GPR pairs, both logical memory
domains, observed and opaque increment updates, both predicate
outcomes and both possible destructive-scan priorities. Tests
verify actual dataflow and preserve the unresolved modes rather
than claiming silicon behavior.

Packaged-language fixture adds 358 operand/layout and 4480 scalar
result tests, including all selector pairs for CLZ and XOR and
non-overflow unary results.

### Sierra 9x15 embedded executable headers

The big-endian word at CWE offset `0x100` is the complemented IEEE CRC-32
of bytes `0x000..0x0ff`, not a constant magic. The conventional magic is
its value for an all-zero prefix. MC8805 SWI9X15C 05.05.16.00 and
05.05.58.00 contain DSP2 ELF headers and SBL2 Qualcomm MBN headers in this
prefix. Where the executable header declares the payload boundary at
`0x190`, preserve the entire CWE header ahead of the decoded payload.
DSP2 can then be imported directly as a Hexagon ELF instead of YAFFS2.

### ARM inline Thumb dispatch tables

`RecoverArmInlineSwitches.java output.tsv [--annotate]` recognizes the ARM
interworking byte-table dispatch helper (unsigned index in r3, count at LR-1,
default in the final slot). It scans initialized executable bytes, including
not-yet-disassembled Thumb BLX call sites, and validates table extents and
executable case destinations. The report retains ordered duplicate cases and
the default destination. Optional annotation adds comments and bookmarks only
at already decoded calls; it deliberately does not replace code or override
control flow, since a normal BLX fallthrough is not a valid representation of
the helper's inline table.

### Experimental Qualcomm GNSS sequencer language

The secondary GNSS processing engine has a 32-bit little-endian word format
distinct from the modem's ARM or Hexagon instruction set. Cross-generation
comparison confirms that class 5 words with a nonzero selector encode an
absolute word index in bits 15:7. The meaning of the selector, the all-zero
class 5 encoding, and the other opcode families remains unknown.

Import an extracted instruction RAM image as raw binary at address zero with
language `QCOM_GNSS_SEQ:LE:32:experimental`. Then run
`AnalyzeQualcommGnssSequencer.java output.tsv 0 word-count` to disassemble and
report observed fields. Addresses are byte offsets, whereas the encoded
targets are word indices. The script annotates in-range indexed destinations
without inventing branch predicates, return semantics, registers or an ABI.
All instruction execution semantics are deliberately unimplemented. Zero
words are not assumed to be NOPs. The packaged decoder is tested using
synthetic encodings, including every observed target-index value.

### SC9820E TL420 main modem DSPs

Import the normalized GDSP or LDSP payload as `DATA:LE:64:default`, using
raw binary base `0x89620000` (GDSP) or `0x89880000` (LDSP). Extract the
DHTB payload first if wrapped. Then run:

```sh
analyzeHeadless /path/to/projects gdsp -process gdsp.bin -noanalysis \
  -postScript AnnotateUnisocTl420Image.java gdsp /path/to/gdsp.bin report.tsv --apply
```

Use `ldsp` for the LTE payload. Both layouts are corroborated by the boot
anchors and relocation metadata in G4E, Qin and Jio firmware. GDSP file
`0x4e800..0x6e7ff` and LDSP file `0x2400..0x723ff` map into a separate
byte-addressed local program overlay at zero. The original source bytes are
preserved. The report distinguishes full direct halfword operands, immediate
byte/word pointers, recurring indirect-access sequences and relative target
anchors. Exact `A700/A740/A780/A7C0` forms use an 18-bit absolute word
address (opcode bits 7:6 supply address bits 17:16). `VECTOR_TARGET` marks
recognized aligned slots in the sparse local vector region; `ABSOLUTE_TARGET`
marks additional plausible local targets. Low-bit opcode variants remain
unresolved. Both kinds create analysis data references, not executable flow.
Bookmarks and analysis data references do not establish executable
instruction boundaries, direction of indirect access, or control flow. This
is not the XDSP language and does not provide TL420 P-code. Omit `--apply`
for report-only operation. `MASK_EFFECT` rows additionally summarize complete
same-address wide read/mask/write candidates and narrow bit-test/clear groups.
The latter recognize corroborated ordered and shifted operand layouts: the
16-bit complement mask may appear after the store-shaped words. They are
sequence annotations, not unconditional stores or resolved branch semantics.
No vendor firmware is redistributed.

CWE extraction accepts at most 64 nested container levels and 100,000 indexed
entries. Compressed leaf output (including any preserved executable header)
must fit in an unsigned 32-bit byte extent; an oversized expansion fails
instead of returning a truncated file. Component names must be safe four-byte
ASCII identifiers. These are parser resource limits, not claims about the
format's hardware limits.
