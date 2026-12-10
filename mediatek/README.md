# mtk-mddb-tools

Ghidra extension and command-line tools for MediaTek Catcher/META modem databases (`MDDB_*.EDB`).

This started while reverse-engineering a Fibocom FM350-GL / MediaTek T700 modem. The shipping firmware contains a roughly 10 MB `MDDB_InfoCustomAppSrcP_MT6880_*.EDB`; it turns out to be a small `CATD` container around a perfectly ordinary RocksDB:

```text
CATD
├── DATAI  -- raw LZMA1 --> packed RocksDB directory
└── DATAA  -- raw LZMA1 --> companion trace/category metadata
```

On the tested MT6880 database, `DATAI` reconstructs 18 RocksDB column families including `sp`, `trace`, `type`, `struct`, `enum`, `message`, `file`, `l1module`, `l1filter`, and `nvram`.

The Ghidra plugin is the main interface. It opens an EDB directly, searches the database, decodes the common packed string-reference, enum, struct, union, and array representations, maps names back into the current program, follows Ghidra xrefs into code, imports decoded schemas as real Ghidra data types, and can annotate matching code.

No modem firmware or extracted vendor database content is included in this repository.

## Ghidra extension

### Install

Download the release zip matching the machine running Ghidra:

- `linux64`
- `win64`
- `osx` (contains both x86-64 and arm64 RocksDB natives)

In Ghidra 12.2:

1. **File → Install Extensions...**
2. Add/select the downloaded `mtk-mddb-tools-<release>-ghidra-12.2-<platform>.zip`.
3. Restart Ghidra.
4. If necessary, enable **MediaTek MDDB** in **File → Configure...**.
5. Use **Tools → MediaTek MDDB → Open EDB...** from CodeBrowser.

### What the plugin does

The dockable **MediaTek MDDB** browser provides:

- direct opening of `CATD` `.EDB` files or previously extracted RocksDB directories;
- read-only search across all column families or one selected family;
- readable context around binary RocksDB values;
- MediaTek packed string-pool reference decoding (`14-bit bucket + 18-bit byte offset`);
- structural discovery and decoding of the MDDB enum member table across the observed header variants;
- enum/type-name backreferences where the database exposes them;
- typedef-chain and tagged struct/union resolution, including field offsets and field types for the common MDDB layout;
- **Find in Program** for exact firmware string matches;
- **Go to Code Xref** to jump from a matched firmware string to code using Ghidra's reference database;
- **Annotate Program** to add analysis labels, comments, and bookmarks at strings and code xrefs;
- **Import MDDB Type** to materialize a selected decoded struct/union or enum in the current program under `/MediaTek MDDB`, recursively importing nested decoded members and preserving validated array counts.

For example, the tested FM350/T700 MDDB decodes:

```text
urf_test_cmd_type = 0x58  URF_TEST_CMD_TRIGGER_IQ_DUMP_MODE_V3
urf_test_cmd_type = 0x59  URF_TEST_CMD_GET_IQ_DUMP_RESULT_V3
urf_test_cmd_type = 0x28  URF_TEST_CMD_SET_RX_ANTENNA
FT_MESSAGE_ID = 0x43     FT_URF_TEST_REQ_ID
FT_MESSAGE_ID = 0x44     FT_URF_TEST_CNF_ID
```

The same database exposes the corresponding request/confirmation vocabulary, including:

```text
UTSTReqTriggerIqDumpModeV3lp       trigger_iq_dump_v3_lp
UTSTCnfTriggerIqDumpModeV3lp       cnf_trigger_iq_dump_v3_lp
UTSTCnfGetIqDumpResultV3lp         cnf_get_iq_data_v3_lp
u_trigger_iq_dump_mode_v3_req_param_struct
u_trigger_iq_dump_mode_v3_cnf_param_struct
u_get_iq_dump_result_v3_req_param_struct
u_get_iq_dump_result_v3_cnf_param_struct
```

Those names are also keys into the `type` column family. Following the type-alias chain into the tagged `struct` records recovers the concrete IQ payload layouts in the tested MT6880 database:

```c
// URF_TEST_CMD_TRIGGER_IQ_DUMP_MODE_V3 = 0x58
struct u_trigger_iq_dump_mode_v3_req_param_struct { // size 4, align 2
    kal_uint16 enable_iq_dump; // +0x0
    kal_uint16 ant_idx;        // +0x2
};
struct u_trigger_iq_dump_mode_v3_cnf_param_struct { // size 2, align 2
    kal_uint16 dump_status;    // +0x0
};

// URF_TEST_CMD_GET_IQ_DUMP_RESULT_V3 = 0x59
struct u_get_iq_dump_result_v3_req_param_struct { // size 1, align 1
    kal_bool get_result;       // +0x0
};
struct u_get_iq_dump_result_v3_cnf_param_struct { // size 4, align 2
    kal_uint16 is_data_ready;       // +0x0
    kal_uint16 data_section_length; // +0x2
};
```

The result PDU resolves one level further. `u_get_iq_dump_result_v3_cnf_pdu_struct` is 32,768 bytes and contains `UTSTCnfGetIqDumpResultV3pb iq_dump_result[8192]`. The element type is exactly four bytes:

```c
struct UTSTCnfGetIqDumpResultV3pb {
    kal_int16 i_data; // +0x0
    kal_int16 q_data; // +0x2
};
```

So the shipping MDDB explicitly describes a result buffer of **8192 complex signed-16-bit I/Q samples**. The array count comes from the array field descriptor (`0x2000`), not from guessing based on the 32 KiB total size.

Selecting that schema result and clicking **Import MDDB Type** creates `/MediaTek MDDB/u_get_iq_dump_result_v3_cnf_pdu_struct` as a real 32 KiB Ghidra structure containing an 8192-element array of the real four-byte `UTSTCnfGetIqDumpResultV3pb` structure. Selecting the IQ command enum member similarly imports `/MediaTek MDDB/URfTestCmdType` (the schema browser also exposes `urf_test_cmd_type` as an alias/tag); on the tested database it contains 105 members, including `0x58` and `0x59`. The importer maps common MediaTek scalar typedefs to Ghidra integer/boolean types and uses exact-size undefined fields for types that have not yet been decoded.

The plugin derives these from MDDB rather than hard-coding the names. Unknown generations or record layouts still stay raw instead of being guessed.

### Program integration tested on FM350

Against a fully analyzed nanoMIPS FM350 image, the plugin's bridge from MDDB/debug vocabulary to Ghidra code was exercised end-to-end. The canonical low-mirror inventory finds two `dhl_inject_string` occurrences (`0x01632104` and `0x01da02e8`) and an existing reference at `0x0021c4ac`. It also finds `NL1_RXDFE_TRIGGER_IQ_DUMP` at `0x016a4558` even though this persisted analysis has no recovered code xref for that generated debug-name string. That distinction is intentional: raw firmware vocabulary is retained independently of Ghidra's current reference recovery.

Runtime-alias references are still followed when they exist. For example, `CCISMRx` is stored in the low mirror but the analyzed reference is in the `0x90000000` runtime alias; the tracer reports the raw high address as well as its canonical low offset. Data-type import was also exercised against a disposable copy of the analyzed FM350 project: Ghidra independently reported a 32,768-byte IQ-result PDU, an 8192-element array with four-byte elements, `i_data`/`q_data` at offsets 0/2, and a 105-member RF-test enum with the expected `0x58`/`0x59` values. The canonical analysis project was not modified by that test.

### Cross-build firmware diff

The MDDB browser also has **Compare EDB...**, which compares RocksDB column-family structure, decoded string-pool vocabulary, and named enum ABIs semantically so build-local keys and string offsets do not masquerade as API changes. Enum changes are normalized by member name and reported as additions, removals, or renumberings; inserting one enum member no longer makes every following numeric value look like an unrelated deletion/addition pair.

For analyzed modem programs, the bundled **CompareMtkBuilds.java** script intersects the two MDDB vocabularies and uses shared strings as semantic anchors into both Ghidra programs. It also inventories raw null-terminated ASCII directly from initialized memory, so strings do not disappear merely because lean auto-analysis failed to define a `StringDataType`. Raw program strings are compared as sets and as constant-address-delta runs, which exposes large relinked regions even when function boundaries move. It FID-hashes all non-thunk functions, reports exact-match coverage, and exports every unique one-to-one full-FID match as an address pair rather than only counting them. An optional BSim pass is restricted to the MDDB-anchored pairs instead of doing a blind all-functions quadratic comparison.

NCC's MediaTek loader maps the same `md1rom` bytes at both a low `mirror` block and a `main` runtime alias at `0x90000000`. The entry point and imported debug symbols live in `mirror`, while absolute modem pointers normally target `main`. Raw strings and Version Tracking use the low mirror once, but FID/string anchoring deduplicates the **union of both function analyses by md1rom offset**: a low/symbolized function wins when both aliases found it, while genuinely runtime-only functions are retained. References are checked through both aliases and report canonical low offsets. Programs without that loader layout fall back to all loaded initialized blocks.

With `--vt`, the same script additionally runs Ghidra's Version Tracking correlators in a transient session: exact byte/instruction/mnemonic matches, conservative operand-based disambiguation of duplicate exact-instruction groups, then function/reference correlation seeded by accepted matches. Duplicate candidates are accepted only when scalar/address operand maps are unique in both directions and the pair actually came from Ghidra's duplicate-instruction match set. The session may accept associations internally so later correlators can use them, but **no markup application task is run**; the comparator also asserts that neither input Program's modification number changed.

On the persisted FM350 full `.17` versus GL16 `.19` corpus, a `-noanalysis --vt` run with the canonical mirror/runtime-alias view found **38,324 shared firmware strings**, **17,225 identical / 88 changed named enums**, **6,762 functions covered by a matching full FID**, **5,654 unique one-to-one full-FID pairs**, **5,631 accepted VT function associations**, and **3,476 accepted VT data associations**. For the RF/debug tracer's current needle set, 40 of 48 referenced source functions map to GL16 by unique FID or accepted VT (39 by each method independently, 38 by both); that includes 14/18 ENDC functions, 20/23 ETDPD functions, the recovered RXDFE function, and all four recovered TXDFE functions. These are validation figures for this corpus, not baked-in matching thresholds or expectations.

The bundled **MtkDiffAnalysis.java** pre-analysis preset keeps function discovery, strings, references, constant propagation and shared-return recovery while disabling decompiler-heavy presentation passes that do not affect this comparison. Use the same preset on both builds for a reproducible corpus.

The bundled **TraceMtkProgramStrings.java** script searches that same raw firmware-string inventory for case-insensitive substrings, reports existing code references, and emits one-hop caller/callee edges for referenced functions. Raw strings with no code xref are preserved in the report rather than silently disappearing; this matters for generated MediaTek feature/trace-name catalogs that exist as metadata rather than ordinary C string literals.

Headless runs accept the target Ghidra project path, source EDB, target EDB, output TSV, plus optional `--bsim` and `--vt` flags. The TSV contains raw column-family deltas, semantic enum/member deltas, a single-pass raw firmware-string vocabulary diff, long identical string runs that moved by a constant address delta, global FID coverage, explicit exact-FID address pairs, MDDB-anchored pairs, and optional Version Tracking / BSim results. The raw-string scanner uses the canonical comparison memory scope rather than only Ghidra-defined strings, so generated feature/debug catalogs survive lean analysis.

For an already-analyzed persisted corpus, pass **`-noanalysis`** to `analyzeHeadless` when running `CompareMtkBuilds.java` or `TraceMtkProgramStrings.java`. Otherwise Ghidra runs auto-analysis again in memory before the post-script—even with `-readOnly`—which can change discovered function/reference sets for that invocation and then discard those changes. Use `MtkDiffAnalysis.java` while creating/updating the corpus; use `-noanalysis` for reproducible comparisons of the saved state. This workflow is intended for normal vendor point releases where linking and layout churn make raw block diffs misleading.

## Command-line tools

The original extraction/query tools remain useful for scripting and bulk archaeology.

From the repository root, using Java 25:

```bash
./gradlew :cli:installDist
```

Extract an EDB:

```bash
cli/build/install/mtk-mddb-cli-linux64/bin/mtk-mddb extract modem.EDB -o out
```

Search an EDB directly:

```bash
cli/build/install/mtk-mddb-cli-linux64/bin/mtk-mddb query modem.EDB IQ_DUMP
cli/build/install/mtk-mddb-cli-linux64/bin/mtk-mddb query modem.EDB URF_TEST_CMD --cf sp --limit 20
```

An extraction contains:

```text
out/
├── DATAA.bin
├── manifest.json
└── rocksdb/
    ├── CURRENT
    ├── MANIFEST-...
    ├── OPTIONS-...
    ├── *.sst
    └── sp/*.sst
```

The tested MediaTek package places several SSTs under `sp/` while its RocksDB manifest refers to their basenames. Both the CLI and Ghidra plugin create a temporary compatibility view for RocksDB and leave the faithful extraction untouched.

## Format notes

Currently decoded and validated:

- `CATD` section descriptors for `DATAI` / `DATAA`;
- MediaTek's five-byte LZMA1 properties/dictionary prefix followed by a raw LZMA stream;
- the packed-file chain inside `DATAI`;
- reconstruction of the embedded RocksDB directory;
- all RocksDB column families in raw read-only mode;
- the `sp` pool's packed `14-bit bucket + 18-bit byte offset` references;
- enum member tables as `count × (u32 value, u32 string_ref)`, with the table boundary recovered structurally rather than assuming one header size (the tested database uses 23-, 27-, 35-, and 55-byte variants);
- reverse links from enum record → type record → exposed enum/type names when present;
- type-alias chains whose packed string refs are themselves `type` keys;
- tagged struct/union keys (`0x61 || string_ref` / `0x62 || string_ref`) and the common field descriptors used by the tested MT6880 database.

The extractor rejects path traversal, duplicate archive names, invalid section bounds, inconsistent decompressed sizes, and malformed LZMA properties.

`DATAA` is retained and decoded from LZMA, but its trace/category record format is not yet promoted into a typed UI because it is separate from the RocksDB schema used for the features above.

## Compatibility

Tested against:

- Ghidra 12.2 / Java 25;
- production Fibocom FM350-GL / MediaTek MT6880 firmware family `81600.0000.00.29.23.x`;
- production Fibocom FM350-GL-16 / MediaTek MT6880 firmware family `11600.0000.00.29.23.x`, including cross-build comparison against the `81600` family;
- Linux x86-64 locally;
- platform-specific RocksDB JNI release artifacts for Linux, Windows, and macOS are built by CI.

Other MediaTek Catcher/META generations may use related but different layouts. Unsupported or malformed containers should fail loudly instead of being guessed at.

## Development

Headless core and CLI checks (from the repository root):

```bash
./gradlew --no-daemon check :cli:distZip
```

Build the Ghidra extension against an installed Ghidra 12.2:

```bash
./gradlew :mtk-mddb-tools:packageExtension --no-daemon -PghidraInstallDir=/path/to/ghidra_12.2_PUBLIC -ProcksdbPlatform=linux64
```

Select `linux64`, `win64`, or `osx` with the Gradle property (default: host platform). Invoke the same task separately for each release platform; Gradle synchronizes the generated `lib/` directory and verifies the exact output in `dist/`. No manual clean or archive renaming is required. The Ghidra distribution is selected through the explicit `-PghidraInstallDir` property.

## CONNAC connectivity firmware

Import a complete, uncompressed firmware binary as a raw program at file offset
zero, with auto-analysis disabled. Run `AnnotateConnacFirmware.java` using
`RAM`, `WIFI_PATCH`, or `BT_PATCH`. The script labels the region descriptors,
payloads and RAM metadata; it disables execution on the raw container block so
ciphertext is not mistaken for CPU instructions. Load addresses and flags are
preserved in comments. CPU architecture, cryptographic transforms and code/data
permissions must be established separately before creating an executable image.

The shared parser follows the packed layouts in Linux `mt76_connac_mcu.h`
and `btmtk.c`: RAM trailers/regions and Bluetooth patch headers are little-endian;
Wi-Fi patch headers are big-endian. The standalone CLI exposes the same parser.

Bluetooth descriptors additionally retain the section kind, download-mode/CRC
flags and section CRC. MT6639's upstream Bluetooth driver selects only sections
with nonzero download length and low download-mode byte equal to one; other
sections remain visible for offline inspection, not identified as BT code.

### MediaTek television PKG (0x170 record chain)

The read-only `mtktvpkg` filesystem indexes the newer MediaTek TV package
variant observed in a Changhong Android 9 / m5621 service image. It preserves
the 0x170-byte opaque package header, each original record (including flags
and 48-byte opaque prefix), and clear payloads with bounded iMtK metadata.
An encrypted record remains a raw record; no signature validation or
authentication is performed. For the segmented clear payload variant, the
initial 1 MiB and LZ4/zero blocks can be reconstructed lazily as
`decoded.img`. Unknown compression variants remain raw. The 32-bit block
check word is retained as metadata; its integrity algorithm is not established.
Raw LZ4 blocks above 64 MiB are not decoded by the in-memory block decoder.
Detection validates the complete record chain rather than relying on a filename.

The same parser is available in the CLI via `tv-pkg` (JSON record index) and
`tv-extract` (zero-based clear record index, new output file). Example:
`mtk-mddb tv-extract firmware.pkg 17 vendor.img` for the tested Kogan image.

Format evidence: public Kogan service image (KALED32RH9210STA / KALED40RF9220STA /
KALED40RF9210STA), SHA-256
`0c473b28382cf9a42ec80b1251943190151a829d0320e0c55b42da80f479d56f`.
The original package is not distributed with the project.
### Realtek WLAN firmware containers

Import an rtw89 MFW container or standalone vendor download image as a raw binary
with auto-analysis disabled. Run `AnnotateRtw89Firmware.java` to annotate the
container, section descriptors, diagnostic dictionaries and named auxiliary elements.
Element annotations include analog-die ID (AID), element-specific selector and
embedded BBMCU download sections. Separate board-element packages (signature
0xfe) are supported in annotation-only mode. Embedded BBMCU payloads are not
assumed to use the host WLAN CPU's instruction set.
An optional zero-based suit index maps its payloads at the firmware CPU addresses;
select the confirmed CPU language first (RV32 little endian for RTL8852C and
RTL8922A/D/DS; MIPS32 little endian for RTL8851B/RTL8852B/BT; MIPS16e
little endian for RTL8852A). Do not apply a WLAN CPU language to BBMCU data.
A second argument, `analyze`, starts Ghidra analysis after mapping.
Standalone firmware does not encode the outer MFW cut or image category.
Checksums, security sections and trailers are retained in the raw image,
not mapped into runtime memory. Security records can share download addresses. This parser does not verify signatures.

For the RTL8922A BBMCU0 type-10 payload, extract the 32768-byte BwfR image
from its enclosing download suit and import it as a raw RV32 little-endian
binary with analysis disabled. Run `MapRtw89Bbmcu.java` before analysis.
The BwfR header describes CPU-local text and packed initialized data, distinct
from the outer download address. The importer maps those regions separately;
it does not infer a BSS extent, peripheral map, or ROM contents.

Realtek PHY element annotations include declared RFE/package/revision profiles,
selected record counts and distinct address counts, plus sparse RF calibration
format dictionaries. These are offline analysis summaries, with no register
programming or hardware access. A sequence digest preserves record order and
repeated addresses for comparisons between firmware revisions.

NCTL calibration program windows are recognized using matched transfer
delimiters, not by guessing an ISA or assuming all contiguous register tables
are code. The annotations distinguish uploaded words from trailing repeated
0x3000 halfwords. Host upload addresses are not asserted to be CPU addresses.

### MediaTek GNSS DSP

Open a firmware library such as `libmnl.so` in the filesystem browser and
choose **MediaTek GNSS DSP images in ELF**. Structurally identified candidates
are exposed as individual encoded .dsp containers, named by original file offset
and load address. Automatic ELF probing is bounded to 64 MiB; use the standalone
CLI scanner for other sources. Import a candidate directly using **MediaTek GNSS
DSP (additive container)**, or import an already extracted standalone container.

The loader subtracts the header key modulo 65536 from every payload word,
maps CODE at its word-addressed load address, marks entry vectors and dispatch
stubs and creates a separate uninitialized logical DATA space. Run standard
analysis, then `AnalyzeMtkGnssDsp.java` to export a TSV of explicit long data
loads/stores, decoded control flow (including unmapped candidate ROM targets)
and block-repeat bounds/counts. Unresolved data space is not claimed to be RAM,
nor are individual addresses identified as physical MMIO by the loader.

The bundled `MTK_GNSS_TEAK:LE:16:default` language adapts the pinned upstream
Teak processor specification to remove Nintendo-specific memory and vector
defaults. MediaTek ABI, exact core variant and hardware semantics are
provisional; block repeat backedges are exported as evidence because the
upstream SLEIGH cannot express them in p-code. The scanner does not identify
the chipset selected by a host library. No vendor firmware is distributed.

The evidence script accepts an optional second output path for a complete
instruction listing with raw bytes, function entry and delay-slot membership.
The MediaTek model decodes delayed returns with two fetched words, including
the one two-word and two single-word forms observed in firmware. This avoids
dropping register stores and arithmetic performed immediately before return.

Complete relocation-independent signatures of recovered DSP algorithms are
recognized during import: nominal Hz-to-tuning-word conversion, common frequency
correction, divmod by 1023 and 20, and navigation-bit alignment. The alignment
recognizer checks complete variants, captures logical context count and PAGE
base, verifies relocated internal branch destinations, and reports arithmetic
call targets without asserting their contents when unmapped. Signatures seed
entry points; they do not prove runtime execution or a physical clock.

The optional third output path of `AnalyzeMtkGnssDsp.java` produces a memory
effect TSV from instruction-local P-code dataflow. It reports CODE/DATA reads
and writes, absolute word offsets, PAGE-relative offsets, or unresolved dynamic
addresses, and access width in bytes. At internal branches, only expressions
that agree on every incoming path remain known. No cross-instruction register
propagation is assumed. Delay-slot owners include slot effects, marked
`including_slots`; individual slot rows are marked `slot`. These are static
P-code operations, not execution counts or physical MMIO classifications.

### MT6761/MT8766 modem MD32 DSP

Import the original GFH/DSP! `md1dsp` using **MediaTek modem DSP (MD32 group)**.
Choose RAKE or SCQ16 and an optional overlay index (RAKE: 0 FDD, 1 C2K;
SCQ16: 0 LTE, 1 FDD, 2 TDD, 3 C2K; -1 resident only).
The loader checks container integrity, normalizes the instruction stream with
the separate vector and instruction XOR masks, maps PMEM and DMEM separately,
and labels vector targets. It maps only one mutually exclusive overlay per program.

Headless example:

```sh
analyzeHeadless /path/to/projects modem-rake -import md1dsp \
  -loader MtkModemDspLoader -loader-dspGroup RAKE -loader-overlayIndex 0 \
  -postScript ImportMtkModemDspSymbols.java /path/to/dsp-symbols.txt
```

The optional symbol script accepts the sectioned DSP symbol dump from
`mtk_bp`, importing only resident and selected overlay symbols.
The included MD32 processor is derived from cyrozap's Apache-2.0
Ghidra model. SCQ16 has a separate native scalar-pair profile; unclassified
32-bit vector operations retain the exact raw word as a visible
`vop_unknown` instruction and opaque p-code user operation. This allows
scalar control-flow analysis to continue through vector kernels. It does
not model vector arithmetic, vector state or memory side effects, and is
not suitable for emulating those kernels. The scalar hardware-loop model
preserves the loop back edge, including both variable-width delay instructions,
and uses a provisional three-entry logical start/end/count stack. It does not
model undocumented LF flags, interrupts within active loops, or silicon behavior
for dynamically modified loop registers or zero trip counts. SCQ16 vector
synchronization and idle wait are represented by distinct opaque userops.
RAKE and SCQ16 register bitfield updates and signed min/max have explicit
semantics, including aliased operands. Full-width add/sub/addx/subx carry
chains, signed/unsigned division, variable-width sign extension and rotations
are modeled using vendor compiler evidence; see [arithmetic semantics](third-party/md32/ARITHMETIC.md) for
the logical condition register and exceptional division limitations. Scalar rounding operations retain their
source, control and destination as opaque userops; their numerical rounding
and saturation rules are not yet modeled.
USIP has a separate ISA and is
not imported as MD32.

### CASIC GNSS firmware

The CASIC URANUS6 GNSS firmware loader accepts UBF containers, raw GNS
images and aligned navigation images embedded in flash dumps. It validates
all concatenated package XOR trailers when present, locates a unique
navigation image using the vector table, startup epilogue and internal CRC,
then reconstructs the address-dependent word transform using the
compiler startup table, maps the Cortex-M image and zero-init RAM, and seeds
the interrupt vectors. Detection is structural for the recovered layout; it
does not claim support for unrelated package generations. Raw input offsets
are file offsets, not asserted physical flash addresses. The decoded
image is intended for analysis rather than programming.

For the verified AT6668 V6.3.8.0 specimen, run `AnnotateCasicFirmware.java`
after analysis. The script checks the decoded image SHA-256 before applying
measurement, timepulse, tracking-loop, symbol synchronization, PRN, acquisition
and correlation labels and comments. It also maps five observed volatile MMIO
ranges with typed register-bank layouts, leaving unknown offsets undefined and
preserving existing mappings.
It does not infer that other URANUS builds share those addresses.

### MT6761/MT8766 SSPM power-management MD32

Open either the original `sspm-verified.img` partition or its extracted
`tinysys-sspm` PT payload using **MediaTek SSPM (MT6761 MD32)**. The loader
validates the nested section extents and the resident 32-instruction relative
branch vector table, maps the resident program at PMEM:0 and initialized data
immediately after the resident program in DMEM, and maps the optional DDR-backed
CPM section at PMEM:0x16000. The latter follows the MT6761 preloader's 96 KiB
TCM/8 KiB DDR remap configuration and is corroborated by the reference binary's
resident-to-CPM control transfer. Diagnostic XFILE is not executable and is
left in the original container. The loader does not infer a BSS extent,
authenticate the signature, or assert compatibility with newer SSPM ISAs.
Raw modem MD32 vectors are separate bare halfword indexes, not SSPM branch
instructions. Packaged smoke verification exercises both formats.

### MT6761/MT8766 USIP resident evidence

Open the original `md1dsp` using **MediaTek modem DSP (USIP resident
evidence)** and select USIP core 0 or 1. This imports original resident
bytes in a raw big-endian DATA program at image-relative byte offsets.
USIP instruction-slot allocation, separate local/overlay address spaces and
register semantics are not yet sufficiently known for a general processor
specification; the loader deliberately creates no fake instructions.

Run `AnnotateMtkUsipFirmware.java` with the sectioned DSP symbol dump
from `mtk_bp`. It imports only absolute resident symbols for the chosen
core, adds candidate direct-control-transfer references to named entries,
and annotates recognized shared accessors, DDL queries and diagnostic
patterns. Symbol-bounded packet recovery rejects transfer-like words
inside complete packets and records whether each remaining candidate
begins a packet or has an unknown boundary. This does not establish
instruction-slot ownership or control flow. References are DATA evidence,
not recovered Ghidra call edges.
Other cores, local TCM symbols and mutually exclusive overlays are excluded.
The original encoded operands remain available for independent checking.

### MT6761/MT8766 SCP Cortex-M4 firmware

Open the stock `scp-verified.img` partition (or a named main-image wrapper)
using **MediaTek SCP (MT6761 Cortex-M4)**. The loader finds the bootstrap and
main image by their extended MTK headers, validates Cortex-M vectors, and maps
the main program at 0x800 in the 256 KiB TCM. Thumb interrupt handlers receive
entry points; the stored bytes beyond TCM are deliberately non-executable.

For the MT6761 GCC sensor-overlay initializer pattern, the loader also recovers
the dynamically initialized descriptor fields from Thumb literal-load/store
instructions. It requires a consistent same-slot fallback address, valid
entry points, and coverage of the nonzero extended image. Distinct overlays
are imported into separate Ghidra address spaces at their shared runtime VMA.
Unrecognized layouts retain the storage bytes without guessing executable
addresses. Tested against the Lenovo TB-8505X stock partition (MXC4005X and
STK8BA5X alternate accelerometer drivers); no hard-coded sensor names or stock
partition offsets. This is not a signature verifier or an assertion of
compatibility with arbitrary later SCP families.

### Stripped MIPS ELF procedure recovery

Use `RecoverMipsElfProcedures.java` before auto-analysis (headless
`-preScript RecoverMipsElfProcedures.java`) on linked MIPS ELFs containing
GNU .pdr metadata. The script seeds validated function entries and
compressed ISA modes before following calls, and reports conflicts instead
of clearing existing disassembly. See
[the microMIPS tooling notes](../tooling/ghidra-micromips/README.md) for
a separate Ghidra system-instruction repair and behavioral tests.

### DSP Group DBMDx boot streams (DBMD8)

The **DSP Group DBMDx word-addressed boot stream** loader imports verified
little-endian 0x5a01/0x5a02 records into separate 16-bit-word-addressed PMEM
and DMEM spaces. It validates record extents, the additive 32-bit boot
checksum, non-overlapping mappings, and a mapped reset-vector target.
A program-memory address is a word address, not a byte offset.
Blocks remain non-executable by default because only a small subset of the
TL3/Quark instruction model is recovered. Explicit disassembly decodes
absolute branches, relative control-flow candidates and FC48 immediates;
absolute and FC59 relative jumps have control-flow p-code, FC5B and short
relative calls have call-flow p-code, and 4580 has return-flow p-code.
Unresolved link and return-target semantics are explicit user operations;
the loader makes no claim of a recovered ABI.

The CLI provides `dbmdx-info <image.bin>` (memory map, reset vector and
raw absolute branch candidates) and
`dbmdx-rechecksum <image.bin> <new-image.bin>` (repair the checksum after
intentional modifications without overwriting existing files). The checksum
sums command bytes, unsigned 32-bit count/address fields, unsigned LE16
payload words, and the checksum request 0x5a+0x0e, modulo 2^32.
The validated scope is the DBMD8 boot-stream variants, not acoustic model
or ASRP tuning files. No authentication or hardware execution is implied.

The DBMD8 index also reports absolute control-flow candidates with 18-bit
word targets (0x0e prefix, high address bits 6–7), signed 16-bit relative
candidates (D29B/D69B/DA9B/DE9B), and signed 32-bit relative candidates
(FC59/FC5B with the observed selectors). Relative operands are measured from
the end of their respective instruction. FC48 high-word-first immediates
are indexed separately. The raw scans deliberately retain unmapped
targets and do not claim instruction boundaries or condition semantics.
The named register-dump arguments are recovered from both 16- and 32-bit
string references; audio and peripheral bus addresses may overlap. The
loader adds these diagnostic strings as data references and comments,
without manufacturing register widths or mapping unverified memory ranges.

DBMD8 SAR-DDF filter descriptors are independently identified through
their coefficient pointers and normalization. `dbmdx-info` includes the
six raw descriptor words, the half of the symmetric unsigned 18-bit FIR,
four signed 18-bit Q16 biquads, stored/computed normalization, pointer
tables and direct coefficient uploads. The FIR generator
`dbmdx-sinc5 <even-averaging-factor>` returns JSON with the first half of
the five-boxcar convolution, scaled by the 18-bit peak and 23-bit
total-sum limits before rounding, and its exact normalization.
All 33 descriptors in three independent firmware builds reproduce the
coefficient arrays. An older alternative descriptor has a differing
stored normalization; both values are preserved. These are digital filter
parameters, not a claim about the ADC resolution or conversion rate.

Register-access indexing distinguishes FA40 indirect peripheral access
from FC50 direct data/audio access. It resolves contiguous literal loads
without propagating across unknown opcodes, retains unresolved candidates,
and annotates named diagnostic banks and mapped data references in Ghidra.
Register widths, side effects and timer tick rates remain unverified.

SAR descriptor word 1 encodes candidate first-stage decimation minus one
in bits 15:10 and second-stage decimation minus one in bits 9:5. All 33
stock descriptors corroborate these fields through FIR shape and IIR
bandwidth. The JSON report includes both factors, their product, linear
filter response (-3 dB crossing, attenuation at output Nyquist), and
FIR group delay in input samples. These are sample-rate-normalized models,
not measured ADC rates or fixed-point arithmetic simulations.

The control-flow index also recognizes FE19 conditional relative branches
(three words, signed 16-bit displacement from instruction end) and FC58
absolute delayed branches (four words, 18-bit target). Candidate delay
instruction counts are bits 11:10 of the four short call opcodes and
bits 14:13 of the extended flow selectors. Diagnostic call arguments
corroborate the counts even when a delayed instruction occupies multiple
words. The partial SLEIGH decoder preserves raw selectors; variable-length
delay-slot execution order and condition predicates are not modeled.

Arithmetic indexing recovers candidate bitfield extracts (FF00–FF07),
signed-count shifts (FF88–FF8F), 32-bit immediate AND/OR/clear operations
(FC00/FC08/FC28), and short clear masks. The variable-slot index includes
short reads/writes and extended writes; its slots are encoded operands,
not verified physical data addresses. Delayed diagnostic calls associate
slots with format strings without assuming a fixed build-specific address.
The loader adds these associations and contiguous read/modify/write
mask-update comments. The latter report a 32-bit symbolic update
`(old & preserve_mask) | set_mask` only for matching read/write addresses
and tracked selector chains; unknown instructions terminate propagation.
`dbmdx-info` exposes the arithmetic, variable, diagnostic-variable and
mask-update candidate lists. The decoded operand fields are not an
executable arithmetic or clock-tree model.

The operand index also recognizes candidate short selector moves, stack
push/pop operations, 16-bit literals, FC48 destination/predicate fields,
and FC38 compare literals. It walks each mapped call's candidate delay
packet by instruction width, stopping at unknown words or the end of the
load record. "Complete" means all expected positions match recognized
forms, not proof of executable instruction boundaries. Zero-delay calls
are complete with an empty packet. Literal-choice records require two
FC48 loads with predicate encodings 0 and 1, the same destination, and
an extended write using that selector. Named-result records correlate
packet immediates with the following named slot-write candidate. The
three independently relocated DBMD8 images yield the same 32768 and
24576000 literal choice preceded by a comparison with 254, and the same
1000000 immediate in the packet preceding the cycles-per-microsecond
slot write. The predicate polarity, physical short-slot selector aliases,
division semantics and register effects are still unresolved; no
executable p-code is assigned to these candidate forms.

The F908–F90F candidate two-source merge family retains both source
selectors and the destination. Disjoint masked inputs establish a
bitfield-assembly operation, but OR, XOR and addition agree on those
inputs; overlapping-input behavior is not assigned. The field-update
analysis tracks four disjoint 32-bit masks (unchanged old bits, forced
one, forced zero, unresolved) through contiguous immediate masks and
disjoint merge candidates. Recognized shift/extract instructions forget
the destination's value rather than inventing extension or saturation
semantics. Exact constant mask updates are derived from the same
analysis. An immediately repeated read can reuse an unchanged address
selector, but register clobbers, unknown instructions, overlapping
merge operands and record boundaries terminate inference. The Ghidra
loader annotates both exact masks and partially resolved field updates.
The unresolved bits are candidate writable fields, not observed changes
or measured hardware behavior.

### Legacy WMT SOC1_0 Bluetooth NDS32 firmware

Open `soc1_0_ram_bt_*_hdr.bin` with **MediaTek WMT SOC1_0 Bluetooth NDS32**
for the legacy segmented format. The loader validates the 48-byte WMT header,
48-byte descriptor, segment extents, padding and NDS32 entry stubs. The
descriptor starts at the header-derived EMI patch address; code starts after
it. Local code and initialized data have distinct descriptor-provided
addresses. When the NDS32 initializer's direct call, descending copy loop and
zero-fill loop validate, the loader also maps the relocated EMI data and
zero-initialized memory, leaving stored data and descriptors non-executable.
The GP-relative local zero-fill range and global-pointer value are inferred
from the descriptor's data/BSS adjacency and corroborating retained absolute
address high halves. The loader imports that BSS and GP context only when the
startup and address evidence agree. The build trailer is metadata, not code.
An embedded PICUS XZ dictionary, if present, is decompressed with bounded
memory and output size, and saved in program options. Duplicate IDs are
preserved.

After autoanalysis, run `AnnotateWmtBluetoothLogs.java`. It identifies log
wrapper candidates from distinct embedded diagnostic IDs reaching the third
argument of direct calls, requires a high matching proportion and multiple
distinct non-system IDs, and annotates the call sites with diagnostic names.
Only local straight-line immediate definitions are used; unresolved or
ambiguous reaching definitions are not guessed. This supports the verified
SOC1_0 Bluetooth container, not every later MediaTek Bluetooth firmware.
