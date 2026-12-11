# Changelog

## 0.4.0

### Firmware import and analysis

- Add Intel Wi-Fi TLV microcode inspection, CPU/paging mapping, debug-region
  descriptors and PNVM SKU analysis.
- Add MediaTek GNSS DSP additive containers, embedded ELF images, Teak/Oak
  processor semantics and firmware-based oscillator, carrier, timing and
  frontend analysis.
- Import MediaTek modem MD32, SSPM, Cortex-M4 SCP and USIP resident/overlay
  evidence; recover SCQ16 scalar/vector dataflow and MIPS16e references.
- Add WMT Bluetooth NDS32 mapping, PICUS diagnostics, FM ASIP candidate
  analysis, Realtek WLAN/BBMCU/RF metadata, CASIC UBF firmware and MediaTek
  TV PKG support.
- Add Unisoc firmware containers, ARM scatter recovery, MTC trace dictionaries,
  Marlin RF/event analysis, and experimental XDSP, TL420 and GNSS mapping.
- Add Huawei XMM and Ericsson delta filesystem support; preserve embedded
  executable headers in Sierra CWE images.
- Improve Qualcomm Hexagon code/flow recovery, WLAN and legacy DIAG metadata,
  packed images, MMIO reports and experimental GNSS sequencer decoding.
- Add GCT GDM7243 BE8 command-table and RF survey scripts, non-destructive
  function decompilation, and address/scalar-use reports.
- Add DSP Group DBMDx boot-stream import, partial processor decoding,
  filter-coefficient analysis and register-access candidate reports.
- Model MD32 full-width multiword carry/borrow chains and ordinary signed
  and unsigned division using vendor compiler evidence, plus variable-width
  sign extension and rotations, with opaque exceptional arithmetic results.
- Recover signed packed-halfword extrema and field extraction/insertion,
  including zero-width and crossing-field controls for RAKE. Correct
  reserved-bit decoding against the independent vendor disassembler.
- Fix MD32 leading-sign counts at hardware-loop endpoints, recover
  RAKE compact shifted OR, preserve linked-read dataflow and handle
  ambiguous post-increment load writeback without inventing results.
- Classify symbol-correlated USIP transfer candidates using structural
  packet boundaries, retaining unknown regions without guessing alignment.
- Add legacy LTED database query and trace definition recovery to the CLI.
- Improve Ghidra microMIPS and RISC-V decoding via separately documented
  processor patches.

- Recover XDSP logical scalar memory and address-register dataflow,
  retaining opaque results for unresolved immediate, bank and wrap semantics.
- Recover XDSP wide payload copies, lane operations, bitwise operations,
  logical memory transfers and destructive bit-scan dataflow without
  inventing physical accumulator width, flags or scan priority.
- Recover XDSP signed wide numeric candidates, shift-control dataflow,
  comparisons and raw repeat operands with explicit opaque representation
  boundaries; exercise the original complex, CORDIC, division and
  normalization routines under a separately documented normal-range model.
- Recover XDSP conditional indirect transfer dataflow, shared A/X address
  selectors, peripheral latch dependencies and special-register transfers,
  retaining opaque address-update and device-specific effects.
- Thread explicit XDSP condition-state dependencies through comparisons,
  arithmetic and conditional consumers; expose alternate bitfield
  candidates and ordinary cyclic increments, retaining unresolved
  physical flag and boundary behavior.
- Recover ordinary XDSP scalar shifts for lossless field packing and
  signed scaling, including nonnegative right shifts, with independent
  population-count and rounded-division replay.
- Track XDSP ordinary call continuations and conditional return state
  explicitly, with nested and original-image control-flow replay.

### Build and reliability

- Update the Gradle wrapper, dependencies and shared CI policy.
- Validate standalone and packaged firmware workflows in Ghidra; add native
  Linux, Windows and macOS CLI validation.
- Reject ambiguous RocksDB SST copies consistently across CATD and extracted
  inputs. Bound GNSS probing and support cancellable chunked ELF scans.
- Generate MediaTek runtime license metadata from the actual selected JARs.
- Use version-specific release notes.
- Make MDDB open, search and compare cancellable and suppress stale results;
  bound nested CWE extraction and reject malformed component paths.
- Select the Java 25 toolchain explicitly for Ghidra scripts. Validate the
  five pinned Qualcomm firmware cases and representative real MediaTek,
  Intel and Unisoc images.


## 0.3.0

First consolidated release for Ghidra 12.2 and Java 25.

- Qualcomm/Sierra and MediaTek tools are maintained together but remain separately installable.
- The MDDB extension and standalone Java CLI share one decoding and RocksDB query core; the previous Python CLI is retired.
- Archive validation, bounded compressed payload reads, streaming YAFFS extraction, and database session lifetime handling are improved.
- Platform-specific MDDB distributions avoid shipping unused native libraries.
- First-party code is available under MIT OR Apache-2.0.

See the archived [MediaTek releases](https://github.com/codeandsolder/mtk-mddb-tools/releases)
for previous standalone versions.
