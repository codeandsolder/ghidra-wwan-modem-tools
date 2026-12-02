# Intel Wi-Fi firmware extension

Parses the TLV microcode header and all aligned records; understands addressed
runtime, init, WoWLAN and sniffer sections and their CPU/paging separators.
Unknown TLVs are retained by offset and size. Download addresses are not
assumed to be executable or CPU virtual addresses.

Import an uncompressed iwlwifi .ucode as a raw binary in Ghidra (disable
auto-analysis). Run ImportIntelWifiFirmware.java with CONTAINER to label the
complete file. Alternatively import into a new program with the selected
processor language and pass RUNTIME CPU1, RUNTIME CPU2 or RUNTIME PAGING to
map that group. Optional section start addresses mark only the explicitly
selected blocks executable (not supported for paging). Use separate programs
for each image/group. The processor module is separate; ARCompact is available
from https://github.com/aleph-void/ghidra-arcompact (ARC600/700, not ARCv2).

Source of the TLV format: Linux iwlwifi fw/file.h and iwl-drv.c.
The module does not interpret opaque payloads or infer radio count from CPU count.

Radio metadata: CONTAINER also annotates debug-region descriptors and embedded PNVM SKU groups. For a raw standalone PNVM file use the PNVM script argument. PHY peripheral addresses include the descriptor's offset; other region configuration words remain uninterpreted. The processor module is separate: older UMACs may use ARCompact, whereas recent LMAC and auxiliary processors decode substantially better using [Sony ARCv2](https://github.com/sony/arcv2_ghidra). Select the ISA independently per processor.
