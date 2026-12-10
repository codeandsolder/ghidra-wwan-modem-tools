# Ghidra WWAN modem tools

First-party Ghidra extensions for cellular modem firmware reverse engineering,
developed for VNAOLTE. Independently installable modules:

- [Qualcomm and modem firmware](qualcomm/README.md): Sierra CWE, wide YAFFS2,
  legacy Android boot, QCDT, Unisoc DHTB/SCI1, Ericsson BABE delta, q6zip, debug overlays, CLADE mapping and RF analysis.
- [MediaTek MDDB](mediatek/README.md): Catcher/META database inspection,
  schema/type recovery, program annotation and cross-build comparison.
- [Standalone MDDB CLI](cli/README.md): extraction and query without Ghidra.

The PC firmware utilities remain in the separate upstream-tracking
[ghidra-firmware-utils](https://github.com/codeandsolder/ghidra-firmware-utils) fork.

## Build and verify

Ghidra 12.2, Java 25 and the shared Gradle 9.1.0 wrapper:

```sh
./gradlew --no-daemon -PghidraInstallDir=/path/to/ghidra packageExtensions
```

Qualcomm ZIPs are in `qualcomm/dist/`, MediaTek ZIPs in `mediatek/dist/`.
Use `-ProcksdbPlatform=linux64`, `win64` or `osx` to select the MDDB native
runtime (default is the build host). Qualcomm does not bundle RocksDB.
Install either or both through Ghidra's extension manager.

The Ghidra-independent `core/` library and CLI build without the SDK:

```sh
./gradlew --no-daemon check :cli:distZip
```

The CLI and MediaTek extension use the same decoding and database implementation.

Both extension histories are preserved, including the original
[mtk-mddb-tools](https://github.com/codeandsolder/mtk-mddb-tools) project.

## License

First-party code: [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE),
at your option. See [third-party notices](THIRD-PARTY-NOTICES.md) and
[release history](CHANGELOG.md).

## Dependency updates

Gradle dependency lockfiles and SHA-256 verification metadata are committed.
Renovate manages updates using the shared fleet preset. To refresh them after
an intentional dependency change, run:

```sh
./gradlew --write-locks --write-verification-metadata sha256 :core:dependencies :cli:dependencies
```

Review the changed checksums against Maven Central and run the release dry run:

```sh
ci/package-release.sh /path/to/ghidra /path/to/empty/output
```

### Intel Wi-Fi

See [Intel Wi-Fi firmware extension](intel/README.md) for TLV container inspection and mapping.

### Legacy MediaTek FM ASIP evidence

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
