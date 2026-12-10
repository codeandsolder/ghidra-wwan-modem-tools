#!/usr/bin/env bash
set -euo pipefail

zip_path=${1:?usage: verify-package.sh EXTENSION.zip}
[[ -f "$zip_path" ]] || { echo "missing extension zip: $zip_path" >&2; exit 1; }

members=$(unzip -Z1 "$zip_path")
for required in \
  VnaolteFirmware/extension.properties \
  VnaolteFirmware/data/languages/xdsp.sla \
  VnaolteFirmware/data/languages/xdsp.ldefs \
  VnaolteFirmware/data/languages/xdsp.pspec \
  VnaolteFirmware/data/languages/xdsp.cspec \
  VnaolteFirmware/data/languages/qcom_gnss_seq.sla \
  VnaolteFirmware/data/languages/qcom_gnss_seq.ldefs \
  VnaolteFirmware/data/languages/qcom_gnss_seq.pspec \
  VnaolteFirmware/data/languages/qcom_gnss_seq.cspec \
  VnaolteFirmware/ghidra_scripts/AnalyzeQualcommGnssSequencer.java \
  VnaolteFirmware/ghidra_scripts/MapArmScatterImage.java \
  VnaolteFirmware/ghidra_scripts/RecoverUnisocXdspNative.java \
  VnaolteFirmware/ghidra_scripts/AnnotateUnisocTl420Image.java \
  VnaolteFirmware/lib/VnaolteFirmware.jar \
  VnaolteFirmware/docs/PACKED_REGRESSION_MATRIX.md \
  VnaolteFirmware/docs/GCT_GDM7243_RF.md \
  VnaolteFirmware/ghidra_scripts/DecompileFunctions.java \
  VnaolteFirmware/ghidra_scripts/DisassembleRanges.java \
  VnaolteFirmware/ghidra_scripts/DumpGctPamProfiles.java \
  VnaolteFirmware/ghidra_scripts/FindAddressUses.java \
  VnaolteFirmware/ghidra_scripts/FindScalarUses.java \
  VnaolteFirmware/ghidra_scripts/GctRfSurvey.java \
  VnaolteFirmware/ghidra_scripts/ProbeQualcommPacked.java \
  VnaolteFirmware/ghidra_scripts/ImportQualcommWlanDebug.java \
  VnaolteFirmware/ghidra_scripts/ExportQualcommLegacyDiag.java \
  VnaolteFirmware/ghidra_scripts/RecoverQualcommHexagonFlows.java \
  VnaolteFirmware/ghidra_scripts/RecoverQualcommHexagonSwitches.java \
  VnaolteFirmware/ghidra_scripts/RecoverArmInlineSwitches.java \
  VnaolteFirmware/ghidra_scripts/RecoverQualcommHexagonEntries.java; do
  grep -Fxq "$required" <<<"$members" || {
    echo "missing package member: $required" >&2
    exit 1
  }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -p "$zip_path" VnaolteFirmware/lib/VnaolteFirmware.jar > "$work/VnaolteFirmware.jar"
jar_bin=${JAVA_HOME:+$JAVA_HOME/bin/jar}
if [[ ! -x "$jar_bin" ]]; then
  jar_bin=$(command -v jar || true)
fi
[[ -n "$jar_bin" && -x "$jar_bin" ]] || { echo "jar tool not found" >&2; exit 1; }
jar_members=$("$jar_bin" tf "$work/VnaolteFirmware.jar")
for required in \
  vnaolte/ghidra/q6zip/Q6ZipDecoder.class \
  vnaolte/ghidra/qcom/QualcommCladeMappingAnalyzer.class \
  vnaolte/ghidra/qcom/QualcommZlibDebugOverlayAnalyzer.class \
  vnaolte/ghidra/qcom/WlanDebugDictionary.class \
  vnaolte/ghidra/qcom/WlanDescriptorTable.class \
  vnaolte/ghidra/qcom/LegacyDiagnosticDescriptors.class \
  vnaolte/ghidra/qcom/HexagonDiagnosticPackets.class \
  vnaolte/ghidra/unisoc/UnisocImageLayout.class \
  vnaolte/ghidra/unisoc/Tl420Image.class \
  vnaolte/ghidra/unisoc/Tl420MaskEffects.class \
  vnaolte/ghidra/unisoc/UnisocImageFileSystem.class \
  vnaolte/ghidra/xmm/HuaweiXmmImage.class \
  vnaolte/ghidra/xmm/HuaweiXmmFileSystem.class \
  vnaolte/ghidra/xmm/HuaweiXmmFileSystemFactory.class \
  vnaolte/ghidra/ericsson/EricssonDeltaLayout.class \
  vnaolte/ghidra/ericsson/EricssonDeltaFileSystem.class \
  vnaolte/ghidra/qcom/FunctionOwnership.class \
  vnaolte/ghidra/qcom/ArmInlineSwitch.class \
  vnaolte/ghidra/qcom/HexagonFramePackets.class; do
  grep -Fxq "$required" <<<"$jar_members" || {
    echo "missing jar member: $required" >&2
    exit 1
  }
done

echo "extension package structure OK: $zip_path"
