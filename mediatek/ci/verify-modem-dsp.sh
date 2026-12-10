#!/usr/bin/env bash
set -euo pipefail
zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
script_dir=$(cd "$(dirname "$0")/ghidra_scripts" && pwd)
fixture="$script_dir/../../../core/src/test/java/mtk_mddb/core/ModemDspFixture.java"
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/modem-dsp-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
version=$(awk -F= '$1=="application.version"{print $2}' "$ghidra/Ghidra/application.properties")
release=$(awk -F= '$1=="application.release.name"{print $2}' "$ghidra/Ghidra/application.properties")
extensions="$work/settings/ghidra/ghidra_${version}_${release}/Extensions"
mkdir -p "$extensions" "$work/project"
unzip -q "$zip_path" -d "$extensions"
"$java" "$fixture" "$work/synthetic.dsp"
for group in RAKE SCQ16; do
    extra_scripts=()
    if [[ "$group" == RAKE ]]; then
        extra_scripts=(-postScript DumpMd32Decodes.java --verify "$script_dir/../fixtures/md32-decode.tsv")
    fi
    "$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
        "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
        -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
        ghidra.app.util.headless.AnalyzeHeadless "$work/project" "$group" \
        -import "$work/synthetic.dsp" -loader MtkModemDspLoader -loader-dspGroup "$group" \
        -loader-overlayIndex 0 -noanalysis -scriptPath "$script_dir" \
        -postScript VerifyMtkModemImport.java "$group" "${extra_scripts[@]}" \
        > "$work/$group.log" 2>&1 || { cat "$work/$group.log"; exit 1; }
    rg -q "MTK_MODEM_IMPORT_OK $group" "$work/$group.log" || { cat "$work/$group.log"; exit 1; }
    if [[ "$group" == RAKE ]]; then
        rg -q "MD32_DECODE_REFERENCE_PASS " "$work/$group.log" || { cat "$work/$group.log"; exit 1; }
    fi
done

# Use the same extracted package and isolated runtime for the SSPM import.
"$java" "$script_dir/../../../core/src/test/java/mtk_mddb/core/SspmFixture.java" "$work/synthetic.sspm"
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" SSPM \
    -import "$work/synthetic.sspm" -loader MtkSspmLoader -noanalysis \
    -scriptPath "$script_dir" -postScript VerifyMtkSspmImport.java \
    > "$work/sspm.log" 2>&1 || { cat "$work/sspm.log"; exit 1; }
rg -q "MTK_SSPM_IMPORT_OK" "$work/sspm.log" || { cat "$work/sspm.log"; exit 1; }

# USIP uses raw evidence rather than the unrelated MD32 instruction set.
cat > "$work/usip-symbols.txt" <<'SYMBOLS'
# 0x10 DSP_USIP1 FEC_TX_LTE_ROCODE
overlay_name 0x07101470 f
# 0x20 DSP_USIP1
caller 0x07101440 f
callee 0x07101460 f
# 0x30 DSP_USIP0
other_core 0x07001470 f
SYMBOLS
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" USIP \
    -import "$work/synthetic.dsp" -loader MtkUsipFirmwareLoader -loader-usipCore 1 \
    -noanalysis -scriptPath "$script_dir" \
    -postScript AnnotateMtkUsipFirmware.java "$work/usip-symbols.txt" \
    -postScript VerifyMtkUsipImport.java > "$work/usip.log" 2>&1 || { cat "$work/usip.log"; exit 1; }
rg -q "MTK_USIP_IMPORT_OK" "$work/usip.log" || { cat "$work/usip.log"; exit 1; }

# SCP boot, resident code, and dynamically loaded same-slot overlays.
"$java" "$script_dir/../../../core/src/test/java/mtk_mddb/core/ScpFixture.java" "$work/synthetic.scp"
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" SCP \
    -import "$work/synthetic.scp" -loader MtkScpLoader -noanalysis \
    -scriptPath "$script_dir" -postScript VerifyMtkScpImport.java \
    > "$work/scp.log" 2>&1 || { cat "$work/scp.log"; exit 1; }
rg -q "MTK_SCP_IMPORT_OK" "$work/scp.log" || { cat "$work/scp.log"; exit 1; }

# Retained .pdr records seed mixed ISA modes before ordinary analysis.
"$java" "$script_dir/../../../core/src/test/java/mtk_mddb/core/MipsPdrFixture.java" "$work/mixed.elf"
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" MIPS_PDR \
    -import "$work/mixed.elf" -noanalysis \
    -scriptPath "$script_dir" -preScript RecoverMipsElfProcedures.java \
    -postScript VerifyMipsElfProcedures.java \
    > "$work/mips-pdr.log" 2>&1 || { cat "$work/mips-pdr.log"; exit 1; }
rg -q "MIPS_PDR_FIXTURE_PASS" "$work/mips-pdr.log" || { cat "$work/mips-pdr.log"; exit 1; }

# DBMDx boot stream: distinct word-addressed program/data spaces and reset target.
"$java" "$script_dir/../../../core/src/test/java/mtk_mddb/core/DbmdxFixture.java" "$work/synthetic.dbmdx"
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" DBMDX \
    -import "$work/synthetic.dbmdx" -loader DbmdxLoader -noanalysis \
    -scriptPath "$script_dir" -postScript VerifyDbmdxImport.java \
    > "$work/dbmdx.log" 2>&1 || { cat "$work/dbmdx.log"; exit 1; }
rg -q "DBMDX_MAP_FIXTURE_PASS" "$work/dbmdx.log" || { cat "$work/dbmdx.log"; exit 1; }

# WMT Bluetooth dual segment import, compressed PICUS dictionary, and call annotations.
"$java" "$script_dir/../../../core/src/test/java/mtk_mddb/core/WmtBluetoothFixture.java" "$work/synthetic.wmtbt"
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" WMTBT \
    -import "$work/synthetic.wmtbt" -loader MtkWmtBtLoader -noanalysis \
    -scriptPath "$script_dir" -postScript VerifyMtkWmtBtImport.java \
    > "$work/wmtbt.log" 2>&1 || { cat "$work/wmtbt.log"; exit 1; }
rg -q "MTK_WMT_BT_IMPORT_OK" "$work/wmtbt.log" || { cat "$work/wmtbt.log"; exit 1; }
