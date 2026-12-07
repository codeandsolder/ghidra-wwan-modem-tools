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
    "$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
        "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
        -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
        ghidra.app.util.headless.AnalyzeHeadless "$work/project" "$group" \
        -import "$work/synthetic.dsp" -loader MtkModemDspLoader -loader-dspGroup "$group" \
        -loader-overlayIndex 0 -noanalysis -scriptPath "$script_dir" \
        -postScript VerifyMtkModemImport.java "$group" \
        > "$work/$group.log" 2>&1 || { cat "$work/$group.log"; exit 1; }
    rg -q "MTK_MODEM_IMPORT_OK $group" "$work/$group.log" || { cat "$work/$group.log"; exit 1; }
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
