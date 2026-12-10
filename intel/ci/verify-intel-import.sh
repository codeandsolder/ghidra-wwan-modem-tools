#!/usr/bin/env bash
set -euo pipefail
zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
script_dir=$(cd "$(dirname "$0")/ghidra_scripts" && pwd)
fixture="$script_dir/../../src/test/java/iwlwifi/IntelWifiFixture.java"
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/intel-wifi-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
version=$(awk -F= '$1=="application.version"{print $2}' "$ghidra/Ghidra/application.properties")
release=$(awk -F= '$1=="application.release.name"{print $2}' "$ghidra/Ghidra/application.properties")
extensions="$work/settings/ghidra/ghidra_${version}_${release}/Extensions"
mkdir -p "$extensions" "$work/project"
unzip -q "$zip_path" -d "$extensions"
"$java" "$fixture" "$work/synthetic.ucode"
for mode in CONTAINER CPU2; do
    args=("$mode")
    if [[ "$mode" == CPU2 ]]; then
        args=(RUNTIME CPU2 0x1000)
    fi
    "$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
        "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
        -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
        ghidra.app.util.headless.AnalyzeHeadless "$work/project" "$mode" \
        -import "$work/synthetic.ucode" -loader BinaryLoader -loader-baseAddr 0 \
        -processor DATA:LE:64:default -noanalysis -scriptPath "$script_dir" \
        -postScript ImportIntelWifiFirmware.java "${args[@]}" \
        -postScript VerifyIntelWifiImport.java "$mode" \
        > "$work/$mode.log" 2>&1 || { cat "$work/$mode.log"; exit 1; }
    if ! rg -q "INTEL_WIFI_IMPORT_OK $mode" "$work/$mode.log" ||
        rg -q 'REPORT SCRIPT ERROR' "$work/$mode.log"; then
        cat "$work/$mode.log"
        exit 1
    fi
done
echo 'Packaged Intel Wi-Fi container and CPU-region import smoke test passed'
