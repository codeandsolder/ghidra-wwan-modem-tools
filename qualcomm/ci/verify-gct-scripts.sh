#!/usr/bin/env bash
set -euo pipefail
zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
script_dir=$(cd "$(dirname "$0")/ghidra_scripts" && pwd)
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/gct-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
version=$(awk -F= '$1=="application.version"{print $2}' "$ghidra/Ghidra/application.properties")
release=$(awk -F= '$1=="application.release.name"{print $2}' "$ghidra/Ghidra/application.properties")
mkdir -p "$work/settings/ghidra/ghidra_${version}_${release}/Extensions" "$work/project"
unzip -q "$zip_path" -d "$work/settings/ghidra/ghidra_${version}_${release}/Extensions"
"$java" "$script_dir/../fixtures/GctFixture.java" "$work/fixture.bin"
"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$work/settings" "-Dapplication.cachedir=$work/cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" GCT \
    -import "$work/fixture.bin" -loader BinaryLoader -loader-baseAddr 0xd5100000 \
    -processor ARM:LEBE:32:v7LEInstruction -noanalysis -scriptPath "$script_dir" \
    -postScript VerifyGctScripts.java "$work/report.md" > "$work/headless.log" 2>&1 ||
    { cat "$work/headless.log"; exit 1; }
if ! rg -q 'GCT_SCRIPT_FIXTURE_PASS' "$work/headless.log" ||
    rg -q 'REPORT SCRIPT ERROR' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
echo 'Packaged GCT analysis script regression passed'
